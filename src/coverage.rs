use anyhow::{Result, bail, ensure};
use duckdb::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::{
    inventory,
    query::{
        CURRENT_SOURCE, ClassifiedIds, ClassifiedRanges, Membership, RECORDS_FROM, RecordStatus,
        Search, source_scope,
    },
    state::State,
};

// Limits aggregate work and memory when many classifications have disjoint selections.
const MAX_RANGES: usize = 2_000_000;
const INLINE_RANGES: usize = 32;

pub fn summary(conn: &Connection, state: &State) -> Result<Value> {
    let mut result = indexed_summary(conn, state)?;
    let source_scope = source_scope(conn, &Search::default())?;
    let inventory_scope = inventory::coverage(conn, None)?;
    result["scope_basis"] = json!("indexed_records");
    result["complete"] = json!(
        result["available"] == true
            && source_scope["complete"] == true
            && inventory_scope["complete"] == true
    );
    result["source_scope"] = source_scope;
    result["inventory_scope"] = inventory_scope;
    Ok(result)
}

fn indexed_summary(conn: &Connection, state: &State) -> Result<Value> {
    let (rules, mut boundaries) = match boundaries(state) {
        Ok(result) => result,
        Err(error) => return Ok(error.downcast::<Unavailable>()?.response()),
    };
    let (records, spans) = current_spans(conn)?;
    let [benign, suspicious, undetermined] = effective_counts(&mut boundaries, &spans);
    let reviewed = benign + suspicious + undetermined;
    Ok(json!({
        "available": true,
        "scope": "current_sources",
        "active_classifications": rules,
        "records": records,
        "reviewed": reviewed,
        "benign": benign,
        "suspicious": suspicious,
        "undetermined": undetermined,
        "unreviewed": records - reviewed,
    }))
}

fn boundaries(state: &State) -> Result<(usize, Vec<Boundary>)> {
    let active = state.classifications()?;
    let mut boundaries = Vec::new();
    for (priority, rule) in active.iter().enumerate() {
        let status = match rule.status.as_str() {
            "benign" => 0,
            "suspicious" => 1,
            "undetermined" => 2,
            status => bail!("Unknown classification status {status:?}"),
        };
        let members = state.classification_members(rule.id)?;
        ensure!(
            boundaries.len() / 2 + members.len() <= MAX_RANGES,
            Unavailable {
                rules: active.len()
            }
        );
        for (start, end) in members {
            // Exclusive u64 ends also represent a potential last i64 record ID.
            boundaries.push((start as u64, true, priority, status));
            boundaries.push((end as u64 + 1, false, priority, status));
        }
    }
    Ok((active.len(), boundaries))
}

#[derive(Debug)]
pub(crate) struct Unavailable {
    rules: usize,
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Too many disjoint classification ranges to evaluate aggregate coverage.")
    }
}

impl std::error::Error for Unavailable {}

impl Unavailable {
    fn response(self) -> Value {
        json!({"available":false,"scope":"current_sources",
               "active_classifications":self.rules,"reason":self.to_string()})
    }
}

pub(crate) fn needs_status_ranges(search: &Search) -> bool {
    search.classification.as_ref().is_some_and(|statuses| {
        !statuses.is_empty()
            && !RecordStatus::ALL
                .iter()
                .all(|status| statuses.contains(status))
    })
}

pub(crate) fn prepare_filter<'a>(
    conn: &'a Connection,
    state: &State,
    search: &mut Search,
) -> Result<FilterTables<'a>> {
    let ranges = if needs_status_ranges(search) {
        effective_status_ranges(state)?
    } else {
        Vec::new()
    };
    prepare_filter_from_ranges(conn, search, &ranges)
}

pub(crate) type StatusRange = (i64, i64, RecordStatus);

/// Resolve newest applicable decisions without reopening original payloads.
pub(crate) fn effective_status_ranges(state: &State) -> Result<Vec<StatusRange>> {
    let (_, mut boundaries) = boundaries(state)?;
    let mut ranges: Vec<StatusRange> = Vec::new();
    for_each_effective(&mut boundaries, |start, stop, status| {
        let start = start as i64;
        let end = (stop - 1) as i64;
        let status = RecordStatus::ALL[status];
        if let Some((_, prior, previous_status)) = ranges.last_mut()
            && *previous_status == status
            && prior.checked_add(1) == Some(start)
        {
            *prior = end;
        } else {
            ranges.push((start, end, status));
        }
    });
    Ok(ranges)
}

pub(crate) fn prepare_filter_from_ranges<'a>(
    conn: &'a Connection,
    search: &mut Search,
    statuses: &[StatusRange],
) -> Result<FilterTables<'a>> {
    let Some(wanted) = &search.classification else {
        return Ok(FilterTables(None));
    };
    ensure!(
        wanted.len() <= RecordStatus::ALL.len(),
        "Choose up to four classification statuses"
    );
    let negate = wanted.contains(&RecordStatus::Unreviewed);
    let mut ranges = Membership::new();
    for &(first, last, status) in statuses {
        if wanted.contains(&status) != negate {
            if let Some((_, previous)) = ranges.last_mut()
                && previous.checked_add(1) == Some(first)
            {
                *previous = last;
            } else {
                ranges.push((first, last));
            }
        }
    }
    let (ranges, tables) = if ranges.len() <= INLINE_RANGES {
        (ClassifiedRanges::Inline(ranges), FilterTables(None))
    } else {
        let tables = FilterTables::stage(conn, &ranges)?;
        (ClassifiedRanges::Staged, tables)
    };
    search.classified_ids = Some(ClassifiedIds { negate, ranges });
    Ok(tables)
}

/// Temporary numeric IDs for fragmented decisions, shared by all SQL queries for one selection.
pub(crate) struct FilterTables<'a>(Option<&'a Connection>);

impl<'a> FilterTables<'a> {
    fn stage(conn: &'a Connection, ranges: &Membership) -> Result<Self> {
        let tables = Self(Some(conn));
        conn.execute_batch(
            "DROP TABLE IF EXISTS temp.main.lia_classification_ids;
             DROP TABLE IF EXISTS temp.main.lia_classification_ranges;
             CREATE TEMP TABLE lia_classification_ranges (first_id BIGINT, last_id BIGINT)",
        )?;
        {
            let mut writer =
                conn.appender_to_catalog_and_db("lia_classification_ranges", "temp", "main")?;
            for &(first, last) in ranges {
                writer.append_row(params![first, last])?;
            }
            writer.flush()?;
        }
        conn.execute_batch(
            "CREATE TEMP TABLE lia_classification_ids AS
            SELECT r.id FROM records r ASOF JOIN temp.main.lia_classification_ranges c
              ON r.id >= c.first_id WHERE r.id <= c.last_id;
            DROP TABLE temp.main.lia_classification_ranges",
        )?;
        Ok(tables)
    }
}

impl Drop for FilterTables<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.0 {
            let _ = conn.execute_batch(
                "DROP TABLE IF EXISTS temp.main.lia_classification_ids;
                DROP TABLE IF EXISTS temp.main.lia_classification_ranges",
            );
        }
    }
}

// Ingest assigns contiguous IDs within a source's import batch. Verified appends
// can give the same source several disjoint spans. Intersecting with current spans keeps history addressable
// without carrying retired revisions into current coverage.
fn current_spans(conn: &Connection) -> Result<(u64, Membership)> {
    let mut statement = conn.prepare(&format!(
        "SELECT min(records.id), max(records.id), count(*)
         FROM {RECORDS_FROM}
         WHERE {CURRENT_SOURCE}
         GROUP BY records.source_id, records.batch_id ORDER BY min(records.id)"
    ))?;
    let mut rows = statement.query([])?;
    let mut spans = Vec::new();
    let mut records = 0;
    while let Some(row) = rows.next()? {
        let (start, end, count): (i64, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
        ensure!(
            start > 0 && end >= start && end - start + 1 == count,
            "Current source index contains discontinuous record IDs"
        );
        spans.push((start, end));
        records += count as u64;
    }
    Ok((records, spans))
}

type Boundary = (u64, bool, usize, usize);

fn effective_counts(boundaries: &mut [Boundary], current: &[(i64, i64)]) -> [u64; 3] {
    let mut counts = [0; 3];
    let mut source_spans = current.iter().peekable();
    for_each_effective(boundaries, |previous, position, status| {
        while let Some(&&(start, end)) = source_spans.peek() {
            let (start, end) = (start as u64, end as u64 + 1);
            if start >= position {
                break;
            }
            counts[status] += end.min(position).saturating_sub(start.max(previous));
            if end > position {
                break;
            }
            source_spans.next();
        }
    });
    counts
}

fn for_each_effective(boundaries: &mut [Boundary], mut visit: impl FnMut(u64, u64, usize)) {
    boundaries.sort_unstable();
    let mut applicable = BTreeSet::new();
    let mut previous = 0;
    for &(position, starting, priority, status) in boundaries.iter() {
        if let Some(&(_, status)) = applicable.last()
            && previous < position
        {
            visit(previous, position, status);
        }
        if starting {
            applicable.insert((priority, status));
        } else {
            applicable.remove(&(priority, status));
        }
        previous = position;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_coverage_survives_missing_originals_and_excludes_retired_records() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let source = workspace.path().join("sample.log");
        std::fs::write(&source, "sample event\n")?;
        let mut logs = Connection::open_in_memory()?;
        crate::ingest::init(&logs)?;
        crate::reference::register(&logs)?;
        crate::ingest::import_with_cancel(
            &mut logs,
            std::slice::from_ref(&source),
            &crate::ingest::ImportOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
        )?;
        let state_path = workspace.path().join("investigation.sqlite");
        let state = State::open(&state_path)?;
        state.record_classification(
            &json!({"source":1,"text":"sample"}),
            1,
            1,
            "benign",
            "Original was present when reviewed",
            &[1],
            "analyst",
            &[(1, 1)],
        )?;
        let original = workspace.path().join("held.log");
        assert_eq!(summary(&logs, &state)?["complete"], true);
        std::fs::rename(&source, &original)?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["available"], true);
        assert_eq!(coverage["reviewed"], 1);
        assert_eq!(coverage["complete"], false);
        assert_eq!(coverage["scope_basis"], "indexed_records");
        assert_eq!(coverage["inventory_scope"]["missing"], 1);
        std::fs::rename(&original, &source)?;
        assert_eq!(summary(&logs, &state)?["complete"], true);
        crate::ingest::archive_source(&logs, 1)?;
        let current = workspace.path().join("current.log");
        std::fs::write(&current, "another event in a current source\n")?;
        crate::ingest::import_with_cancel(
            &mut logs,
            &[current],
            &crate::ingest::ImportOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
        )?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["available"], true);
        assert_eq!(coverage["unreviewed"], 1);
        Ok(())
    }

    #[test]
    fn missing_membership_cannot_replay_a_selector_or_become_unreviewed() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let path = workspace.path().join("investigation.sqlite");
        let state = State::open(&path)?;
        state.record_classification(
            &json!({"id":1}),
            1,
            1,
            "benign",
            "Verified record",
            &[1],
            "analyst",
            &[(1, 1)],
        )?;
        let db = rusqlite::Connection::open(&path)?;
        db.pragma_update(None, "foreign_keys", "OFF")?;
        db.execute("DELETE FROM classification_memberships", [])?;
        let error = effective_status_ranges(&state).unwrap_err();
        assert!(error.to_string().contains("no frozen membership"));
        let logs = Connection::open_in_memory()?;
        let mut selection = Search {
            classification: Some(vec![RecordStatus::Unreviewed]),
            ..Search::default()
        };
        assert!(prepare_filter(&logs, &state, &mut selection).is_err());
        assert!(indexed_summary(&logs, &state).is_err());
        Ok(())
    }

    #[test]
    fn ignores_archived_gaps_and_respects_newer_membership() {
        let spans = [(1, 3), (10, 20)];
        let mut intervals = [
            (1, true, 0, 1),
            (21, false, 0, 1),
            (3, true, 1, 0),
            (13, false, 1, 0),
            (15, true, 2, 2),
            (16, false, 2, 2),
        ];
        assert_eq!(effective_counts(&mut intervals, &spans), [4, 9, 1]);
    }

    #[test]
    fn computes_effective_counts_across_overlapping_rules_and_later_batches() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let source = workspace.path().join("sample.log");
        let mut logs = Connection::open_in_memory()?;
        crate::ingest::init(&logs)?;
        crate::reference::register(&logs)?;
        let mut text =
            String::from("login failed\nlogin failed for test account\nlogin accepted\n");
        for append in ["", "login failed\n", "login failed\n"] {
            text.push_str(append);
            std::fs::write(&source, &text)?;
            crate::ingest::import_with_cancel(
                &mut logs,
                std::slice::from_ref(&source),
                &crate::ingest::ImportOptions::default(),
                &std::sync::atomic::AtomicBool::new(false),
            )?;
        }
        let state = State::open(&workspace.path().join("investigation.sqlite"))?;
        assert_eq!(summary(&logs, &state)?["unreviewed"], 5);

        state.record_classification(
            &json!({"source": 1, "text": "login failed"}),
            1,
            2,
            "suspicious",
            "Review failed logins",
            &[1],
            "analyst",
            &[(1, 2)],
        )?;
        let exception = state.record_classification(
            &json!({"id": 2}),
            1,
            1,
            "benign",
            "Expected failure in a test account",
            &[2],
            "analyst",
            &[(2, 2)],
        )?;
        state.record_classification(
            &json!({"id": 3}),
            1,
            1,
            "undetermined",
            "Account context needed",
            &[3],
            "analyst",
            &[(3, 3)],
        )?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["reviewed"], 3);
        assert_eq!(coverage["benign"], 1);
        assert_eq!(coverage["suspicious"], 1);
        assert_eq!(coverage["undetermined"], 1);
        assert_eq!(coverage["unreviewed"], 2);

        std::fs::remove_file(&source)?;
        state.undo_classification(exception, "reviewer")?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["reviewed"], 3);
        assert_eq!(coverage["benign"], 0);
        assert_eq!(coverage["suspicious"], 2);
        assert_eq!(coverage["unreviewed"], 2);
        Ok(())
    }
}
