use anyhow::{Context, Result, bail, ensure};
use duckdb::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::{
    inventory,
    query::{
        CONTENT_UNAVAILABLE, CURRENT_SOURCE, Membership, RECORDS_FROM, Search,
        has_unparsed_members, matching_members, source_scope,
    },
    state::State,
};

// Limits aggregate work and memory when many classifications have disjoint selections.
const MAX_RANGES: usize = 2_000_000;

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
    let active = state.classifications()?;
    let mut boundaries = Vec::new();
    let mut legacy_classifications = 0;
    for (priority, rule) in active.iter().enumerate() {
        let status = match rule.status.as_str() {
            "benign" => 0,
            "suspicious" => 1,
            "undetermined" => 2,
            status => bail!("Unknown classification status {status:?}"),
        };
        let members = match state.classification_members(rule.id)? {
            Some(members) => members,
            None => {
                legacy_classifications += 1;
                let mut scope = rule.scope.clone();
                if let Some(scope) = scope.as_object_mut() {
                    scope.remove("selection_coverage");
                }
                let selector: Search = serde_json::from_value(scope)
                    .with_context(|| format!("Read legacy classification {}", rule.id))?;
                if selector.source.is_some() || selector.id.is_some() {
                    let contributes: bool = conn.query_row(
                        &format!(
                            "SELECT EXISTS (SELECT 1 FROM {RECORDS_FROM}
                                 WHERE {CURRENT_SOURCE} AND records.batch_id <= ?1
                                   AND (?2 IS NULL OR source_id=?2)
                                   AND (?3 IS NULL OR records.id=?3))"
                        ),
                        params![rule.max_batch_id, selector.source, selector.id],
                        |row| row.get(0),
                    )?;
                    if !contributes {
                        continue;
                    }
                }
                if selector.uses_versioned_group_keys() || selector.has_submicrosecond_bounds()? {
                    return Ok(unavailable(
                        active.len(),
                        "A legacy classification uses earlier group keys or fractional timestamp bounds. Replace it with a frozen classification.",
                    ));
                }
                if has_unparsed_members(conn, &selector, rule.max_batch_id)? {
                    return Ok(unavailable(
                        active.len(),
                        "A legacy classification cannot be replayed completely because some candidate records lack confirmed parsed fields.",
                    ));
                }
                match matching_members(conn, &selector, rule.max_batch_id) {
                    Ok((count, members)) if count == rule.count => members,
                    Ok(_) => {
                        return Ok(unavailable(
                            active.len(),
                            "A legacy classification no longer matches its saved count. Replace it with a frozen classification.",
                        ));
                    }
                    Err(error) if error.to_string().contains(CONTENT_UNAVAILABLE) => {
                        return Ok(unavailable(
                            active.len(),
                            "A legacy classification requires an original log that is missing or changed.",
                        ));
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        if boundaries.len() / 2 + members.len() > MAX_RANGES {
            return Ok(unavailable(
                active.len(),
                "Too many disjoint classification ranges to evaluate aggregate coverage.",
            ));
        }
        for (start, end) in members {
            // Exclusive u64 ends also represent a potential last i64 record ID.
            boundaries.push((start as u64, true, priority, status));
            boundaries.push((end as u64 + 1, false, priority, status));
        }
    }

    let (records, spans) = current_spans(conn)?;
    let [benign, suspicious, undetermined] = effective_counts(&mut boundaries, &spans);
    let reviewed = benign + suspicious + undetermined;
    Ok(json!({
        "available": true,
        "scope": "current_sources",
        "active_classifications": active.len(),
        "legacy_classifications": legacy_classifications,
        "membership_frozen": legacy_classifications == 0,
        "records": records,
        "reviewed": reviewed,
        "benign": benign,
        "suspicious": suspicious,
        "undetermined": undetermined,
        "unreviewed": records - reviewed,
    }))
}

fn unavailable(classifications: usize, reason: &str) -> Value {
    json!({
        "available": false,
        "scope": "current_sources",
        "active_classifications": classifications,
        "reason": reason,
    })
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
    boundaries.sort_unstable();
    let mut counts = [0; 3];
    let mut applicable = BTreeSet::new();
    let mut previous = 0;
    let mut source_spans = current.iter().peekable();
    for &(position, starting, priority, status) in boundaries.iter() {
        if let Some(&(_, status)) = applicable.last()
            && previous < position
        {
            while let Some(&&(start, end)) = source_spans.peek() {
                let (start, end) = (start as u64, end as u64 + 1);
                if start >= position {
                    break;
                }
                let overlap = end.min(position).saturating_sub(start.max(previous));
                counts[status] += overlap;
                if end > position {
                    break;
                }
                source_spans.next();
            }
        }
        if starting {
            applicable.insert((priority, status));
        } else {
            applicable.remove(&(priority, status));
        }
        previous = position;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_scope_replay_requires_only_originals_in_current_coverage() -> Result<()> {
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
        let id = state.record_classification(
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
        rusqlite::Connection::open(&state_path)?.execute(
            "UPDATE classifications SET membership_id = NULL WHERE id = ?1",
            [id],
        )?;
        assert_eq!(summary(&logs, &state)?["reviewed"], 1);
        std::fs::remove_file(&source)?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["available"], false);
        assert!(
            coverage["reason"]
                .as_str()
                .unwrap()
                .contains("missing or changed")
        );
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
        let logs = Connection::open_in_memory()?;
        logs.execute_batch(
            "CREATE TABLE sources (id BIGINT, active BOOLEAN, archived BOOLEAN, path VARCHAR,
                   byte_size BIGINT, modified_unix_ns BIGINT, file_identity VARCHAR,
                   sha256 VARCHAR, options VARCHAR, filtered BIGINT, compressed BOOLEAN,
                   location_order BIGINT);
             INSERT INTO sources (id, active, archived, path, filtered) VALUES
                 (1, true, false, '/sample/current.log', 0),
                 (2, false, true, '/sample/archived.log', 0);
             CREATE TABLE records (id BIGINT, batch_id BIGINT, source_id BIGINT, raw_message VARCHAR,
                   byte_offset BIGINT, byte_length BIGINT);
             INSERT INTO records VALUES
                (1, 1, 1, 'login failed', 0, 12),
                (2, 1, 1, 'login failed for test account', 13, 29),
                (3, 1, 1, 'login accepted', 43, 14),
                (4, 2, 1, NULL, 0, 12),
                (5, 3, 2, NULL, 0, 12),
                (6, 4, 1, NULL, 12, 12);",
        )?;
        let workspace = tempfile::tempdir()?;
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

        logs.execute("UPDATE records SET raw_message = NULL", [])?;
        state.undo_classification(exception, "reviewer")?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["reviewed"], 3);
        assert_eq!(coverage["benign"], 0);
        assert_eq!(coverage["suspicious"], 2);
        assert_eq!(coverage["unreviewed"], 2);
        Ok(())
    }
}
