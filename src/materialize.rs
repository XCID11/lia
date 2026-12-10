use crate::{
    ingest,
    query::{AT_OR_AFTER_TIMESTAMP, BEFORE_TIMESTAMP, imprecise_timestamp_window, timestamp_bound},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use duckdb::{Connection, OptionalExt, Rows, params};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

struct Source {
    path: String,
    options: String,
    format: String,
    sha256: String,
    records: i64,
    cached_records: i64,
    materialized: bool,
    byte_size: i64,
    compressed: bool,
    file_identity: Option<String>,
}

fn source(conn: &Connection, source_id: i64) -> Result<Source> {
    conn.query_row(
        "SELECT path, options, sha256, records,
                CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END,
                materialized, byte_size, compressed, file_identity, format
         FROM sources WHERE id = ?",
        [source_id],
        |row| {
            Ok(Source {
                path: row.get(0)?,
                options: row.get(1)?,
                format: row.get(9)?,
                sha256: row.get(2)?,
                records: row.get(3)?,
                cached_records: row.get(4)?,
                materialized: row.get(5)?,
                byte_size: row.get(6)?,
                compressed: row.get(7)?,
                file_identity: row.get(8)?,
            })
        },
    )
    .optional()?
    .with_context(|| format!("Unknown source {source_id}"))
}

pub fn materialize(
    conn: &mut Connection,
    source_id: i64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    max_bytes: u64,
    max_total_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(source_id > 0, "source ID must be positive");
    ensure!(from < to, "materialization start must precede its end");
    let tx = conn.transaction()?;
    let source = source(&tx, source_id)?;
    let options: ingest::ImportOptions =
        serde_json::from_str(&source.options).context("Read stored import options")?;
    ensure!(
        imprecise_timestamp_window(&tx, source_id, from, to)? == 0,
        "Materialization boundary crosses records with only microsecond precision"
    );
    let [lower, lower_ns] = timestamp_bound(from);
    let [upper, upper_ns] = timestamp_bound(to);
    let (matched, missing, indexed_bytes, latest_missing_batch) = tx.query_row(
        &format!(
            "SELECT count(*), count(*) FILTER (WHERE raw_message IS NULL),
                coalesce(sum(least(byte_length, ?)) FILTER (WHERE raw_message IS NULL), 0)::UBIGINT,
                max(batch_id) FILTER (WHERE raw_message IS NULL)
         FROM records
         WHERE source_id = ? AND {AT_OR_AFTER_TIMESTAMP} AND {BEFORE_TIMESTAMP}"
        ),
        params![
            i64::try_from(options.max_record_bytes)?,
            source_id,
            &lower,
            &lower_ns,
            &upper,
            &upper_ns
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, u64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let total_before = workspace_cached_payload_bytes(&tx)?;
    let result = |cached_now, cached_bytes, cached_total, fully_cached| {
        json!({
            "source_id": source_id,
            "from": from,
            "to": to,
            "records": matched,
            "cached_now": cached_now,
            "cached_payload_bytes": cached_bytes,
            "indexed_input_bytes": indexed_bytes,
            "workspace_cached_payload_bytes": total_before + cached_bytes,
            "source_cached_records": cached_total,
            "materialized": fully_cached,
            "already_materialized": matched > 0 && missing == 0,
        })
    };
    if missing == 0 {
        return Ok(result(0, 0, source.cached_records, source.materialized));
    }
    check_cancelled(cancelled)?;
    let budget = Budget {
        max_bytes,
        max_total_bytes,
        total_before,
    };
    budget.check(indexed_bytes, "Indexed bytes for the selected window")?;
    let latest_missing_batch =
        latest_missing_batch.context("Missing records have no import batch")?;
    let path = Path::new(&source.path);
    let indexed_size = u64::try_from(source.byte_size).context("Invalid indexed source size")?;
    let prefix = if !source.compressed
        && source.file_identity.is_some()
        && let Ok(metadata) = fs::metadata(path)
    {
        // Use the first indexed revision containing every missing range.
        // Newer bytes outside the window are unnecessary for this proof.
        tx.query_row(
            "SELECT byte_size, sha256 FROM source_revisions WHERE source_id = ? AND batch_id >= ?
               AND byte_size <= ? AND byte_size < ?
             ORDER BY batch_id LIMIT 1",
            params![
                source_id,
                latest_missing_batch,
                source.byte_size,
                i64::try_from(metadata.len())?
            ],
            |row| Ok((row.get::<_, u64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
    } else {
        None
    };
    let known_prefix = prefix.as_ref().zip(source.file_identity.as_deref()).map(
        |((byte_size, sha256), file_identity)| ingest::IndexedPayloadPrefix {
            indexed_size,
            byte_size: *byte_size,
            sha256,
            file_identity,
        },
    );
    let mut staged_bytes = 0u64;

    // Stage just the missing ranges. The source reader hashes the same input stream
    // that supplies the staged bytes, before the transaction can publish them.
    tx.execute_batch(
        "CREATE TEMP TABLE lia_materialize_stage (
            byte_offset BIGINT NOT NULL,
            byte_length BIGINT NOT NULL,
            raw_message VARCHAR NOT NULL
        )",
    )?;
    let fingerprint = {
        // Original range coordinates are stable under the workspace lock.
        // Use a second connection so this cursor and the appender can coexist.
        let index = tx.try_clone()?;
        let mut statement = index.prepare(&format!(
            "SELECT byte_offset, byte_length FROM records
             WHERE source_id = ? AND {AT_OR_AFTER_TIMESTAMP} AND {BEFORE_TIMESTAMP}
               AND raw_message IS NULL
             ORDER BY byte_offset",
        ))?;
        let mut targets = statement.query(params![source_id, lower, lower_ns, upper, upper_ns])?;
        let mut next = next_range(&mut targets)?;
        let mut appender =
            tx.appender_to_catalog_and_db("lia_materialize_stage", "temp", "main")?;
        let fingerprint = ingest::visit_payloads(
            path,
            &source.options,
            &source.format,
            known_prefix,
            cancelled,
            |offset, length, raw| {
                if let Some((expected_offset, expected_length)) = next {
                    ensure!(
                        offset <= expected_offset,
                        "Original record coordinates differ from the index"
                    );
                    if offset == expected_offset {
                        ensure!(
                            length == expected_length,
                            "Original record length differs from the index"
                        );
                        staged_bytes = staged_bytes
                            .checked_add(u64::try_from(raw.len())?)
                            .context("Selected payload size exceeds the supported byte count")?;
                        budget.check(staged_bytes, "Decoded payload bytes")?;
                        appender.append_row(params![offset, length, raw])?;
                        next = next_range(&mut targets)?;
                    }
                }
                Ok(())
            },
        )
        .with_context(|| format!("Read original for source {source_id}"))?;
        ensure!(next.is_none(), "Original is missing indexed record ranges");
        appender.flush()?;
        fingerprint
    };
    let revision_batch = ingest::indexed_revision_batch(&tx, source_id, &fingerprint)?
        .context("Original source hash does not match an indexed revision")?;
    ensure!(
        latest_missing_batch <= revision_batch,
        "Original revision does not contain every selected record"
    );
    check_cancelled(cancelled)?;
    let updated = tx.execute(
        "UPDATE records
         SET raw_message = stage.raw_message
         FROM lia_materialize_stage AS stage
         WHERE records.source_id = ?
           AND records.byte_offset = stage.byte_offset
           AND records.byte_length = stage.byte_length
           AND records.raw_message IS NULL",
        [source_id],
    )?;
    let updated = i64::try_from(updated)?;
    ensure!(
        updated == missing,
        "Original record coordinates differ from the index"
    );
    let cached_total = source.cached_records + updated;
    let fully_cached = cached_total == source.records;
    tx.execute(
        "UPDATE sources SET cached_records = ?, materialized = ? WHERE id = ?",
        params![cached_total, fully_cached, source_id],
    )?;
    tx.execute_batch("DROP TABLE lia_materialize_stage")?;
    check_cancelled(cancelled)?;
    tx.commit()?;

    let mut summary = result(updated, staged_bytes, cached_total, fully_cached);
    summary["verified_revision"] = json!({
        "batch_id": revision_batch,
        "sha256": fingerprint.sha256,
        "byte_size": fingerprint.byte_size,
    });
    Ok(summary)
}

pub fn unmaterialize(
    conn: &mut Connection,
    source_id: i64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(source_id > 0, "source ID must be positive");
    ensure!(from < to, "eviction start must precede its end");
    let file_bytes_before = database_file_bytes(conn);
    let tx = conn.transaction()?;
    let source = source(&tx, source_id)?;
    ensure!(
        imprecise_timestamp_window(&tx, source_id, from, to)? == 0,
        "Eviction boundary crosses records with only microsecond precision"
    );
    let [lower, lower_ns] = timestamp_bound(from);
    let [upper, upper_ns] = timestamp_bound(to);
    let (matched, cached, removed_bytes) = tx.query_row(
        &format!(
            "SELECT count(*), count(raw_message),
                coalesce(sum(strlen(raw_message)
                             + coalesce(strlen(parsed_fields), 0)
                             + coalesce(strlen(normalized_message), 0))
                         FILTER (WHERE raw_message IS NOT NULL), 0)::UBIGINT
         FROM records
         WHERE source_id = ? AND {AT_OR_AFTER_TIMESTAMP} AND {BEFORE_TIMESTAMP}"
        ),
        params![source_id, &lower, &lower_ns, &upper, &upper_ns],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, u64>(2)?,
            ))
        },
    )?;
    let cached_after = source.cached_records - cached;
    ensure!(
        cached_after >= 0,
        "Cached record count differs from the stored index"
    );
    if cached > 0 {
        check_cancelled(cancelled)?;
        let removed = tx.execute(
            &format!("UPDATE records SET raw_message = NULL, parsed_fields = NULL, normalized_message = NULL
             WHERE source_id = ? AND {AT_OR_AFTER_TIMESTAMP} AND {BEFORE_TIMESTAMP}
               AND raw_message IS NOT NULL"),
            params![source_id, &lower, &lower_ns, &upper, &upper_ns],
        )?;
        ensure!(
            i64::try_from(removed)? == cached,
            "Cached record count changed during eviction"
        );
        tx.execute(
            "UPDATE sources SET cached_records = ?, materialized = FALSE WHERE id = ?",
            params![cached_after, source_id],
        )?;
        // Verify after preparing the update so a failed check rolls back the
        // whole eviction, and the SHA check is as close as possible to commit.
        ingest::verify_reference_source(
            Path::new(&source.path),
            source.byte_size,
            &source.sha256,
            cancelled,
        )
        .with_context(|| format!("Cannot evict cached evidence for source {source_id}"))?;
        check_cancelled(cancelled)?;
        tx.commit()?;
    } else {
        drop(tx);
    }

    // Update/Delete can leave free blocks inside DuckDB's file. Report actual
    // file length and currently reusable space independently after checkpoint.
    let checkpoint_error = if cached > 0 && conn.path().is_some() {
        conn.execute_batch("CHECKPOINT")
            .err()
            .map(|err| err.to_string())
    } else {
        None
    };
    let reusable_database_bytes = conn
        .query_row(
            "SELECT (free_blocks * block_size)::UBIGINT
             FROM pragma_database_size() WHERE database_name = current_database()",
            [],
            |row| row.get::<_, Option<u64>>(0),
        )
        .ok()
        .flatten();
    Ok(json!({
        "source_id": source_id,
        "from": from,
        "to": to,
        "records": matched,
        "evicted_now": cached,
        "evicted_payload_bytes": removed_bytes,
        "source_cached_records": cached_after,
        "materialized": cached == 0 && source.materialized,
        "database_file_bytes_before": file_bytes_before,
        "database_file_bytes_after": database_file_bytes(conn),
        "reusable_database_bytes": reusable_database_bytes,
        "checkpoint_error": checkpoint_error,
    }))
}

fn database_file_bytes(conn: &Connection) -> Option<u64> {
    fs::metadata(conn.path()?)
        .ok()
        .map(|metadata| metadata.len())
}

struct Budget {
    max_bytes: u64,
    max_total_bytes: u64,
    total_before: u64,
}

impl Budget {
    fn check(&self, bytes: u64, description: &str) -> Result<()> {
        ensure!(
            bytes <= self.max_bytes,
            "{description} ({bytes} bytes) exceed --max-bytes ({} bytes)",
            self.max_bytes
        );
        ensure!(
            self.total_before <= self.max_total_bytes
                && bytes <= self.max_total_bytes - self.total_before,
            "{description} ({bytes} bytes) would exceed --max-total-bytes ({} bytes) with {} bytes already cached",
            self.max_total_bytes,
            self.total_before
        );
        Ok(())
    }
}

fn workspace_cached_payload_bytes(conn: &Connection) -> Result<u64> {
    Ok(conn.query_row(
        "SELECT coalesce(sum(coalesce(strlen(raw_message), 0)
                            + coalesce(strlen(parsed_fields), 0)
                            + coalesce(strlen(normalized_message), 0)), 0)::UBIGINT
         FROM records WHERE raw_message IS NOT NULL",
        [],
        |row| row.get(0),
    )?)
}

fn next_range(rows: &mut Rows<'_>) -> duckdb::Result<Option<(i64, i64)>> {
    rows.next()?
        .map(|row| Ok((row.get(0)?, row.get(1)?)))
        .transpose()
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    ensure!(!cancelled.load(Ordering::Relaxed), "Cache update cancelled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialize_and_evict_match_the_same_nanosecond_window() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        fs::write(
            &path,
            "2026-12-10T03:00:00.000000500Z early\n2026-12-10T03:00:00.000000900Z late\n",
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        ingest::import_with_cancel(
            &mut conn,
            &[path],
            &ingest::ImportOptions::default(),
            &cancelled,
        )?;
        let from = "2026-12-10T03:00:00.000000500Z".parse::<DateTime<Utc>>()?;
        let to = "2026-12-10T03:00:00.000000900Z".parse::<DateTime<Utc>>()?;
        assert_eq!(
            materialize(&mut conn, 1, from, to, 1024, 1024, &cancelled)?["cached_now"],
            1
        );
        let cached: i64 = conn.query_row(
            "SELECT id FROM records WHERE raw_message IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(cached, 1);
        assert_eq!(
            unmaterialize(&mut conn, 1, from, to, &cancelled)?["evicted_now"],
            1
        );
        Ok(())
    }

    use crate::ingest::ImportOptions;
    use std::fs;

    #[test]
    fn promotion_caches_only_missing_ranges_and_keeps_ids_after_a_failed_attempt() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("events.log");
        let original = concat!(
            "2025-03-01T23:59:59Z first day\n",
            "2025-03-02T00:00:00Z second day\n",
            "unknown timestamp\n"
        );
        fs::write(&source, original)?;
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let import = ingest::import(
            &mut db,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        assert_eq!(import.records, 3);

        let inspect = |conn: &Connection| {
            conn.query_row(
                "SELECT r.id, r.batch_id, r.byte_offset, r.raw_message, s.cached_records
                 FROM records r JOIN sources s ON s.id = r.source_id WHERE r.id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
        };
        let before = inspect(&db)?;
        assert_eq!(before, (1, 1, 0, None, 0));

        fs::write(&source, original.replace("first day", "altered  "))?;
        let cancelled = AtomicBool::new(false);
        let from = "2025-03-01T00:00:00Z".parse()?;
        let to = "2025-03-02T00:00:00Z".parse()?;
        assert!(materialize(&mut db, 1, from, to, u64::MAX, u64::MAX, &cancelled).is_err());
        assert_eq!(inspect(&db)?, before);

        fs::write(&source, original)?;
        let promoted = materialize(&mut db, 1, from, to, u64::MAX, u64::MAX, &cancelled)?;
        assert_eq!(promoted["records"], 1);
        assert_eq!(promoted["cached_now"], 1);
        assert_eq!(promoted["materialized"], false);
        assert_eq!(
            inspect(&db)?,
            (1, 1, 0, Some("2025-03-01T23:59:59Z first day".into()), 1)
        );

        let next_day = "2025-03-03T00:00:00Z".parse()?;
        let overlapping = materialize(&mut db, 1, from, next_day, u64::MAX, u64::MAX, &cancelled)?;
        assert_eq!(overlapping["records"], 2);
        assert_eq!(overlapping["cached_now"], 1);
        assert_eq!(overlapping["source_cached_records"], 2);
        assert_eq!(overlapping["materialized"], false);

        fs::remove_file(source)?;
        let repeated = materialize(&mut db, 1, from, next_day, u64::MAX, u64::MAX, &cancelled)?;
        assert_eq!(repeated["records"], 2);
        assert_eq!(repeated["cached_now"], 0);
        assert_eq!(repeated["already_materialized"], true);
        Ok(())
    }

    #[test]
    fn restored_intermediate_revision_can_read_and_cache_only_its_own_prefix() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("events.log");
        let paths = std::slice::from_ref(&path);
        let first = "2025-03-01T00:00:00Z first event\n";
        let second = "2025-03-01T01:00:00Z second event\n";
        let third = "2025-03-01T02:00:00Z third event\n";
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let options = ImportOptions::default();
        let intermediate = format!("{first}{second}");
        for prefix in [
            first.to_owned(),
            intermediate.clone(),
            format!("{intermediate}{third}"),
        ] {
            fs::write(&path, prefix)?;
            ingest::import(&mut db, paths, &options)?;
        }
        fs::write(&path, &intermediate)?;
        let cancelled = AtomicBool::new(false);
        let live = ingest::read_evidence_many(&db, &[3, 1, 2], &cancelled)?;
        assert_eq!(live[0].original_status, "changed");
        assert!(!live[0].payload_available);
        assert_eq!(live[1].original_status, "verified_indexed");
        assert_eq!(live[1].raw_message, first.trim_end());
        assert_eq!(live[1].sha256, live[2].sha256);
        assert_ne!(live[1].sha256, live[1].indexed_sha256);
        assert_eq!(live[2].original_status, "verified_indexed");

        let start = "2025-03-01T00:00:00Z".parse()?;
        let stop = "2025-03-01T02:00:00Z".parse()?;
        let too_far = "2025-03-02T00:00:00Z".parse()?;
        assert!(materialize(&mut db, 1, start, too_far, 1024, 1024, &cancelled).is_err());
        assert_eq!(workspace_cached_payload_bytes(&db)?, 0);
        let cached = materialize(&mut db, 1, start, stop, 1024, 1024, &cancelled)?;
        assert_eq!(cached["cached_now"], 2);
        assert_eq!(cached["verified_revision"]["batch_id"], 2);
        assert_eq!(cached["verified_revision"]["byte_size"], intermediate.len());
        assert_eq!(cached["verified_revision"]["sha256"], live[1].sha256);

        // A restored prefix supports verified reads, but ordinary reference
        // queries still require the source's latest indexed extent.
        assert!(unmaterialize(&mut db, 1, start, stop, &cancelled).is_err());
        fs::remove_file(path)?;
        let cached = ingest::read_evidence_many(&db, &[1, 2, 3], &cancelled)?;
        assert_eq!(cached[0].raw_message, first.trim_end());
        assert_eq!(cached[1].raw_message, second.trim_end());
        assert!(cached[0].materialized && cached[1].materialized);
        assert!(!cached[2].payload_available);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn window_cache_uses_the_verified_indexed_prefix_of_a_growing_original() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let paths = std::slice::from_ref(&path);
        let first = "2025-03-01T23:59:59Z first event\n";
        let second = "2025-03-02T00:00:00Z second event\n";
        let changed = "2025-03-02T00:00:00Z edited event\n";
        let unindexed = "2025-03-03T00:00:00Z unindexed event\n";
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        fs::write(&path, first)?;
        if crate::reference::file_identity(&fs::File::open(&path)?)?.is_none() {
            return Ok(());
        }
        ingest::import(&mut db, paths, &options)?;
        fs::write(&path, format!("{first}{second}"))?;
        ingest::import(&mut db, paths, &options)?;
        fs::write(&path, format!("{first}{changed}{unindexed}"))?;

        let start = "2025-03-01T00:00:00Z".parse()?;
        let midnight = "2025-03-02T00:00:00Z".parse()?;
        let stop = "2025-03-03T00:00:00Z".parse()?;
        let selected = materialize(&mut db, 1, start, midnight, 1024, 1024, &cancelled)?;
        assert_eq!(selected["cached_now"], 1);
        assert_eq!(selected["source_cached_records"], 1);
        assert_eq!(selected["verified_revision"]["batch_id"], 1);
        assert_eq!(selected["verified_revision"]["byte_size"], first.len());
        let bytes = workspace_cached_payload_bytes(&db)?;
        let error = materialize(&mut db, 1, midnight, stop, 1024, 1024, &cancelled).unwrap_err();
        assert!(format!("{error:#}").contains("does not match the indexed prefix"));
        assert_eq!(workspace_cached_payload_bytes(&db)?, bytes);
        assert!(unmaterialize(&mut db, 1, start, midnight, &cancelled).is_err());

        // A different native file can supply a fully verified revision but
        // cannot authenticate the same prefix by coincidence.
        let replacement = dir.path().join("replacement.log");
        fs::write(&replacement, format!("{first}{second}{unindexed}"))?;
        fs::rename(&replacement, &path)?;
        assert!(materialize(&mut db, 1, midnight, stop, 1024, 1024, &cancelled).is_err());
        let records = ingest::read_evidence_many(&db, &[1, 2], &cancelled)?;
        assert_eq!(records[0].raw_message, first.trim_end());
        assert!(records[0].materialized);
        assert!(!records[1].payload_available);
        assert_eq!(workspace_cached_payload_bytes(&db)?, bytes);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn window_cache_can_use_an_older_prefix_when_later_bytes_change_or_shrink() -> Result<()> {
        let first = "2026-12-01T01:00:00Z first event\n";
        let second = "2026-12-02T01:00:00Z second event\n";
        let start = "2026-12-01T00:00:00Z".parse()?;
        let stop = "2026-12-02T00:00:00Z".parse()?;
        let cancelled = AtomicBool::new(false);
        for suffix in [second.replace("second", "edited"), "shortened\n".to_owned()] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("events.log");
            let paths = std::slice::from_ref(&path);
            let mut db = Connection::open_in_memory()?;
            ingest::init(&db)?;
            let options = ImportOptions::default();
            fs::write(&path, first)?;
            if crate::reference::file_identity(&fs::File::open(&path)?)?.is_none() {
                return Ok(());
            }
            ingest::import(&mut db, paths, &options)?;
            fs::write(&path, format!("{first}{second}"))?;
            ingest::import(&mut db, paths, &options)?;
            fs::write(&path, format!("{first}{suffix}"))?;
            let cached = materialize(&mut db, 1, start, stop, 1024, 1024, &cancelled)?;
            assert_eq!(cached["cached_now"], 1);
            assert_eq!(cached["verified_revision"]["batch_id"], 1);
            assert_eq!(cached["verified_revision"]["byte_size"], first.len());
            assert!(unmaterialize(&mut db, 1, start, stop, &cancelled).is_err());
        }
        Ok(())
    }

    #[test]
    fn payload_budgets_and_verified_eviction_hold_across_cached_windows() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("events.log");
        let day_one = "2025-03-01T23:59:59Z α first day";
        let day_two = "2025-03-02T00:00:00Z second day";
        fs::write(&source, format!("{day_one}\n{day_two}\n"))?;
        let mut db = Connection::open(temp.path().join("logs.duckdb"))?;
        ingest::init(&db)?;
        let import = ingest::import(
            &mut db,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
        )?;
        assert_eq!(import.records, 2);

        let cancelled = AtomicBool::new(false);
        let start = "2025-03-01T00:00:00Z".parse()?;
        let midnight = "2025-03-02T00:00:00Z".parse()?;
        let end = "2025-03-03T00:00:00Z".parse()?;
        let rejected = materialize(&mut db, 1, start, midnight, 8, 1024, &cancelled);
        assert!(format!("{:#}", rejected.unwrap_err()).contains("--max-bytes"));
        assert_eq!(workspace_cached_payload_bytes(&db)?, 0);

        let promoted = materialize(&mut db, 1, start, midnight, 1024, 1024, &cancelled)?;
        assert_eq!(promoted["cached_payload_bytes"], day_one.len());
        assert_eq!(promoted["workspace_cached_payload_bytes"], day_one.len());
        let rejected = materialize(&mut db, 1, midnight, end, 1024, 40, &cancelled);
        assert!(format!("{:#}", rejected.unwrap_err()).contains("--max-total-bytes"));
        assert_eq!(workspace_cached_payload_bytes(&db)?, day_one.len() as u64);

        let evicted = unmaterialize(&mut db, 1, start, midnight, &cancelled)?;
        assert_eq!(evicted["evicted_now"], 1);
        assert_eq!(evicted["evicted_payload_bytes"], day_one.len());
        assert_eq!(evicted["source_cached_records"], 0);
        assert!(evicted["database_file_bytes_after"].is_u64());
        assert!(evicted["reusable_database_bytes"].is_u64());
        assert!(evicted["checkpoint_error"].is_null());
        let evidence = ingest::read_evidence_with_cancel(&db, 1, &cancelled)?;
        assert!(!evidence.materialized && evidence.payload_available);
        assert_eq!(evidence.raw_message, day_one);

        materialize(&mut db, 1, midnight, end, 1024, 40, &cancelled)?;
        fs::remove_file(&source)?;
        let rejected = unmaterialize(&mut db, 1, midnight, end, &cancelled);
        assert!(format!("{:#}", rejected.unwrap_err()).contains("Cannot evict cached evidence"));
        let evidence = ingest::read_evidence_with_cancel(&db, 2, &cancelled)?;
        assert!(evidence.materialized && evidence.payload_available);
        assert_eq!(evidence.raw_message, day_two);
        Ok(())
    }

    #[test]
    fn decoded_replacement_bytes_are_checked_before_staging() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("events.log");
        let original = b"2025-03-01T01:00:00Z bad byte: \xff";
        fs::write(&source, original)?;
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let import = ingest::import(&mut db, &[source], &ImportOptions::default())?;
        assert_eq!(import.records, 1);

        let failure = materialize(
            &mut db,
            1,
            "2025-03-01T00:00:00Z".parse()?,
            "2025-03-02T00:00:00Z".parse()?,
            original.len() as u64,
            1024,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(format!("{failure:#}").contains("Decoded payload bytes"));
        assert_eq!(workspace_cached_payload_bytes(&db)?, 0);
        Ok(())
    }
}
