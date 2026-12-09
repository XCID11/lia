use crate::{ingest, query::timestamp_bound};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use duckdb::{Connection, OptionalExt, Rows, params};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub fn materialize(
    conn: &mut Connection,
    source_id: i64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(source_id > 0, "source ID must be positive");
    ensure!(from < to, "materialization start must precede its end");
    let tx = conn.transaction()?;
    let (path, options, sha256, records, cached_records, materialized) = tx
        .query_row(
            "SELECT path, options, sha256, records,
                    CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END,
                    materialized
             FROM sources WHERE id = ?",
            [source_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            },
        )
        .optional()?
        .with_context(|| format!("Unknown source {source_id}"))?;

    let lower = timestamp_bound(from);
    let upper = timestamp_bound(to);
    let selected = tx.query_row(
        "SELECT count(*), count(*) FILTER (WHERE raw_message IS NULL) FROM records
         WHERE source_id = ? AND normalized_timestamp >= ? AND normalized_timestamp < ?",
        params![source_id, &lower, &upper],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    let (matched, missing) = selected;
    let result = |cached_now, cached_total, fully_cached| {
        json!({
            "source_id": source_id,
            "from": from,
            "to": to,
            "records": matched,
            "cached_now": cached_now,
            "source_cached_records": cached_total,
            "materialized": fully_cached,
            "already_materialized": matched > 0 && missing == 0,
        })
    };
    if missing == 0 {
        return Ok(result(0, cached_records, materialized));
    }
    check_cancelled(cancelled)?;

    // Stage just the missing ranges. The source reader hashes the same input stream
    // that supplies the staged bytes, before the transaction can publish them.
    tx.execute_batch(
        "CREATE TEMP TABLE lia_materialize_stage (
            byte_offset BIGINT NOT NULL,
            byte_length BIGINT NOT NULL,
            raw_message VARCHAR NOT NULL
        )",
    )?;
    {
        // Original range coordinates are stable under the workspace lock.
        // Use a second connection so this cursor and the appender can coexist.
        let index = tx.try_clone()?;
        let mut statement = index.prepare(
            "SELECT byte_offset, byte_length FROM records
             WHERE source_id = ? AND normalized_timestamp >= ? AND normalized_timestamp < ?
               AND raw_message IS NULL
             ORDER BY byte_offset",
        )?;
        let mut targets = statement.query(params![source_id, lower, upper])?;
        let mut next = next_range(&mut targets)?;
        let mut appender =
            tx.appender_to_catalog_and_db("lia_materialize_stage", "temp", "main")?;
        ingest::visit_payloads(
            Path::new(&path),
            &options,
            &sha256,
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
    }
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
    let cached_total = cached_records + updated;
    let fully_cached = cached_total == records;
    tx.execute(
        "UPDATE sources SET cached_records = ?, materialized = ? WHERE id = ?",
        params![cached_total, fully_cached, source_id],
    )?;
    tx.execute_batch("DROP TABLE lia_materialize_stage")?;
    check_cancelled(cancelled)?;
    tx.commit()?;

    Ok(result(updated, cached_total, fully_cached))
}

fn next_range(rows: &mut Rows<'_>) -> duckdb::Result<Option<(i64, i64)>> {
    rows.next()?
        .map(|row| Ok((row.get(0)?, row.get(1)?)))
        .transpose()
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    ensure!(
        !cancelled.load(Ordering::Relaxed),
        "Materialization cancelled"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(materialize(&mut db, 1, from, to, &cancelled).is_err());
        assert_eq!(inspect(&db)?, before);

        fs::write(&source, original)?;
        let promoted = materialize(&mut db, 1, from, to, &cancelled)?;
        assert_eq!(promoted["records"], 1);
        assert_eq!(promoted["cached_now"], 1);
        assert_eq!(promoted["materialized"], false);
        assert_eq!(
            inspect(&db)?,
            (1, 1, 0, Some("2025-03-01T23:59:59Z first day".into()), 1)
        );

        let next_day = "2025-03-03T00:00:00Z".parse()?;
        let overlapping = materialize(&mut db, 1, from, next_day, &cancelled)?;
        assert_eq!(overlapping["records"], 2);
        assert_eq!(overlapping["cached_now"], 1);
        assert_eq!(overlapping["source_cached_records"], 2);
        assert_eq!(overlapping["materialized"], false);

        fs::remove_file(source)?;
        let repeated = materialize(&mut db, 1, from, next_day, &cancelled)?;
        assert_eq!(repeated["records"], 2);
        assert_eq!(repeated["cached_now"], 0);
        assert_eq!(repeated["already_materialized"], true);
        Ok(())
    }
}
