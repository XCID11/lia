//! Compare clocks before committing an import. A record ID, line number or
//! successful field parse says nothing about chronological order.
use super::{ImportOptions, Parsed, ParsedSource, Parser, ScopeReplacement};
use anyhow::Result;
use duckdb::{Connection, OptionalExt, params, params_from_iter, types::Value as Param};
use serde::Serialize;
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::Path, sync::atomic::AtomicBool};

// Deliberately outside ImportOptions: neither a tool call nor stored parser
// settings can opt the operator into losing an index on a later import.
pub(super) fn operator_allows(id: i64) -> bool {
    permitted(
        id,
        std::env::var("LIA_ALLOW_TIMESTAMP_LOSS").ok().as_deref(),
    )
}

fn permitted(id: i64, setting: Option<&str>) -> bool {
    id > 0 && setting.is_some_and(|s| s == id.to_string())
}

#[derive(Debug, Serialize)]
pub(super) struct Loss {
    start_line: i64,
    clock: &'static str,
    guidance: &'static str,
}

impl std::fmt::Display for Loss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Timestamp coverage loss: line {} would lose {}. No changes committed. {}",
            self.start_line, self.clock, self.guidance
        )
    }
}

impl std::error::Error for Loss {}

pub(super) fn native_loss(
    parser: &Parser,
    message: &str,
    native: &Parsed,
    proposed: &Parsed,
    start_line: i64,
) -> Option<Loss> {
    let clock = if native.normalized_timestamp.is_some() && proposed.normalized_timestamp.is_none()
    {
        "UTC"
    } else if native.local_timestamp.is_some() && proposed.local_timestamp.is_none() {
        "local time"
    } else {
        return None;
    };
    // A missing clock may itself have excluded this record from a time
    // window. Test the intended selection with the usable clock as well.
    if !parser.matches(message, native.normalized_timestamp)
        && !parser.matches(message, proposed.normalized_timestamp)
    {
        return None;
    }
    Some(Loss {
        start_line,
        clock,
        guidance: "Native parsing reads this clock. Preview the same filters with options.parser omitted (options={} for defaults). Use the literal key for timestamp_field. A leading slash is part of the key.",
    })
}

// A format or record boundary override can hide clocks from both parsers
// when they inspect the same frames. Replay default framing against the
// staged index, including records omitted by a failed time filter.
pub(super) fn check_framing(
    conn: &Connection,
    target: i64,
    path: &Path,
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<()> {
    let defaults = ImportOptions::default();
    let changed_boundaries = options
        .parser
        .as_ref()
        .is_some_and(|p| p.record_start.is_some())
        || options.max_record_bytes < defaults.max_record_bytes;
    if options.format.is_none() && !changed_boundaries {
        return Ok(());
    }
    let native = Parser::new(&ImportOptions {
        contains: options.contains.clone(),
        regex: options.regex.clone(),
        since: options.since,
        until: options.until,
        ..defaults
    })?;
    // Some custom formats are necessary precisely because default framing
    // fails. Only a successfully decoded clock proves a loss.
    let file = File::open(path)?;
    if let Ok(mut source) = ParsedSource::open(file, path, &native, cancelled) {
        if !changed_boundaries && options.format == Some(source.frames.format) {
            return Ok(());
        }
        let mut statement = conn.prepare(
            "SELECT byte_offset, normalized_timestamp IS NOT NULL, local_timestamp IS NOT NULL
             FROM records WHERE source_id=? ORDER BY byte_offset",
        )?;
        let mut indexed = statement.query_map([target], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })?;
        let mut next = indexed.next().transpose()?;
        let mut frame = super::Frame::default();
        while let Ok(true) = source.frames.next(&mut frame, cancelled) {
            if frame.malformed || frame.truncated {
                continue;
            }
            let message = super::decode_message(&frame.bytes, false);
            let parsed = native.parse(
                &message,
                source.frames.format,
                source.headers.as_deref(),
                false,
            );
            if !native.matches(&message, parsed.normalized_timestamp) {
                continue;
            }
            while next.is_some_and(|(offset, _, _)| offset < frame.byte_offset) {
                next = indexed.next().transpose()?;
            }
            let (_, utc, local) = next
                .filter(|(offset, _, _)| *offset == frame.byte_offset)
                .unwrap_or_default();
            let clock = if parsed.normalized_timestamp.is_some() && !utc {
                "UTC"
            } else if parsed.local_timestamp.is_some() && !local {
                "local time"
            } else {
                continue;
            };
            return Err(Loss {
                start_line: frame.start_line, clock,
                guidance: "Default framing reads this clock. Preview with the same filters and omit format, parser and max_record_bytes.",
            }.into());
        }
    }
    super::check_cancelled(cancelled)
}

pub(super) fn check_replacement(
    conn: &Connection,
    replacement: &ScopeReplacement,
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<()> {
    // Compare the actual staged clocks of the same original, including
    // relocated files. Comparing totals alone can hide a loss on one record
    // behind a newly parsed clock on another.
    let Some((stored, digest, bytes, appended_path)) = conn
        .query_row(
            "SELECT old.options, old.sha256, old.byte_size,
                    CASE WHEN old.byte_size<proposed.byte_size THEN proposed.path END
             FROM sources old JOIN sources proposed
             ON old.sha256=proposed.sha256 OR old.byte_size<proposed.byte_size
             WHERE old.id=? AND proposed.id=? AND NOT old.archived",
            params![replacement.previous_source_id, replacement.source_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(());
    };
    let prior: ImportOptions = serde_json::from_str(&stored)?;
    if super::parsing_matches(&prior, options) {
        return Ok(());
    }
    // A narrower selector can legitimately omit whole records. Test time
    // bounds against prior clocks so a failed parse cannot hide the loss.
    let same_content = (options.contains.is_none() || options.contains == prior.contains)
        && (options.regex.is_none() || options.regex == prior.regex);
    // When both filters change, an absent staged row might have failed
    // either test. Do not credit its absence to a narrower text selector.
    let timed = options.since.is_some() || options.until.is_some();
    let mut scope = vec!["source_id=?".to_owned()];
    let mut args = vec![Param::BigInt(replacement.previous_source_id)];
    crate::query::append_time_bounds(
        &mut scope,
        &mut args,
        (options.since, options.until),
        (None, None),
    );
    args.extend([
        Param::BigInt(replacement.source_id),
        Param::Boolean(same_content || timed),
    ]);
    let lost = conn.query_row(
        &format!("SELECT old.start_line, old.normalized_timestamp IS NOT NULL AND proposed.normalized_timestamp IS NULL
         FROM (SELECT * FROM records WHERE {}) old LEFT JOIN records proposed
         ON proposed.source_id=? AND proposed.byte_offset=old.byte_offset
         WHERE (? OR proposed.id IS NOT NULL)
         AND ((old.normalized_timestamp IS NOT NULL AND proposed.normalized_timestamp IS NULL)
           OR (old.local_timestamp IS NOT NULL AND proposed.local_timestamp IS NULL))
         ORDER BY old.byte_offset LIMIT 1", scope.join(" AND ")),
        params_from_iter(args),
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
    ).optional()?;
    if let Some((start_line, utc)) = lost {
        if let Some(path) = appended_path {
            // A parser change may coincide with an append. Verify the old
            // bytes before comparing offsets. A rotated file is independent.
            let mut hash = super::HashReader::new(File::open(path)?)?;
            let mut remaining = u64::try_from(bytes)?;
            let mut buffer = vec![0; super::INPUT_BUFFER];
            while remaining > 0 {
                super::check_cancelled(cancelled)?;
                let size = remaining.min(buffer.len() as u64) as usize;
                hash.read_exact(&mut buffer[..size])?;
                remaining -= size as u64;
            }
            if hash.finish_extent(u64::try_from(bytes)?)?.sha256 != digest {
                return Ok(());
            }
        }
        return Err(Loss {
            start_line,
            clock: if utc { "UTC" } else { "local time" },
            guidance: if timed && !same_content {
                "The previous index was retained. The text filter and missing clock cannot be distinguished. Change the parser with the original filters, verify the timeline, then apply the new filters."
            } else {
                "The previous index was retained. Preview its registered parser by omitting options. Preserve its clock settings and verify coverage with lia_sources timeline=true."
            },
        }.into());
    }
    Ok(())
}

pub(super) fn coverage(
    conn: &Connection,
    source: i64,
    records: i64,
    allow_loss: bool,
) -> Result<Value> {
    // Scan the final index, not the batch counters (which include excluded
    // rows and may omit already indexed rows on extensions or cache hits).
    let (utc, local): (i64, i64) = conn.query_row(
        "SELECT count(normalized_timestamp), count(local_timestamp) FROM records WHERE source_id=?",
        [source],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut result = json!({"records":records,"utc":utc,"local":local});
    if allow_loss {
        result["operator_allows_timestamp_loss"] = json!(true);
    }
    let guidance = match (records, utc, local) {
        (0, _, _) => {
            "No indexed records. Check import filters and the preview before inferring absence."
        }
        (_, 0, 0) => {
            "No usable timestamp index. File order cannot establish chronology. Preview a timestamp field or format before making time-based claims."
        }
        (_, 0, _) => {
            "UTC is unknown. Use sort=local_timestamp with this source alone. Check local coverage before drawing conclusions."
        }
        _ if utc < records => {
            "UTC coverage is partial. Inspect lia_sources timeline=true before drawing conclusions about order or absence."
        }
        _ => return Ok(result),
    };
    result["guidance"] = json!(guidance);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        architecture::with_features,
        ingest::{self, ImportPaths, InventorySelection, PREVIEW_CHECKED_RECORDS},
        inventory,
    };
    use std::{fs, sync::atomic::AtomicBool};

    fn field(name: &str) -> Result<ImportOptions> {
        Ok(serde_json::from_value(
            json!({"parser":{"type":"native","timestamp_field":name}}),
        )?)
    }

    #[test]
    fn forcing_plain_text_cannot_hide_a_native_local_clock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.csv");
        fs::write(&path, "reading,time\n25,2024-12-05 11:00:11.01010101\n")?;
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let options = ImportOptions {
            format: Some(ingest::LogFormat::Text),
            ..Default::default()
        };
        let err = ingest::import(&mut db, &[path], &options).unwrap_err();
        assert_eq!(err.downcast_ref::<Loss>().unwrap().clock, "local time");
        Ok(())
    }

    #[test]
    fn default_frames_compare_each_selected_record_including_truncations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.jsonl");
        let inputs = std::slice::from_ref(&path);
        let stamp = "2024-01-01T00:00:00Z";
        fs::write(
            &path,
            format!(
                "{}\n{}\n",
                json!({"time":stamp}),
                json!({"time":stamp,"v":"x".repeat(90)})
            ),
        )?;
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let mut options = ImportOptions {
            max_record_bytes: 48,
            contains: Some("xxxx".to_owned()),
            since: Some("2023-12-31T00:00:00Z".parse()?),
            ..Default::default()
        };
        for filtered in [true, false] {
            if !filtered {
                options.contains = None;
                options.since = None;
            }
            let error = ingest::import(&mut db, inputs, &options).unwrap_err();
            assert_eq!(error.downcast_ref::<Loss>().unwrap().start_line, 2);
        }
        let summary = ingest::import(&mut db, inputs, &Default::default())?;
        assert_eq!(summary.batch_id, Some(1));
        assert_eq!(summary.records, 2);
        Ok(())
    }

    #[test]
    fn changing_parser_on_an_append_protects_only_verified_original_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.jsonl");
        let inputs = std::slice::from_ref(&path);
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let row = "{\"sensor_clock\":\"2025-10-01T12:33:05Z\"}\n";
        fs::write(&path, row)?;
        ingest::import(&mut db, inputs, &field("sensor_clock")?)?;
        fs::write(&path, row.repeat(2))?;
        let default = ImportOptions::default();
        assert!(
            ingest::import(&mut db, inputs, &default)
                .unwrap_err()
                .is::<Loss>()
        );
        fs::write(
            &path,
            "{\"event\":\"different log with an independent scope\"}\n",
        )?;
        assert_eq!(ingest::import(&mut db, inputs, &default)?.records, 1);
        Ok(())
    }

    #[test]
    fn loss_beyond_preview_rolls_back_even_if_a_time_filter_hides_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("events.jsonl");
        let inputs = std::slice::from_ref(&path);
        let stamp = "2025-12-05T09:10:11.000000701Z";
        let matching = format!("{}\n", json!({"time":stamp,"other":stamp}));
        fs::write(
            &path,
            matching.repeat(PREVIEW_CHECKED_RECORDS) + &json!({"time":stamp}).to_string(),
        )?;
        let mut options = field("other")?;
        options.since = Some(stamp.parse()?);
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let cancelled = AtomicBool::new(false);
        let sample = ingest::preview_import(&path, &options, &cancelled)?;
        assert_eq!(sample["timestamp_validation"]["blocking"], false);
        let err = ingest::import(&mut db, inputs, &options).unwrap_err();
        assert!(err.to_string().starts_with("Timestamp coverage loss: "));
        assert_eq!(
            err.downcast_ref::<Loss>().unwrap().start_line,
            PREVIEW_CHECKED_RECORDS as i64 + 1
        );
        let rows: i64 = db.query_row("SELECT count(*) FROM records", [], |row| row.get(0))?;
        assert_eq!(rows, 0);
        with_features("none", || {
            let result = ingest::import(&mut db, inputs, &options)?;
            assert_eq!(result.records, PREVIEW_CHECKED_RECORDS as i64);
            Ok(())
        })
    }

    #[test]
    fn simultaneous_text_and_time_filters_cannot_hide_a_lost_custom_clock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.jsonl");
        fs::write(&path, r#"{"ts_a":"2024-01-01T00:00:00Z","v":"t"}"#)?;
        let db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(&db, &[path], &Default::default(), &cancelled)?;
        let index =
            |options| inventory::index_with_options(&db, 1, Some(options), false, &cancelled);
        let indexed = index(field("ts_a")?)?;
        let stored = inventory::file_entry(&db, 1)?.1;
        let mut options = field("ts_b")?;
        options.contains = Some("ts_a".into());
        options.since = Some("2023-12-31T00:00:00Z".parse()?);
        assert!(index(options.clone()).unwrap_err().is::<Loss>());
        assert_eq!(inventory::file_entry(&db, 1)?.1, stored);
        options.parser = field("ts_a")?.parser;
        let kept = index(options)?;
        assert_eq!(kept["source_id"], indexed["source_id"]);
        assert_eq!(kept["timestamp_coverage"]["utc"], 1);
        Ok(())
    }

    #[test]
    fn replacing_custom_clocks_preserves_each_record_and_inventory_options() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sensor.jsonl");
        let local = "2024-01-31T23:59:59.123456789";
        let absolute = format!("{local}Z");
        let cancelled = AtomicBool::new(false);
        for (prior, next) in [
            (json!({"a":local}), json!({"b":local})),
            (
                json!({"a":absolute,"b":local}),
                json!({"a":absolute,"b":absolute}),
            ),
        ] {
            fs::write(&path, format!("{prior}\n{next}\n"))?;
            let db = Connection::open_in_memory()?;
            ingest::init(&db)?;
            inventory::refresh(
                &db,
                std::slice::from_ref(&path),
                &Default::default(),
                &cancelled,
            )?;
            let index =
                |opts, replace| inventory::index_with_options(&db, 1, opts, replace, &cancelled);
            let before = index(Some(field("a")?), false)?;
            let stored = inventory::file_entry(&db, 1)?.1;
            let err = index(Some(field("b")?), true).unwrap_err();
            let loss = err.downcast_ref::<Loss>().expect("expected rollback");
            assert_eq!(loss.start_line, 1);
            assert_eq!(
                loss.clock,
                if prior["a"] == local {
                    "local time"
                } else {
                    "UTC"
                }
            );
            assert_eq!(stored, inventory::file_entry(&db, 1)?.1);
            if prior["a"] == absolute {
                let mut shifted = field("b")?;
                shifted.since = Some(absolute.parse()?);
                assert!(index(Some(shifted), false).unwrap_err().is::<Loss>());
            }
            let stable: (i64, i64, i64, i16) = db.query_row(
                "SELECT (SELECT count(*) FROM sources WHERE active),
                    (SELECT count(*) FROM import_batches), (SELECT count(*) FROM records),
                    (SELECT local_submicro_ns FROM records WHERE id=1)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            assert_eq!(stable, (1, 1, 2, 789));
            let reused = index(None, false)?;
            assert_eq!(reused["source_id"], before["source_id"]);
            assert_eq!(reused["timestamp_coverage"], before["timestamp_coverage"]);
            assert_eq!(reused["timestamp_coverage"]["records"], 2);
            with_features("none", || -> Result<()> {
                let changed = index(Some(field("b")?), true)?;
                assert_eq!(changed["source_id"], 2);
                assert!(changed.get("timestamp_coverage").is_none());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn operator_override_is_scoped_and_not_persisted_in_options() -> Result<()> {
        for invalid in [None, Some("true"), Some("all"), Some("2"), Some("1,2")] {
            assert!(!permitted(1, invalid));
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("sensor.jsonl");
        fs::write(&path, r#"{"time":"2024-01-31T23:59:59.123456789Z"}"#)?;
        let mut db = Connection::open_in_memory()?;
        ingest::init(&db)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(
            &db,
            std::slice::from_ref(&path),
            &Default::default(),
            &cancelled,
        )?;
        let mut proposed = field("other")?;
        proposed.replace_scope = true;
        let (receipt, _) = ingest::import_selected(
            &mut db,
            ImportPaths::Registered(&path),
            &proposed,
            &cancelled,
            Some(InventorySelection {
                id: 1,
                path: &path,
                persist_options: true,
                allow_timestamp_loss: permitted(1, Some("1")),
            }),
        )?;
        let coverage = receipt.timestamp_coverage.unwrap();
        assert_eq!(coverage["operator_allows_timestamp_loss"], true);
        assert!(
            coverage["guidance"]
                .as_str()
                .unwrap()
                .contains("No usable timestamp")
        );
        assert_eq!(
            inventory::file_entry(&db, 1)?.1,
            serde_json::to_string(&proposed)?
        );
        assert!(
            ingest::import(&mut db, &[path], &proposed)
                .unwrap_err()
                .is::<Loss>()
        );
        Ok(())
    }
}
