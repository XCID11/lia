use anyhow::{Result, bail, ensure};
use chrono::{DateTime, Utc};
use duckdb::{
    Connection, params_from_iter,
    types::{TimeUnit, Value as Param},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

const MAX_PAGE: usize = 200;
const MAX_OFFSET: usize = 1_000_000;
pub(crate) const RECORDS_FROM: &str = "records JOIN sources ON sources.id = records.source_id";
pub(crate) const CONTENT_UNAVAILABLE: &str =
    "Original source content is unavailable for a referenced record";
pub(crate) const REFERENCED_RAW: &str = "lia_reference_raw(sources.path, sources.byte_size,
    sources.compressed, sources.modified_unix_ns, records.byte_offset, records.byte_length,
    COALESCE(CAST(json_extract(sources.options, '$.max_record_bytes') AS BIGINT), 1048576))";

fn raw(required: bool) -> String {
    if required {
        return format!(
            "coalesce(records.raw_message, {REFERENCED_RAW}, error('{CONTENT_UNAVAILABLE}'))"
        );
    }
    format!("coalesce(records.raw_message, {REFERENCED_RAW})")
}

pub(crate) fn referenced_fields(raw: &str) -> String {
    format!(
        "lia_reference_fields({raw}, sources.format, sources.options, coalesce(sources.headers, ''),
         records.truncated OR records.malformed)"
    )
}

fn fields(required: bool) -> String {
    format!(
        "coalesce(records.parsed_fields, {})",
        referenced_fields(&raw(required))
    )
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub text: Option<String>,
    pub source: Option<i64>,
    pub id: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub group: Option<GroupScope>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupScope {
    pub mode: GroupMode,
    pub key_sha256: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GroupMode {
    #[default]
    Normalized,
    Exact,
    Field {
        field: String,
    },
    Pattern {
        pattern: String,
    },
}

impl GroupMode {
    fn display(&self, params: &mut Vec<Param>, required: bool) -> Result<String> {
        Ok(match self {
            Self::Normalized => format!(
                "coalesce(records.normalized_message, lia_reference_normalize({}, sources.options))",
                raw(required)
            ),
            Self::Exact => raw(required),
            Self::Field { field } => {
                ensure!(
                    !field.is_empty() && field.len() <= 256,
                    "field must be 1–256 bytes"
                );
                // Treat the name as one top-level JSON key, including any literal dots.
                params.push(Param::Text(format!("$.{}", serde_json::to_string(field)?)));
                format!("json_extract_string({}, ?)", fields(required))
            }
            Self::Pattern { pattern } => {
                ensure!(
                    !pattern.is_empty() && pattern.len() <= 512,
                    "pattern must be 1–512 bytes"
                );
                regex::Regex::new(pattern)?;
                params.push(Param::Text(pattern.clone()));
                format!("nullif(regexp_extract({}, ?, 0), '')", raw(required))
            }
        })
    }

    fn digest(&self, params: &mut Vec<Param>) -> Result<String> {
        Ok(match self {
            Self::Normalized => {
                "coalesce(records.normalized_sha256, sha256(records.normalized_message))".into()
            }
            Self::Exact => format!("sha256({})", raw(true)),
            Self::Field { .. } | Self::Pattern { .. } => {
                format!("sha256({})", self.display(params, true)?)
            }
        })
    }

    fn needs_content(&self) -> bool {
        !matches!(self, Self::Normalized)
    }
}

impl Search {
    pub fn is_empty(&self) -> bool {
        self.text.is_none()
            && self.source.is_none()
            && self.id.is_none()
            && self.from.is_none()
            && self.to.is_none()
            && self.group.is_none()
    }

    fn table_expression(&self) -> &'static str {
        if self.text.is_some()
            || self
                .group
                .as_ref()
                .is_some_and(|scope| scope.mode.needs_content())
        {
            RECORDS_FROM
        } else {
            "records"
        }
    }

    pub(crate) fn predicate(&self, params: &mut Vec<Param>) -> Result<String> {
        let mut parts = vec!["TRUE".to_owned()];
        let mut content = Vec::new();
        for (value, column) in [(self.source, "source_id"), (self.id, "records.id")] {
            if let Some(value) = value {
                ensure!(value > 0, "record and source IDs must be positive");
                parts.push(format!("{column} = ?"));
                params.push(Param::BigInt(value));
            }
        }
        let from = self
            .from
            .as_deref()
            .map(DateTime::parse_from_rfc3339)
            .transpose()?;
        let to = self
            .to
            .as_deref()
            .map(DateTime::parse_from_rfc3339)
            .transpose()?;
        if let (Some(from), Some(to)) = (from, to) {
            ensure!(from < to, "--from must precede --to");
        }
        for (value, operator) in [(from, ">="), (to, "<")] {
            if let Some(value) = value {
                parts.push(format!("normalized_timestamp {operator} ?"));
                params.push(timestamp_bound(value.to_utc()));
            }
        }
        if let Some(group) = &self.group {
            ensure!(
                group.key_sha256.len() == 64
                    && group
                        .key_sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit()),
                "group key must be a SHA-256 digest"
            );
            if !group.mode.needs_content() {
                parts.push(format!("{} = ?", group.mode.digest(params)?));
                params.push(Param::Text(group.key_sha256.to_ascii_lowercase()));
            }
        }
        if let Some(text) = &self.text {
            ensure!(
                !text.is_empty() && text.len() <= 4096,
                "search text must be 1–4096 bytes"
            );
            content.push(format!("contains(lower({}), lower(?))", raw(true)));
            params.push(Param::Text(text.clone()));
        }
        if let Some(group) = &self.group
            && group.mode.needs_content()
        {
            content.push(format!("{} = ?", group.mode.digest(params)?));
            params.push(Param::Text(group.key_sha256.to_ascii_lowercase()));
        }
        // Rows outside the indexed scope never require the original source.
        if !content.is_empty() {
            return Ok(format!(
                "CASE WHEN ({}) THEN ({}) ELSE false END",
                parts.join(" AND "),
                content.join(" AND ")
            ));
        }
        Ok(parts.join(" AND "))
    }
}

pub(crate) fn timestamp_bound(timestamp: DateTime<Utc>) -> Param {
    // The index has microsecond precision. Rounding the inclusive lower and
    // exclusive upper bounds up preserves comparisons with indexed values.
    let extra = i64::from(!timestamp.timestamp_subsec_nanos().is_multiple_of(1000));
    Param::Timestamp(TimeUnit::Microsecond, timestamp.timestamp_micros() + extra)
}

pub fn page(items: &mut Vec<Value>, limit: usize, offset: usize) -> Value {
    let truncated = items.len() > limit;
    items.truncate(limit);
    json!({"items": items, "truncated": truncated, "next_offset": truncated.then_some(offset + limit)})
}

fn check_page(limit: usize, offset: usize) -> Result<()> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "limit must be 1–{MAX_PAGE}"
    );
    ensure!(offset <= MAX_OFFSET, "offset must be at most {MAX_OFFSET}");
    Ok(())
}

pub fn records(
    conn: &Connection,
    search: &Search,
    limit: usize,
    offset: usize,
    timeline: bool,
) -> Result<Value> {
    check_page(limit, offset)?;
    let mut params = Vec::new();
    let filter = search.predicate(&mut params)?;
    let timeline_filter = if timeline {
        "AND normalized_timestamp IS NOT NULL"
    } else {
        ""
    };
    let order = if timeline {
        "normalized_timestamp, records.id"
    } else {
        "records.id"
    };
    let raw = raw(false);
    let fields = fields(false);
    let selection_from = search.table_expression();
    let mut statement = conn.prepare(&format!(
        "WITH selected AS MATERIALIZED (
           SELECT records.id FROM {selection_from}
           WHERE {filter} {timeline_filter}
           ORDER BY {order} LIMIT {} OFFSET {offset}
         )
         SELECT records.id, source_id, path, start_line, end_line,
                strftime(normalized_timestamp, '%Y-%m-%dT%H:%M:%S.%fZ'),
                original_timestamp, LEFT({raw}, 2049), truncated, records.batch_id,
                LEFT({fields}, 4097)
         FROM {RECORDS_FROM} SEMI JOIN selected ON selected.id = records.id
         ORDER BY {order}",
        limit + 1
    ))?;
    let mut rows = statement.query_map(params_from_iter(params), |row| {
        let (raw, excerpt_truncated) = bounded(row.get(7)?, 2048);
        let (fields, fields_truncated) = bounded(row.get(10)?, 4096);
        Ok(json!({
            "id": row.get::<_, i64>(0)?,
            "source_id": row.get::<_, i64>(1)?,
            "path": row.get::<_, String>(2)?,
            "start_line": row.get::<_, i64>(3)?,
            "end_line": row.get::<_, i64>(4)?,
            "timestamp": row.get::<_, Option<String>>(5)?,
            "original_timestamp": row.get::<_, Option<String>>(6)?,
            "raw": raw,
            "raw_available": raw.is_some(),
            "raw_truncated": raw.is_some() && (row.get::<_, bool>(8)? || excerpt_truncated),
            "batch_id": row.get::<_, i64>(9)?,
            "parsed_fields": fields.filter(|_| !fields_truncated).and_then(|text| serde_json::from_str::<Value>(&text).ok()),
            "parsed_fields_truncated": fields_truncated,
        }))
    })?.collect::<duckdb::Result<Vec<_>>>()?;
    Ok(page(&mut rows, limit, offset))
}

pub fn groups(
    conn: &Connection,
    search: &Search,
    mode: &GroupMode,
    limit: usize,
    offset: usize,
) -> Result<Value> {
    check_page(limit, offset)?;
    let mut params = Vec::new();
    let key = mode.digest(&mut params)?;
    let filter = search.predicate(&mut params)?;
    let (from_clause, materialized) = if mode.needs_content() {
        // Keep payload-dependent grouping behind the user's scope filters.
        (RECORDS_FROM, "MATERIALIZED ")
    } else {
        (search.table_expression(), "")
    };
    let mut statement = conn.prepare(&format!(
        "WITH members AS {materialized}(
           SELECT {key} AS group_key, records.id, normalized_timestamp, source_id
           FROM {from_clause} WHERE {filter}
         )
         SELECT group_key, count(*) AS tally, min(id) AS sample,
                strftime(min(normalized_timestamp), '%Y-%m-%dT%H:%M:%S.%fZ'),
                strftime(max(normalized_timestamp), '%Y-%m-%dT%H:%M:%S.%fZ'),
                count(DISTINCT source_id)
         FROM members WHERE group_key IS NOT NULL GROUP BY group_key
         ORDER BY tally DESC, sample LIMIT {} OFFSET {offset}",
        limit + 1
    ))?;
    let mut rows = statement
        .query_map(params_from_iter(params), |row| {
            Ok(json!({
                "key_sha256": row.get::<_, String>(0)?,
                "count": row.get::<_, i64>(1)?,
                "representative_id": row.get::<_, i64>(2)?,
                "first_seen": row.get::<_, Option<String>>(3)?,
                "last_seen": row.get::<_, Option<String>>(4)?,
                "source_count": row.get::<_, i64>(5)?,
            }))
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;

    // Aggregate compact keys first and resolve labels for just the returned buckets.
    let representatives: Vec<i64> = rows
        .iter()
        .take(limit)
        .filter_map(|row| row["representative_id"].as_i64())
        .collect();
    let mut previews = group_previews(conn, mode, &representatives)?;
    for row in rows.iter_mut().take(limit) {
        let (key, truncated) = row["representative_id"]
            .as_i64()
            .and_then(|id| previews.remove(&id))
            .unwrap_or_default();
        row["key"] = json!(key);
        row["key_truncated"] = json!(truncated);
    }

    let mut result = page(&mut rows, limit, offset);
    result["grouping"] = serde_json::to_value(mode)?;
    Ok(result)
}

fn group_previews(
    conn: &Connection,
    mode: &GroupMode,
    ids: &[i64],
) -> Result<HashMap<i64, (Option<String>, bool)>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut params = Vec::new();
    let display = mode.display(&mut params, false)?;
    let placeholders: Vec<_> = ids.iter().map(|_| "?").collect();
    params.extend(ids.iter().copied().map(Param::BigInt));
    let mut statement = conn.prepare(&format!(
        "SELECT records.id, LEFT({display}, 513)
         FROM {RECORDS_FROM} WHERE records.id IN ({}) ORDER BY records.id",
        placeholders.join(", ")
    ))?;
    Ok(statement
        .query_map(params_from_iter(params), |row| {
            Ok((row.get(0)?, bounded(row.get(1)?, 512)))
        })?
        .collect::<duckdb::Result<_>>()?)
}

fn bounded(text: Option<String>, max_chars: usize) -> (Option<String>, bool) {
    let Some(mut text) = text else {
        return (None, false);
    };
    if let Some((end, _)) = text.char_indices().nth(max_chars) {
        text.truncate(end);
        return (Some(text), true);
    }
    (Some(text), false)
}

pub fn sources(conn: &Connection, limit: usize, offset: usize) -> Result<Value> {
    check_page(limit, offset)?;
    let mut statement = conn.prepare(&format!(
        "SELECT id, path, format, sha256, compressed, byte_size, records, batch_id,
                filtered, parse_failures, unknown_timestamps, oversized_records, materialized,
                CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END
         FROM sources
         ORDER BY sources.id LIMIT {} OFFSET {offset}",
        limit + 1
    ))?;
    let mut rows = statement
        .query_map([], |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "path": row.get::<_, String>(1)?,
                "format": row.get::<_, String>(2)?,
                "sha256": row.get::<_, String>(3)?,
                "compressed": row.get::<_, bool>(4)?,
                "bytes": row.get::<_, i64>(5)?,
                "records": row.get::<_, i64>(6)?,
                "batch_id": row.get::<_, i64>(7)?,
                "filtered": row.get::<_, i64>(8)?,
                "parse_failures": row.get::<_, i64>(9)?,
                "unknown_timestamps": row.get::<_, i64>(10)?,
                "oversized_records": row.get::<_, i64>(11)?,
                "materialized": row.get::<_, bool>(12)?,
                "cached_records": row.get::<_, i64>(13)?,
            }))
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    Ok(page(&mut rows, limit, offset))
}

pub fn overview(conn: &Connection) -> Result<Value> {
    Ok(conn.query_row(
        "SELECT (SELECT count(*) FROM records), (SELECT count(*) FROM sources),
                count(*), coalesce(sum(filtered), 0)::BIGINT, coalesce(sum(parse_failures), 0)::BIGINT,
                coalesce(sum(unknown_timestamps), 0)::BIGINT, coalesce(sum(oversized_records), 0)::BIGINT
         FROM import_batches",
        [],
        |row| Ok(json!({
            "records": row.get::<_, i64>(0)?,
            "sources": row.get::<_, i64>(1)?,
            "batches": row.get::<_, i64>(2)?,
            "filtered": row.get::<_, i64>(3)?,
            "parse_failures": row.get::<_, i64>(4)?,
            "unknown_timestamps": row.get::<_, i64>(5)?,
            "oversized_records": row.get::<_, i64>(6)?,
        }))
    )?)
}

pub fn classification_scope(
    conn: &Connection,
    search: &Search,
    allow_all: bool,
) -> Result<(i64, i64)> {
    ensure!(
        !search.is_empty() || allow_all,
        "specify a filter or explicitly choose --all"
    );
    let mut params = Vec::new();
    let predicate = search.predicate(&mut params)?;
    let from_clause = search.table_expression();
    let (batch, count) = conn.query_row(
        &format!("SELECT (SELECT coalesce(max(id), 0) FROM import_batches), count(*) FROM {from_clause} WHERE {predicate}"),
        params_from_iter(params),
        |row| Ok((row.get(0)?, row.get(1)?))
    )?;
    if count == 0 {
        bail!("classification scope matches no records");
    }
    Ok((batch, count))
}

/// Record IDs are allocated in import order within a source revision.
pub fn neighbors(conn: &Connection, id: i64, source_id: i64, radius: i64) -> Result<Vec<Value>> {
    let raw = raw(false);
    let mut statement = conn.prepare(&format!(
        "SELECT records.id, start_line, end_line, LEFT({raw}, 2049), truncated
         FROM {RECORDS_FROM} WHERE source_id = ? AND records.id BETWEEN ? AND ? AND records.id <> ?
         ORDER BY records.id",
    ))?;
    Ok(statement
        .query_map(
            [
                source_id,
                id.saturating_sub(radius),
                id.saturating_add(radius),
                id,
            ],
            |row| {
                let (raw, excerpt_truncated) = bounded(row.get(3)?, 2048);
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "start_line": row.get::<_, i64>(1)?,
                    "end_line": row.get::<_, i64>(2)?,
                    "raw": raw,
                    "raw_available": raw.is_some(),
                    "raw_truncated": raw.is_some() && (row.get::<_, bool>(4)? || excerpt_truncated),
                }))
            },
        )?
        .collect::<duckdb::Result<Vec<_>>>()?)
}

pub fn validate_evidence(conn: &Connection, ids: &[i64]) -> Result<()> {
    ensure!(ids.len() <= 100, "at most 100 evidence IDs may be provided");
    let mut statement = conn.prepare("SELECT count(*) FROM records WHERE id = ?")?;
    for id in ids {
        let count: i64 = statement.query_row([id], |row| row.get(0))?;
        ensure!(count == 1, "evidence record {id} does not exist");
    }
    Ok(())
}
