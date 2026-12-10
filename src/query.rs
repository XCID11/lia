use anyhow::{Result, ensure};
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
const MAX_MEMBERSHIP_RANGES: usize = 1_000_000;
const FIELD_PREVIEW_BYTES: usize = 8192;
const KNOWN_UNPARSED: &str = "(records.malformed OR records.parse_failed IS TRUE)";
pub(crate) const CURRENT_SOURCE: &str = "sources.active AND NOT sources.archived";
pub(crate) const RECORDS_FROM: &str = "records JOIN sources ON sources.id = records.source_id";
pub(crate) const CONTENT_UNAVAILABLE: &str =
    "Original source content is unavailable for a referenced record";
const REFERENCE_ARGS: &str = "sources.path, sources.byte_size,
    sources.compressed, coalesce(sources.modified_unix_ns, 0::BIGINT), records.byte_offset, records.byte_length,
    COALESCE(CAST(json_extract(sources.options, '$.max_record_bytes') AS BIGINT), 1048576),
    sources.sha256, coalesce(sources.file_identity, '')";
const SOURCE_AVAILABLE: &str =
    "lia_reference_preview(sources.path, sources.byte_size, sources.compressed,
        coalesce(sources.modified_unix_ns, 0::BIGINT), 0::BIGINT, 0::BIGINT, 1::BIGINT,
        sources.sha256, coalesce(sources.file_identity, ''), 1::BIGINT) IS NOT NULL";

fn preview(chars: usize) -> String {
    format!(
        "coalesce(left(records.raw_message, {chars}),
             lia_reference_preview({REFERENCE_ARGS}, {chars}::BIGINT))"
    )
}

fn text_match(text: &str, params: &mut Vec<Param>, require_original: bool) -> String {
    params.push(Param::Text(text.to_owned()));
    if !text.is_ascii() {
        return format!("contains(lower({}), lower(?))", raw(require_original));
    }
    params.push(Param::Text(text.to_owned()));
    format!(
        "coalesce(contains(lower(records.raw_message), lower(?)),
          lia_reference_contains({REFERENCE_ARGS}, ?){})",
        unavailable_error(require_original)
    )
}

fn unavailable_error(require_original: bool) -> String {
    if require_original {
        format!(", error('{CONTENT_UNAVAILABLE}')")
    } else {
        String::new()
    }
}

fn raw(required: bool) -> String {
    format!(
        "coalesce(records.raw_message, lia_reference_raw({REFERENCE_ARGS}){})",
        unavailable_error(required)
    )
}

pub(crate) fn referenced_fields(raw: &str) -> String {
    format!(
        "lia_reference_fields({raw}, sources.format, sources.options, coalesce(sources.headers, ''),
         records.truncated OR records.malformed)"
    )
}

fn fields(required: bool) -> String {
    format!(
        "CASE WHEN NOT {KNOWN_UNPARSED} THEN coalesce(records.parsed_fields, {}) END",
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

    fn digest(&self, params: &mut Vec<Param>, required: bool) -> Result<String> {
        let digest = match self {
            Self::Normalized => {
                let referenced_digest =
                    format!("lia_reference_normalized_sha256({REFERENCE_ARGS}, sources.options)");
                let referenced_digest = if required {
                    format!("coalesce({referenced_digest}, error('{CONTENT_UNAVAILABLE}'))")
                } else {
                    referenced_digest
                };
                format!(
                    "coalesce(records.normalized_sha256, sha256(records.normalized_message),
                        CASE WHEN records.raw_message IS NOT NULL
                          THEN sha256(lia_reference_normalize(records.raw_message, sources.options))
                          ELSE {referenced_digest}
                        END)"
                )
            }
            Self::Exact => {
                format!(
                    "coalesce(sha256(records.raw_message),
                         lia_reference_exact_sha256({REFERENCE_ARGS}){})",
                    unavailable_error(required)
                )
            }
            _ => format!("sha256({})", self.display(params, required)?),
        };
        // A captured prefix cannot prove equality of complete records.
        Ok(format!("CASE WHEN NOT records.truncated THEN {digest} END"))
    }

    fn needs_original(&self) -> String {
        let extra = match self {
            Self::Normalized => {
                "AND records.normalized_sha256 IS NULL AND records.normalized_message IS NULL"
            }
            Self::Field { .. } => "AND records.parsed_fields IS NULL",
            _ => "",
        };
        let parsed = if matches!(self, Self::Field { .. }) {
            format!("AND NOT {KNOWN_UNPARSED}")
        } else {
            String::new()
        };
        format!("(records.raw_message IS NULL AND NOT records.truncated {extra} {parsed})")
    }

    fn preview_expression(&self, params: &mut Vec<Param>) -> Result<String> {
        Ok(match self {
            Self::Normalized => format!(
                "coalesce(left(records.normalized_message, 513),
                 lia_reference_normalize({}, sources.options))",
                preview(520)
            ),
            Self::Exact => preview(513),
            _ => format!(
                "CASE WHEN records.byte_length <= {FIELD_PREVIEW_BYTES} THEN {} END",
                self.display(params, false)?
            ),
        })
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

    fn uses_content(&self) -> bool {
        self.text.is_some() || self.group.is_some()
    }

    fn uses_fields(&self) -> bool {
        self.group
            .as_ref()
            .is_some_and(|scope| matches!(scope.mode, GroupMode::Field { .. }))
    }

    fn source_predicate(&self, params: &mut Vec<Param>) -> Result<String> {
        let mut parts = vec!["TRUE".to_owned()];
        if self.source.is_none() && self.id.is_none() {
            parts.push(CURRENT_SOURCE.into());
        }
        for (value, column) in [(self.source, "source_id"), (self.id, "records.id")] {
            if let Some(value) = value {
                ensure!(value > 0, "record and source IDs must be positive");
                parts.push(format!("{column} = ?"));
                params.push(Param::BigInt(value));
            }
        }
        Ok(parts.join(" AND "))
    }

    fn metadata_predicate(&self, params: &mut Vec<Param>, timeline: bool) -> Result<String> {
        let mut parts = vec![self.source_predicate(params)?];
        if timeline {
            parts.push("normalized_timestamp IS NOT NULL".into());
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
        Ok(parts.join(" AND "))
    }

    fn predicate(
        &self,
        params: &mut Vec<Param>,
        timeline: bool,
        require_original: bool,
    ) -> Result<String> {
        let metadata = self.metadata_predicate(params, timeline)?;
        let mut content = Vec::new();
        if let Some(text) = &self.text {
            ensure!(
                !text.is_empty() && text.len() <= 4096,
                "search text must be 1–4096 bytes"
            );
            content.push(text_match(text, params, require_original));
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
            content.push(format!(
                "{} = ?",
                group.mode.digest(params, require_original)?
            ));
            params.push(Param::Text(group.key_sha256.to_ascii_lowercase()));
        }
        // The content reader must never see rows outside the indexed scope.
        if !content.is_empty() {
            return Ok(format!(
                "CASE WHEN ({metadata}) THEN ({}) ELSE false END",
                content.join(" AND ")
            ));
        }
        Ok(metadata)
    }

    fn truncated_candidates(&self, conn: &Connection, timeline: bool) -> Result<i64> {
        let mut params = Vec::new();
        let metadata = self.metadata_predicate(&mut params, timeline)?;
        Ok(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM} WHERE records.truncated AND ({metadata})"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unparsed_candidates(
        &self,
        conn: &Connection,
        timeline: bool,
        batch: Option<i64>,
    ) -> Result<i64> {
        let mut params = Vec::new();
        let metadata = self.metadata_predicate(&mut params, timeline)?;
        let batch_filter = if let Some(batch) = batch {
            params.push(Param::BigInt(batch));
            " AND records.batch_id <= ?"
        } else {
            ""
        };
        // A legacy NULL marker predates per-record parse-status indexing. The
        // source counter can clear an entire clean legacy source. Otherwise,
        // successful field values remain usable without proving completeness.
        Ok(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM} WHERE ({metadata}) {batch_filter}
                 AND NOT records.truncated
                 AND (records.malformed OR records.parse_failed IS TRUE
                      OR (records.parse_failed IS NULL AND sources.parse_failures > 0))"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unavailable_candidates(
        &self,
        conn: &Connection,
        timeline: bool,
        group_mode: Option<&GroupMode>,
    ) -> Result<i64> {
        let mut required = Vec::new();
        if self.text.is_some() {
            required.push("records.raw_message IS NULL".to_owned());
        }
        required.extend(
            self.group
                .as_ref()
                .map(|scope| &scope.mode)
                .into_iter()
                .chain(group_mode)
                .map(GroupMode::needs_original),
        );
        if required.is_empty() {
            return Ok(0);
        }

        // Candidates can be counted from index metadata. Check each relevant
        // original once rather than replaying the text or group selector.
        let mut params = Vec::new();
        let metadata = self.metadata_predicate(&mut params, timeline)?;
        Ok(conn.query_row(
            &format!(
                "WITH required_originals AS (
                   SELECT source_id, count(*) AS candidates FROM {RECORDS_FROM}
                   WHERE ({metadata}) AND ({})
                   GROUP BY source_id
                 )
                 SELECT coalesce(sum(candidates) FILTER (WHERE NOT ({SOURCE_AVAILABLE})), 0)::BIGINT
                 FROM required_originals JOIN sources ON sources.id = required_originals.source_id",
                required.join(" OR "),
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unknown_timestamps(&self, conn: &Connection, timeline: bool) -> Result<i64> {
        if !timeline && self.from.is_none() && self.to.is_none() {
            return Ok(0);
        }
        let mut params = Vec::new();
        let source_scope = self.source_predicate(&mut params)?;
        Ok(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM}
                 WHERE ({source_scope}) AND normalized_timestamp IS NULL"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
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
    let filter = search.predicate(&mut params, timeline, false)?;
    let order = if timeline {
        "normalized_timestamp, records.id"
    } else {
        "records.id"
    };
    let raw = preview(2049);
    let (fields, fields_deferred) = if search.id.is_some() {
        (fields(false), "false".to_owned())
    } else {
        let preview_fields = referenced_fields(&preview(FIELD_PREVIEW_BYTES));
        (
            format!("CASE WHEN NOT {KNOWN_UNPARSED} THEN coalesce(records.parsed_fields,
                   CASE WHEN records.byte_length <= {FIELD_PREVIEW_BYTES} THEN {preview_fields} END) END"),
            format!("NOT {KNOWN_UNPARSED} AND records.parsed_fields IS NULL AND records.byte_length > {FIELD_PREVIEW_BYTES}"),
        )
    };
    let mut statement = conn.prepare(&format!(
        "WITH selected AS MATERIALIZED (
           SELECT records.id FROM {RECORDS_FROM}
           WHERE {filter}
           ORDER BY {order} LIMIT {} OFFSET {offset}
         )
         SELECT records.id, source_id, path, start_line, end_line,
                strftime(normalized_timestamp, '%Y-%m-%dT%H:%M:%S.%fZ'),
                original_timestamp, {raw}, truncated, records.batch_id,
                LEFT({fields}, 4097), {fields_deferred}, records.parse_failed, records.malformed
         FROM {RECORDS_FROM} SEMI JOIN selected ON selected.id = records.id
         ORDER BY {order}",
        limit + 1
    ))?;
    let mut rows = statement.query_map(params_from_iter(params), |row| {
        let (raw, excerpt_truncated) = bounded(row.get(7)?, 2048);
        let (fields, fields_truncated) = bounded(row.get(10)?, 4096);
        let parse_failed: Option<bool> = row.get(12)?;
        let malformed: bool = row.get(13)?;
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
            "parsed_fields_deferred": row.get::<_, bool>(11)?,
            "parse_failed": if malformed { Some(true) } else { parse_failed },
        }))
    })?.collect::<duckdb::Result<Vec<_>>>()?;
    let truncated = if search.uses_content() {
        search.truncated_candidates(conn, timeline)?
    } else {
        0
    };
    let unparsed = if search.uses_fields() {
        search.unparsed_candidates(conn, timeline, None)?
    } else {
        0
    };
    with_completeness(
        conn,
        search,
        page(&mut rows, limit, offset),
        Omissions {
            truncated,
            unparsed,
            unavailable: search.unavailable_candidates(conn, timeline, None)?,
            unknown_timestamps: search.unknown_timestamps(conn, timeline)?,
        },
    )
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
    let key = mode.digest(&mut params, false)?;
    let filter = search.predicate(&mut params, false, false)?;
    let mut statement = conn.prepare(&format!(
        "WITH members AS MATERIALIZED (
           SELECT {key} AS group_key, records.id, normalized_timestamp, source_id
           FROM {RECORDS_FROM} WHERE {filter}
         ), grouped AS (
           SELECT group_key, count(*) AS tally, min(id) AS sample,
                  strftime(min(normalized_timestamp), '%Y-%m-%dT%H:%M:%S.%fZ') AS first_seen,
                  strftime(max(normalized_timestamp), '%Y-%m-%dT%H:%M:%S.%fZ') AS last_seen,
                  count(DISTINCT source_id) AS source_count
           FROM members WHERE group_key IS NOT NULL GROUP BY group_key
         )
         SELECT * FROM grouped ORDER BY tally DESC, sample LIMIT {} OFFSET {offset}",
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

    let truncated = search.truncated_candidates(conn, false)?;
    let unparsed = if search.uses_fields() || matches!(mode, GroupMode::Field { .. }) {
        search.unparsed_candidates(conn, false, None)?
    } else {
        0
    };
    let mut result = with_completeness(
        conn,
        search,
        page(&mut rows, limit, offset),
        Omissions {
            truncated,
            unparsed,
            unavailable: search.unavailable_candidates(conn, false, Some(mode))?,
            unknown_timestamps: search.unknown_timestamps(conn, false)?,
        },
    )?;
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
    let display = mode.preview_expression(&mut params)?;
    let placeholders: Vec<_> = ids.iter().map(|_| "?").collect();
    params.extend(ids.iter().copied().map(Param::BigInt));
    let mut statement = conn.prepare(&format!(
        "SELECT records.id, LEFT({display}, 513), records.byte_length
         FROM {RECORDS_FROM} WHERE records.id IN ({}) ORDER BY records.id",
        placeholders.join(", ")
    ))?;
    Ok(statement
        .query_map(params_from_iter(params), |row| {
            let (label, clipped) = bounded(row.get(1)?, 512);
            let prefix_only = matches!(mode, GroupMode::Normalized) && row.get::<_, i64>(2)? > 520;
            Ok((row.get(0)?, (label, clipped || prefix_only)))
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

struct Omissions {
    truncated: i64,
    unparsed: i64,
    unavailable: i64,
    unknown_timestamps: i64,
}

fn with_completeness(
    conn: &Connection,
    search: &Search,
    mut response: Value,
    omissions: Omissions,
) -> Result<Value> {
    let source_scope = source_scope(conn, search)?;
    let indexed_scope_complete = omissions.truncated == 0
        && omissions.unparsed == 0
        && omissions.unavailable == 0
        && omissions.unknown_timestamps == 0;
    response["indexed_scope_complete"] = json!(indexed_scope_complete);
    response["complete"] =
        json!(indexed_scope_complete && (search.id.is_some() || source_scope["complete"] == true));
    response["source_scope"] = source_scope;
    response["omitted"] = json!({
        "truncated_candidates": omissions.truncated,
        "unparsed_candidates": omissions.unparsed,
        "unavailable_records": omissions.unavailable,
        "unknown_timestamps": omissions.unknown_timestamps,
    });
    Ok(response)
}

/// Describe the portions of the relevant source revisions that were excluded
/// during ingestion. Time and content filters cannot recover those records.
pub(crate) fn source_scope(conn: &Connection, search: &Search) -> Result<Value> {
    let mut params = Vec::new();
    let mut filters = Vec::new();
    if search.id.is_none() && search.source.is_none() {
        filters.push(CURRENT_SOURCE);
    }
    if let Some(source) = search.source {
        filters.push("sources.id = ?");
        params.push(source);
    }
    if let Some(record) = search.id {
        filters
            .push("EXISTS (SELECT 1 FROM records WHERE source_id = sources.id AND records.id = ?)");
        params.push(record);
    }
    let filter = filters.join(" AND ");
    Ok(conn.query_row(
        &format!(
            "SELECT count(*), count(*) FILTER (WHERE filtered > 0), coalesce(sum(filtered), 0)::BIGINT
             FROM sources WHERE {filter}"
        ),
        params_from_iter(params),
        |row| {
            let filtered_records: i64 = row.get(2)?;
            Ok(json!({
                "complete": filtered_records == 0,
                "sources": row.get::<_, i64>(0)?,
                "filtered_sources": row.get::<_, i64>(1)?,
                "filtered_records": filtered_records,
            }))
        },
    )?)
}

pub fn sources(conn: &Connection, limit: usize, offset: usize) -> Result<Value> {
    check_page(limit, offset)?;
    let mut statement = conn.prepare(&format!(
        "SELECT id, path, format, sha256, compressed, byte_size, records, batch_id,
                filtered, parse_failures, unknown_timestamps, oversized_records, materialized,
                CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END,
                active, archived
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
                "active": row.get::<_, bool>(14)?,
                "archived": row.get::<_, bool>(15)?,
            }))
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    Ok(page(&mut rows, limit, offset))
}

pub fn overview(conn: &Connection) -> Result<Value> {
    Ok(conn.query_row(
        &format!("SELECT coalesce(sum(records), 0)::BIGINT, count(*),
                (SELECT count(DISTINCT revision.batch_id)
                 FROM source_revisions revision JOIN sources ON sources.id = revision.source_id
                 WHERE {CURRENT_SOURCE}),
                coalesce(sum(filtered), 0)::BIGINT, coalesce(sum(parse_failures), 0)::BIGINT,
                coalesce(sum(unknown_timestamps), 0)::BIGINT, coalesce(sum(oversized_records), 0)::BIGINT
         FROM sources WHERE {CURRENT_SOURCE}"),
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

/// Inclusive, sorted, disjoint runs of record IDs.
pub type Membership = Vec<(i64, i64)>;

pub fn classification_scope(
    conn: &Connection,
    search: &Search,
    allow_all: bool,
) -> Result<(i64, i64, Membership)> {
    ensure!(
        !search.is_empty() || allow_all,
        "specify a filter or explicitly choose --all"
    );
    if search.uses_content() {
        ensure!(
            search.truncated_candidates(conn, false)? == 0,
            "Content-based classification cannot establish membership for truncated records; narrow the scope or select explicit record IDs"
        );
    }
    if search.uses_fields() {
        ensure!(
            search.unparsed_candidates(conn, false, None)? == 0,
            "Field-based classification cannot establish membership for unparsed records; narrow the scope or select explicit record IDs"
        );
    }
    let batch = conn.query_row(
        "SELECT coalesce(max(id), 0) FROM import_batches",
        [],
        |row| row.get(0),
    )?;
    let (count, members) = matching_members(conn, search, batch)?;
    ensure!(count > 0, "classification scope matches no records");
    Ok((batch, count, members))
}

pub(crate) fn has_unparsed_members(conn: &Connection, search: &Search, batch: i64) -> Result<bool> {
    Ok(search.uses_fields() && search.unparsed_candidates(conn, false, Some(batch))? != 0)
}

pub(crate) fn matching_members(
    conn: &Connection,
    search: &Search,
    batch: i64,
) -> Result<(i64, Membership)> {
    let mut params = Vec::new();
    let predicate = search.predicate(&mut params, false, true)?;
    params.insert(0, Param::BigInt(batch));
    let mut statement = conn.prepare(&format!(
        "WITH ordered AS (
           SELECT records.id, records.id - row_number() OVER (ORDER BY records.id) AS span
           FROM {RECORDS_FROM}
           WHERE CASE WHEN records.batch_id <= ? THEN ({predicate}) ELSE false END
         )
         SELECT min(id), max(id) FROM ordered GROUP BY span ORDER BY min(id)
         LIMIT {}",
        MAX_MEMBERSHIP_RANGES + 1
    ))?;
    let members = statement
        .query_map(params_from_iter(params), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<duckdb::Result<Membership>>()?;
    ensure!(
        members.len() <= MAX_MEMBERSHIP_RANGES,
        "The classification has too many disjoint record ranges; narrow its scope"
    );
    let count = members.iter().map(|(first, last)| last - first + 1).sum();
    Ok((count, members))
}

/// Neighbor IDs in the same source may have gaps after appending to a log.
pub fn neighbors(conn: &Connection, id: i64, source_id: i64, radius: i64) -> Result<Vec<Value>> {
    let raw = preview(2049);
    let mut statement = conn.prepare(&format!(
        "WITH adjacent AS MATERIALIZED (
           SELECT id FROM (
             SELECT id FROM records WHERE source_id = ? AND id < ? ORDER BY id DESC LIMIT ?
           )
           UNION ALL
           SELECT id FROM (
             SELECT id FROM records WHERE source_id = ? AND id > ? ORDER BY id LIMIT ?
           )
         )
         SELECT records.id, start_line, end_line, {raw}, truncated
         FROM {RECORDS_FROM} SEMI JOIN adjacent ON adjacent.id = records.id
         ORDER BY records.id",
    ))?;
    Ok(statement
        .query_map([source_id, id, radius, source_id, id, radius], |row| {
            let (raw, excerpt_truncated) = bounded(row.get(3)?, 2048);
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "start_line": row.get::<_, i64>(1)?,
                "end_line": row.get::<_, i64>(2)?,
                "raw": raw,
                "raw_available": raw.is_some(),
                "raw_truncated": raw.is_some() && (row.get::<_, bool>(4)? || excerpt_truncated),
            }))
        })?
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ingest, reference};
    use std::{fs, path::Path, sync::atomic::AtomicBool};

    fn import(path: &Path, options: ingest::ImportOptions) -> Result<Connection> {
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        reference::register(&conn)?;
        ingest::import_with_cancel(
            &mut conn,
            &[path.to_path_buf()],
            &options,
            &AtomicBool::new(false),
        )?;
        Ok(conn)
    }

    #[test]
    fn available_text_and_groups_survive_a_missing_original() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let present = dir.path().join("present.jsonl");
        let missing = dir.path().join("missing.jsonl");
        fs::write(
            &present,
            "{\"actor\":\"apple\",\"message\":\"sample event\"}\n",
        )?;
        fs::write(
            &missing,
            "{\"actor\":\"pear\",\"message\":\"sample event\"}\n",
        )?;
        let mut conn = import(&present, ingest::ImportOptions::default())?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&missing),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        fs::remove_file(&missing)?;

        let search = Search {
            text: Some("sample event".into()),
            ..Default::default()
        };
        let page = records(&conn, &search, 10, 0, false)?;
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["id"], 1);
        assert_eq!(page["complete"], false);
        assert_eq!(page["omitted"]["unavailable_records"], 1);

        for mode in [
            GroupMode::Normalized,
            GroupMode::Exact,
            GroupMode::Field {
                field: "actor".into(),
            },
            GroupMode::Pattern {
                pattern: "sample event".into(),
            },
        ] {
            let grouped = groups(&conn, &Search::default(), &mode, 10, 0)?;
            assert_eq!(grouped["items"].as_array().unwrap().len(), 1);
            assert_eq!(grouped["items"][0]["count"], 1);
            assert_eq!(grouped["complete"], false);
            assert_eq!(grouped["omitted"]["unavailable_records"], 1);
        }

        let group = groups(&conn, &Search::default(), &GroupMode::Normalized, 10, 0)?;
        let selector = Search {
            group: Some(GroupScope {
                mode: GroupMode::Normalized,
                key_sha256: group["items"][0]["key_sha256"].as_str().unwrap().to_owned(),
            }),
            ..Default::default()
        };
        let selected = records(&conn, &selector, 10, 0, false)?;
        assert_eq!(selected["items"].as_array().unwrap().len(), 1);
        assert_eq!(selected["omitted"]["unavailable_records"], 1);
        for strict in [&search, &selector] {
            assert!(
                classification_scope(&conn, strict, false)
                    .unwrap_err()
                    .to_string()
                    .contains(CONTENT_UNAVAILABLE)
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_dates_disclose_undated_metadata_candidates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "2026-12-10T03:00:00Z dated event\nundated event\n")?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let query = Search {
            from: Some("2026-12-10T00:00:00Z".into()),
            ..Default::default()
        };

        for page in [
            records(&conn, &query, 10, 0, false)?,
            records(&conn, &Search::default(), 10, 0, true)?,
            groups(&conn, &query, &GroupMode::Normalized, 10, 0)?,
        ] {
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            assert_eq!(page["complete"], false);
            assert_eq!(page["omitted"]["unknown_timestamps"], 1);
        }
        let all = records(&conn, &Search::default(), 10, 0, false)?;
        assert_eq!(all["items"].as_array().unwrap().len(), 2);
        assert_eq!(all["complete"], true);
        Ok(())
    }

    #[test]
    fn filtered_index_reports_partial_source_scope_even_on_zero_hits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "alpha event\nbeta event\n")?;
        let conn = import(
            &source,
            ingest::ImportOptions {
                contains: Some("alpha".into()),
                ..Default::default()
            },
        )?;

        let search = Search {
            text: Some("beta".into()),
            ..Default::default()
        };
        let result = records(&conn, &search, 10, 0, false)?;
        assert_eq!(result["items"], json!([]));
        assert_eq!(result["complete"], false);
        assert_eq!(result["indexed_scope_complete"], true);
        assert_eq!(result["source_scope"]["filtered_sources"], 1);
        assert_eq!(result["source_scope"]["filtered_records"], 1);

        let explicit = Search {
            id: Some(1),
            ..Default::default()
        };
        assert_eq!(records(&conn, &explicit, 10, 0, false)?["complete"], true);
        assert_eq!(overview(&conn)?["batches"], 1);
        Ok(())
    }

    #[test]
    fn field_candidates_distinguish_missing_keys_from_failed_parses() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.jsonl");
        fs::write(
            &source,
            "{\"actor\":\"apple\"}\n{\"actor\":\"banana\"\n{}\n",
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;

        let mode = GroupMode::Field {
            field: "actor".into(),
        };
        let result = groups(&conn, &Search::default(), &mode, 10, 0)?;
        assert_eq!(result["items"][0]["key"], "apple");
        assert_eq!(result["complete"], false);
        assert_eq!(result["indexed_scope_complete"], false);
        assert_eq!(result["omitted"]["unparsed_candidates"], 1);

        let key = result["items"][0]["key_sha256"].as_str().unwrap();
        let scope = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: key.into(),
            }),
            ..Default::default()
        };
        assert_eq!(
            records(&conn, &scope, 10, 0, false)?["omitted"]["unparsed_candidates"],
            1
        );
        assert!(classification_scope(&conn, &scope, false).is_err());

        let body = Search {
            text: Some("banana".into()),
            ..Default::default()
        };
        let result = records(&conn, &body, 10, 0, false)?;
        assert_eq!(result["complete"], true);
        assert_eq!(result["items"][0]["parse_failed"], true);
        assert_eq!(result["items"][0]["parsed_fields"], Value::Null);
        Ok(())
    }
}
