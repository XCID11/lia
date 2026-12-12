use crate::{
    inventory::{inventory_present, move_observed_path, observe_indexed_revision},
    reference::{file_identity, metadata_identity, modified_unix_ns},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, FixedOffset, NaiveDateTime, Utc, format as chrono_format};
use duckdb::types::{TimeUnit, Value as DatabaseValue};
use duckdb::{Connection, OptionalExt, params};
use flate2::read::MultiGzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

const INPUT_BUFFER: usize = 128 * 1024;
const SAMPLE_RECORDS: usize = 5;
const PREVIEW_INPUT_BYTES: usize = 64 * 1024;
const PREVIEW_COMPRESSED_BUDGET: u64 = 512 * 1024;
const PREVIEW_CHECKED_RECORDS: usize = 20;
const SCHEMA_FIELD_LIMIT: usize = 64;
const PREVIEW_FIELD_LIMIT: usize = 20;
const SCHEMA_PATH_BYTES: usize = 256;
const SCHEMA_DEPTH: usize = 6;
const SCHEMA_NODES_PER_RECORD: usize = 256;
const SCHEMA_VALUES_PER_FIELD: usize = 3;
const SCHEMA_VALUE_BYTES: usize = 96;
const NATIVE_TIMESTAMP_FIELDS: [&str; 5] = ["timestamp", "time", "ts", "@timestamp", "TimeCreated"];
const LOCAL_CLOCK_BACKFILL_ROWS: usize = 16_384;
const MAX_IMPORT_SCOPE_PAGE: usize = 20;
const MAX_IMPORT_SCOPE_OFFSET: usize = 1_000_000;
const MAX_IMPORT_SCOPE_FILTER_BYTES: usize = 512;
pub(crate) const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Csv,
    Tsv,
    Jsonl,
    Json,
}

impl LogFormat {
    fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Jsonl => "jsonl",
            Self::Json => "json",
        }
    }

    fn delimiter(self) -> Option<u8> {
        match self {
            Self::Csv => Some(b','),
            Self::Tsv => Some(b'\t'),
            _ => None,
        }
    }
}

impl FromStr for LogFormat {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "text" | "txt" | "log" => Ok(Self::Text),
            "csv" => Ok(Self::Csv),
            "tsv" => Ok(Self::Tsv),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "json" => Ok(Self::Json),
            _ => bail!("Unknown log format {value:?}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserDefinition {
    #[serde(flatten)]
    pub rule: ParserRule,
    pub timestamp_field: Option<String>,
    pub timestamp_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_offset_provenance: Option<OperatorClock>,
    pub record_start: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorClock {
    pub session: String,
    pub message_id: String,
    pub quote: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParserRule {
    Native,
    WebAccess,
    Regex {
        pattern: String,
    },
    Delimited {
        delimiter: char,
        fields: Vec<String>,
    },
    KeyValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportOptions {
    pub format: Option<LogFormat>,
    pub filename_contains: Option<String>,
    pub contains: Option<String>,
    pub regex: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub parser: Option<ParserDefinition>,
    pub max_record_bytes: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub group_index: bool,
    #[serde(skip)]
    pub excluded_directory: Option<PathBuf>,
    #[serde(skip)]
    pub replace_scope: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            format: None,
            filename_contains: None,
            contains: None,
            regex: None,
            since: None,
            until: None,
            parser: None,
            max_record_bytes: 1024 * 1024,
            group_index: false,
            excluded_directory: None,
            replace_scope: false,
        }
    }
}

impl ImportOptions {
    fn clock_override(&self) -> Option<Value> {
        let parser = self.parser.as_ref()?;
        Some(json!({"offset":parser.timestamp_offset.as_deref()?,
            "provenance":parser.timestamp_offset_provenance.as_ref()?}))
    }
}

pub(crate) fn source_options_match(stored: &str, requested: &ImportOptions) -> Result<bool> {
    let stored: ImportOptions =
        serde_json::from_str(stored).context("Reading stored import options")?;
    Ok(parsing_matches(&stored, requested)
        && stored.contains == requested.contains
        && stored.regex == requested.regex
        && stored.since == requested.since
        && stored.until == requested.until)
}

pub(crate) fn source_parsing_matches(stored: &str, requested: &ImportOptions) -> Result<bool> {
    let stored: ImportOptions =
        serde_json::from_str(stored).context("Reading stored import options")?;
    Ok(parsing_matches(&stored, requested))
}

fn parsing_matches(stored: &ImportOptions, requested: &ImportOptions) -> bool {
    stored.format == requested.format
        && stored.parser == requested.parser
        && stored.max_record_bytes == requested.max_record_bytes
}

fn selection_key(options: &ImportOptions) -> String {
    json!({"contains": options.contains, "regex": options.regex,
           "since": options.since, "until": options.until})
    .to_string()
}

fn selection_covered(
    conn: &Connection,
    source: &IndexedSource,
    options: &ImportOptions,
    selector: &str,
) -> Result<bool> {
    if source.filtered == 0 || source_options_match(&source.options, options)? {
        return Ok(true);
    }
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM source_import_scopes scope JOIN source_revisions rev
            ON rev.source_id=scope.source_id AND rev.batch_id=scope.revision_batch
         WHERE scope.source_id=? AND scope.selector=? AND rev.sha256=? AND rev.byte_size=?)",
        params![
            source.id,
            selector,
            source.sha256,
            i64::try_from(source.byte_size)?
        ],
        |row| row.get(0),
    )?)
}

fn remember_selection(conn: &Connection, source: i64, selector: &str, batch: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO source_import_scopes VALUES (?, ?, ?)
         ON CONFLICT (source_id, selector) DO UPDATE SET revision_batch=excluded.revision_batch",
        params![source, selector, batch],
    )?;
    Ok(())
}

fn remember_previous_selection(conn: &Connection, source: &IndexedSource) -> Result<()> {
    let options = serde_json::from_str(&source.options).context("Reading stored import options")?;
    remember_selection(conn, source.id, &selection_key(&options), source.batch_id)
}

#[derive(Serialize)]
struct ImportScopeRevision {
    batch_id: i64,
    sha256: Option<String>,
    byte_size: Option<i64>,
}

/// Describe the latest saved proof for each selector on one source lineage.
/// Match proofs to indexed bytes by digest and size, since another selector
/// can have introduced a later batch for the same original bytes.
pub(crate) fn source_import_scope_details(
    conn: &Connection,
    source_id: i64,
    limit: usize,
    offset: usize,
) -> Result<Value> {
    ensure!(source_id > 0, "source must be positive");
    ensure!(
        (1..=MAX_IMPORT_SCOPE_PAGE).contains(&limit),
        "limit must be 1–{MAX_IMPORT_SCOPE_PAGE}"
    );
    ensure!(
        offset <= MAX_IMPORT_SCOPE_OFFSET,
        "offset must be at most {MAX_IMPORT_SCOPE_OFFSET}"
    );
    let (path, active, archived, indexed_records, filtered_records, indexed_revision, options) =
        conn.query_row(
            "SELECT path, active, archived, records, filtered, batch_id, sha256, byte_size, options
             FROM sources WHERE id = ?",
            [source_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    ImportScopeRevision {
                        batch_id: row.get(5)?,
                        sha256: Some(row.get(6)?),
                        byte_size: Some(row.get(7)?),
                    },
                    row.get::<_, String>(8)?,
                ))
            },
        )
        .optional()?
        .with_context(|| format!("Unknown source {source_id}"))?;

    let mut statement = conn.prepare(
        "SELECT scope.selector, scope.revision_batch, revision.sha256, revision.byte_size
         FROM source_import_scopes scope
         LEFT JOIN source_revisions revision
           ON revision.source_id = scope.source_id AND revision.batch_id = scope.revision_batch
         WHERE scope.source_id = ?
         ORDER BY scope.revision_batch, scope.selector
         LIMIT ? OFFSET ?",
    )?;
    let mut rows = statement.query(params![source_id, limit + 1, offset])?;
    let mut scopes = Vec::with_capacity(limit);
    while scopes.len() < limit {
        let Some(row) = rows.next()? else {
            break;
        };
        let revision = ImportScopeRevision {
            batch_id: row.get(1)?,
            sha256: row.get(2)?,
            byte_size: row.get(3)?,
        };
        let revision_coverage = if revision.sha256.is_none() || revision.byte_size.is_none() {
            "unknown"
        } else if revision.sha256 == indexed_revision.sha256
            && revision.byte_size == indexed_revision.byte_size
        {
            "indexed_revision"
        } else {
            "earlier_revision"
        };
        scopes.push(import_scope_item(
            &row.get::<_, String>(0)?,
            &revision,
            revision_coverage,
            "scope_proof",
        )?);
    }
    let has_more = scopes.len() == limit && rows.next()?.is_some();
    if scopes.is_empty() && offset == 0 {
        // Cases that predate selector proofs still have their latest stored
        // import options. Report that selector with its distinct provenance.
        scopes.push(import_scope_item(
            &options,
            &indexed_revision,
            "indexed_revision",
            "legacy_source_options",
        )?);
    }
    Ok(json!({
        "source_id": source_id,
        "path": path,
        "active": active,
        "archived": archived,
        "indexed_records": indexed_records,
        "filtered_records": filtered_records,
        "all_records_selected": filtered_records == 0,
        "indexed_revision": indexed_revision,
        "clock_override": serde_json::from_str::<ImportOptions>(&options)?.clock_override(),
        "import_scopes": scopes,
        "truncated": has_more,
        "next_offset": has_more.then_some(offset + limit),
    }))
}

fn import_scope_item(
    options: &str,
    revision: &ImportScopeRevision,
    revision_coverage: &'static str,
    provenance: &'static str,
) -> Result<Value> {
    let options: ImportOptions =
        serde_json::from_str(options).context("Reading stored import selector")?;
    let contains = options.contains.as_deref().map(import_scope_filter_preview);
    let regex = options.regex.as_deref().map(import_scope_filter_preview);
    Ok(json!({
        "from": options.since,
        "to": options.until,
        "contains": contains,
        "contains_truncated": contains != options.contains.as_deref(),
        "regex": regex,
        "regex_truncated": regex != options.regex.as_deref(),
        "revision": revision,
        "revision_coverage": revision_coverage,
        "provenance": provenance,
    }))
}

fn import_scope_filter_preview(value: &str) -> &str {
    let mut end = value.len().min(MAX_IMPORT_SCOPE_FILTER_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[derive(Debug, Default, Serialize)]
pub struct ImportSummary {
    pub batch_id: Option<i64>,
    pub sources: i64,
    pub skipped_sources: i64,
    pub refreshed_sources: i64,
    pub appended_sources: i64,
    pub extended_sources: i64,
    pub retained_records: i64,
    pub overlapping_records: i64,
    pub replaced_sources: i64,
    pub scope_replacements: Vec<ScopeReplacement>,
    pub relocated_sources: i64,
    pub archived_sources: Vec<i64>,
    pub backfilled_group_keys: i64,
    pub records: i64,
    pub reference_records: i64,
    pub filtered: i64,
    pub parse_failures: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    parse_recovery: Option<Value>,
    pub unknown_timestamps: i64,
    timestamp_status_counts: TimestampStatusCounts,
    pub oversized_records: i64,
}

#[derive(Debug, Serialize)]
pub struct ScopeReplacement {
    pub previous_source_id: i64,
    pub source_id: i64,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    pub record_id: i64,
    pub source_id: i64,
    pub path: String,
    pub sha256: String,
    pub current_sha256: String,
    pub indexed_sha256: String,
    pub indexed_byte_size: i64,
    pub verified_byte_size: Option<i64>,
    pub offset_space: &'static str,
    pub byte_offset: i64,
    pub byte_length: i64,
    pub start_line: i64,
    pub end_line: i64,
    pub raw_message: String,
    pub payload_available: bool,
    pub materialized: bool,
    pub truncated: bool,
    pub original_status: &'static str,
}

pub fn init(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS import_batches (
            id BIGINT PRIMARY KEY, committed_at TIMESTAMPTZ NOT NULL DEFAULT current_timestamp,
            records BIGINT NOT NULL, filtered BIGINT NOT NULL, parse_failures BIGINT NOT NULL,
            unknown_timestamps BIGINT NOT NULL, oversized_records BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sources (
            id BIGINT PRIMARY KEY, path VARCHAR NOT NULL, sha256 VARCHAR NOT NULL,
            format VARCHAR NOT NULL, compressed BOOLEAN NOT NULL, byte_size BIGINT NOT NULL,
            batch_id BIGINT NOT NULL, options VARCHAR NOT NULL, records BIGINT NOT NULL,
            filtered BIGINT NOT NULL, parse_failures BIGINT NOT NULL,
            unknown_timestamps BIGINT NOT NULL, oversized_records BIGINT NOT NULL,
            materialized BOOLEAN NOT NULL DEFAULT FALSE, modified_unix_ns BIGINT, headers VARCHAR,
            cached_records BIGINT NOT NULL DEFAULT 0,
            active BOOLEAN NOT NULL DEFAULT TRUE, archived BOOLEAN NOT NULL DEFAULT FALSE,
            indexed_lines BIGINT, file_identity VARCHAR, location_order BIGINT
        );
        CREATE TABLE IF NOT EXISTS records (
            id BIGINT NOT NULL, source_id BIGINT NOT NULL, byte_offset BIGINT NOT NULL,
            byte_length BIGINT NOT NULL, start_line BIGINT NOT NULL, end_line BIGINT NOT NULL,
            original_timestamp VARCHAR, normalized_timestamp TIMESTAMP, normalized_submicro_ns SMALLINT,
            local_timestamp TIMESTAMP, local_submicro_ns SMALLINT,
            raw_message VARCHAR, parsed_fields VARCHAR,
            batch_id BIGINT NOT NULL, normalized_message VARCHAR,
            truncated BOOLEAN NOT NULL, malformed BOOLEAN NOT NULL DEFAULT FALSE,
            normalized_sha256 VARCHAR, parse_failed BOOLEAN
        );
        CREATE TABLE IF NOT EXISTS source_import_scopes (
            source_id BIGINT NOT NULL, selector VARCHAR NOT NULL, revision_batch BIGINT NOT NULL,
            PRIMARY KEY (source_id, selector)
        );
        CREATE TABLE IF NOT EXISTS log_index_migrations (name VARCHAR PRIMARY KEY);",
    )?;
    tx.commit()?;
    if !has_column(conn, "records", "normalized_sha256")? {
        migrate_materialized_payloads(conn)?;
    }
    if !has_table(conn, "source_revisions")? {
        migrate_source_lifecycle(conn)?;
    }
    if !has_column(conn, "records", "parse_failed")? {
        conn.execute(
            "ALTER TABLE records ADD COLUMN IF NOT EXISTS parse_failed BOOLEAN",
            [],
        )?;
    }
    if !has_column(conn, "sources", "file_identity")? {
        conn.execute(
            "ALTER TABLE sources ADD COLUMN IF NOT EXISTS file_identity VARCHAR",
            [],
        )?;
    }
    if !has_column(conn, "sources", "location_order")? {
        conn.execute(
            "ALTER TABLE sources ADD COLUMN IF NOT EXISTS location_order BIGINT",
            [],
        )?;
    }
    if !has_column(conn, "records", "normalized_submicro_ns")? {
        conn.execute(
            "ALTER TABLE records ADD COLUMN IF NOT EXISTS normalized_submicro_ns SMALLINT",
            [],
        )?;
    }
    if !log_index_migrated(conn, "timestamp_precision")? {
        migrate_timestamp_precision(conn)?;
    }
    for (column, data_type) in [
        ("local_timestamp", "TIMESTAMP"),
        ("local_submicro_ns", "SMALLINT"),
    ] {
        if !has_column(conn, "records", column)? {
            conn.execute(
                &format!("ALTER TABLE records ADD COLUMN IF NOT EXISTS {column} {data_type}"),
                [],
            )?;
        }
    }
    if !log_index_migrated(conn, "local_clock")? {
        migrate_local_clock(conn)?;
    }
    Ok(())
}

fn migrate_materialized_payloads(conn: &Connection) -> Result<()> {
    // DuckDB commits storage changes for one ALTER at a time. Keep every step
    // repeatable and add the schema marker after the other changes succeed.
    for statement in [
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS materialized BOOLEAN DEFAULT TRUE",
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS modified_unix_ns BIGINT",
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS headers VARCHAR",
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS cached_records BIGINT",
        "ALTER TABLE records ALTER COLUMN raw_message DROP NOT NULL",
        "ALTER TABLE records ALTER COLUMN parsed_fields DROP NOT NULL",
        "ALTER TABLE records ALTER COLUMN normalized_message DROP NOT NULL",
        "ALTER TABLE records ADD COLUMN IF NOT EXISTS malformed BOOLEAN DEFAULT FALSE",
        "ALTER TABLE records ADD COLUMN IF NOT EXISTS normalized_sha256 VARCHAR",
    ] {
        conn.execute(statement, [])?;
    }
    Ok(())
}

pub fn needs_migration(conn: &Connection) -> Result<bool> {
    ensure!(
        has_table(conn, "records")?,
        "Workspace log database has no records table"
    );
    Ok(!has_column(conn, "records", "normalized_sha256")?
        || !has_table(conn, "source_revisions")?
        || !has_table(conn, "source_import_scopes")?
        || !has_column(conn, "records", "parse_failed")?
        || !has_column(conn, "sources", "file_identity")?
        || !has_column(conn, "sources", "location_order")?
        || !has_column(conn, "records", "normalized_submicro_ns")?
        || !has_column(conn, "records", "local_timestamp")?
        || !has_column(conn, "records", "local_submicro_ns")?
        || !log_index_migrated(conn, "timestamp_precision")?
        || !log_index_migrated(conn, "local_clock")?)
}

fn log_index_migrated(conn: &Connection, name: &str) -> Result<bool> {
    Ok(has_table(conn, "log_index_migrations")?
        && conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM log_index_migrations WHERE name = ?)",
            [name],
            |row| row.get(0),
        )?)
}

fn migrate_timestamp_precision(conn: &Connection) -> Result<()> {
    // The column addition is committed separately. Stage recoverable fractions
    // and mark the migration complete together so a retry remains safe.
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TEMP TABLE lia_timestamp_stage (id BIGINT NOT NULL, fraction SMALLINT NOT NULL)",
    )?;
    {
        let reader = conn.try_clone()?;
        let formats = {
            let mut statement = reader.prepare("SELECT id, options FROM sources")?;
            let mut rows = statement.query([])?;
            let mut formats = BTreeMap::new();
            while let Some(row) = rows.next()? {
                if let Ok(options) =
                    serde_json::from_str::<ImportOptions>(&row.get::<_, String>(1)?)
                {
                    let (format, offset) = options.parser.map_or((None, None), |parser| {
                        (parser.timestamp_format, parser.timestamp_offset)
                    });
                    if let Ok(offset) = offset.as_deref().map(timestamp_offset).transpose() {
                        formats.insert(row.get::<_, i64>(0)?, (format, offset));
                    }
                }
            }
            formats
        };
        let mut statement = reader.prepare(
            "SELECT id, source_id, original_timestamp, epoch_us(normalized_timestamp) FROM records
             WHERE original_timestamp IS NOT NULL AND normalized_timestamp IS NOT NULL
               AND normalized_submicro_ns IS NULL",
        )?;
        let mut rows = statement.query([])?;
        let mut appender = tx.appender_to_catalog_and_db("lia_timestamp_stage", "temp", "main")?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let source_id: i64 = row.get(1)?;
            let text: String = row.get(2)?;
            let micros: i64 = row.get(3)?;
            if let Some(timestamp) = formats
                .get(&source_id)
                .and_then(|(format, offset)| normalize_timestamp(&text, format.as_deref(), *offset))
                .map(|(timestamp, _)| timestamp)
                .filter(|timestamp| timestamp.timestamp_micros() == micros)
            {
                appender.append_row(params![id, submicro_ns(timestamp)])?;
            }
        }
        appender.flush()?;
    }
    tx.execute_batch(
        "UPDATE records SET normalized_submicro_ns = stage.fraction
         FROM lia_timestamp_stage stage WHERE records.id = stage.id;
         DROP TABLE lia_timestamp_stage;
         INSERT INTO log_index_migrations VALUES ('timestamp_precision');",
    )?;
    tx.commit()?;
    Ok(())
}

fn migrate_local_clock(conn: &Connection) -> Result<()> {
    let reader = conn.try_clone()?;
    let mut after_id = 0;
    let mut statement = reader.prepare(&format!(
        "WITH page AS MATERIALIZED (
            SELECT id, source_id, original_timestamp FROM records
            WHERE id > ? AND original_timestamp IS NOT NULL AND local_timestamp IS NULL
            ORDER BY id LIMIT {LOCAL_CLOCK_BACKFILL_ROWS}
         )
         SELECT page.id, page.original_timestamp,
                json_extract_string(try_cast(s.options AS JSON), '$.parser.timestamp_format')
         FROM page LEFT JOIN sources s ON s.id = page.source_id ORDER BY page.id"
    ))?;
    loop {
        // Commit one bounded page at a time. A retry only stages the local
        // clocks that are still missing, and the marker is written last.
        let previous_id = after_id;
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE lia_local_clock_stage (
            id BIGINT NOT NULL, clock TIMESTAMP NOT NULL, fraction SMALLINT NOT NULL
        )",
        )?;
        {
            let mut rows = statement.query([after_id])?;
            let mut appender =
                tx.appender_to_catalog_and_db("lia_local_clock_stage", "temp", "main")?;
            while let Some(row) = rows.next()? {
                after_id = row.get(0)?;
                let text: String = row.get(1)?;
                let format: Option<String> = row.get(2)?;
                if let Some(local) = resolve_timestamp(&text, format.as_deref(), None).local {
                    let (clock, remainder) = local_clock_storage(local);
                    appender.append_row(params![after_id, clock, remainder])?;
                }
            }
            appender.flush()?;
        }
        if after_id == previous_id {
            tx.rollback()?;
            break;
        }
        tx.execute(
            "UPDATE records AS r SET local_timestamp = s.clock, local_submicro_ns = s.fraction
             FROM lia_local_clock_stage s WHERE r.id = s.id AND r.id > ? AND r.id <= ?",
            params![previous_id, after_id],
        )?;
        tx.execute_batch("DROP TABLE lia_local_clock_stage")?;
        tx.commit()?;
    }
    conn.execute(
        "INSERT INTO log_index_migrations VALUES ('local_clock')",
        [],
    )?;
    Ok(())
}

fn has_table(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables
          WHERE table_catalog = current_database() AND table_schema = 'main' AND table_name = ?)",
        [table],
        |row| row.get(0),
    )?)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
          WHERE table_catalog = current_database() AND table_schema = 'main'
            AND table_name = ? AND column_name = ?)",
        [table, column],
        |row| row.get(0),
    )?)
}

fn migrate_source_lifecycle(conn: &Connection) -> Result<()> {
    for statement in [
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE",
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS archived BOOLEAN DEFAULT FALSE",
        "ALTER TABLE sources ADD COLUMN IF NOT EXISTS indexed_lines BIGINT",
    ] {
        conn.execute(statement, [])?;
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE source_revisions (
            source_id BIGINT NOT NULL, batch_id BIGINT NOT NULL, sha256 VARCHAR NOT NULL,
            byte_size BIGINT NOT NULL, modified_unix_ns BIGINT, records BIGINT NOT NULL,
            PRIMARY KEY (source_id, batch_id)
        );
        UPDATE sources SET active = FALSE WHERE id NOT IN (
            SELECT max(id) FROM sources GROUP BY path
        );
        INSERT INTO source_revisions
            SELECT id, batch_id, sha256, byte_size, modified_unix_ns, records FROM sources;",
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
pub fn archive_source(conn: &Connection, id: i64) -> Result<()> {
    let changed = conn.execute(
        "UPDATE sources SET active = FALSE, archived = TRUE WHERE id = ?",
        [id],
    )?;
    ensure!(changed != 0, "Unknown source {id}");
    Ok(())
}

#[cfg(test)]
pub fn restore_source(conn: &Connection, id: i64) -> Result<()> {
    let changed = conn.execute(
        "UPDATE sources s SET active = TRUE, archived = FALSE WHERE id = ?
           AND NOT EXISTS (SELECT 1 FROM sources newer WHERE newer.path = s.path
               AND coalesce(newer.location_order, newer.id) > coalesce(s.location_order, s.id))",
        [id],
    )?;
    if changed == 0 {
        let exists: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sources WHERE id = ?)",
            [id],
            |row| row.get(0),
        )?;
        ensure!(exists, "Unknown source {id}");
        bail!("Source {id} has a newer revision; reimport the original to make it current");
    }
    Ok(())
}

/// A raw sample is an observed byte range, never a citation or a complete review.
pub(crate) fn sample_source(
    path: &Path,
    options: &ImportOptions,
    offset: u64,
    limit: usize,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(
        (1..=4096).contains(&limit),
        "Sample size must be 1–4096 bytes"
    );
    let sample = source_sample(path, offset, limit, cancelled)?;
    let format = infer_format(path, sample.gzip_name, options, None, &sample.prefix);
    let utf8_valid = std::str::from_utf8(&sample.bytes).is_ok();
    let binary = sample.bytes.contains(&0);
    Ok(json!({
        "scope_basis":"byte_sample", "path":path, "byte_size":sample.file_size, "format":format,
        "offset":offset, "sampled_bytes":sample.bytes.len(), "offset_space":sample.offset_space(),
        "next_offset": (sample.more && !sample.compressed).then_some(offset + sample.bytes.len() as u64),
        "sample_has_more":sample.more, "complete":offset == 0 && !sample.more,
        "compressed_input_limit_reached":sample.input_limit_reached,
        "encoding": if binary {"binary"} else if utf8_valid {"utf-8"} else {"utf-8-lossy"},
        "text": (!binary).then(|| String::from_utf8_lossy(&sample.bytes)),
    }))
}

pub(crate) fn preview_import(
    path: &Path,
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Value> {
    parser_sample(path, options, true, cancelled)
}

pub(crate) fn sample_field_schema(
    path: &Path,
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Value> {
    parser_sample(path, options, false, cancelled)
}

fn parser_sample(
    path: &Path,
    options: &ImportOptions,
    preview: bool,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let parser = Parser::new(options)?;
    let native_parser = if preview && options.parser.is_some() {
        let mut native = options.clone();
        native.parser = None;
        Some(Parser::new(&native)?)
    } else {
        None
    };
    let sample = source_sample(path, 0, PREVIEW_INPUT_BYTES, cancelled)?;
    let format = infer_format(
        path,
        sample.gzip_name,
        options,
        parser.record_start.as_ref(),
        &sample.bytes,
    );
    ensure!(
        parser.record_start.is_none() || format == LogFormat::Text,
        "record_start is only supported for text input"
    );
    let extent = i64::try_from(sample.bytes.len())?;
    let start_bom =
        i64::from(sample.bytes.starts_with(b"\xef\xbb\xbf") && format != LogFormat::Text) * 3;
    let offset_space = sample.offset_space();
    let reader = io::Cursor::new(sample.bytes);
    let mut frames = Frames::new(
        SourceStream::Preview(reader),
        format,
        options.max_record_bytes,
        parser.record_start.clone(),
        0,
        1,
    );
    frames.consume(start_bom as usize, 0);
    let mut frame = Frame::default();
    let headers = read_headers(&mut frames, &mut frame, cancelled);
    let header_at_cutoff =
        sample.more && frames.offset == extent && (frame.last != Some(b'\n') || frame.malformed);
    let mut records = 0;
    let mut matching = 0;
    let mut failures = 0;
    let mut unknown = 0;
    let mut local_times = 0;
    let mut oversized = 0;
    let mut samples = Vec::new();
    let mut ended = false;
    let mut partial_frame = header_at_cutoff;
    let mut web_access = preview && format == LogFormat::Text && options.parser.is_none();
    let mut schema = FieldSchema::new(preview);
    let mut clock_fields = BTreeSet::new();
    let mut clock_bases = [0; 4];
    let mut timestamp_status_counts = TimestampStatusCounts::default();
    let mut timestamp_validation = TimestampValidation::default();
    let configured_clock = options
        .parser
        .as_ref()
        .and_then(|parser| parser.timestamp_field.as_deref());
    let clock_paths_truncated =
        configured_clock.is_some_and(|field| field.len() > SCHEMA_PATH_BYTES);
    if !header_at_cutoff {
        let headers = headers?;
        if parser.rule.is_none()
            && let Some(headers) = headers.as_deref()
        {
            schema.add_header_fields(headers);
        }
        while records < PREVIEW_CHECKED_RECORDS {
            match frames.next(&mut frame, cancelled) {
                Ok(false) => {
                    ended = true;
                    break;
                }
                Ok(true) => {}
                Err(error)
                    if sample.more
                        && frames.offset == extent
                        && error.to_string() == "Unterminated JSON array" =>
                {
                    partial_frame = true;
                    break;
                }
                Err(error) => return Err(error),
            }
            if sample.more
                && frame.byte_offset + frame.byte_length == extent
                && (frame.last != Some(b'\n')
                    || frame.malformed
                    || format == LogFormat::Json
                    || parser.record_start.is_some())
            {
                partial_frame = true;
                break;
            }
            let message = decode_message(&frame.bytes, frame.truncated);
            let parsed = parser.parse(
                &message,
                format,
                headers.as_deref(),
                frame.truncated || frame.malformed,
            );
            let failed = parsed.failed || matches!(message, Cow::Owned(_));
            web_access = web_access && !failed && crate::access_log::recognizes(&message);
            let matches = parser.matches(&message, parsed.normalized_timestamp);
            let timestamp_status = parsed.timestamp_status();
            timestamp_status_counts.observe(timestamp_status);
            if preview {
                timestamp_validation.observe(&parser, &parsed, frame.start_line);
            }
            if let Some(native_parser) = &native_parser {
                let native = native_parser.parse(
                    &message,
                    format,
                    headers.as_deref(),
                    frame.truncated || frame.malformed,
                );
                timestamp_validation.observe_native(
                    &native,
                    &parsed,
                    matches!(message, Cow::Owned(_)),
                );
            }
            records += 1;
            matching += usize::from(matches);
            failures += usize::from(failed);
            unknown += usize::from(parsed.normalized_timestamp.is_none());
            local_times += usize::from(parsed.local_timestamp.is_some());
            oversized += usize::from(frame.truncated);
            match parsed.timestamp_basis {
                TimestampBasis::Source => clock_bases[0] += 1,
                TimestampBasis::ConfiguredOffset => clock_bases[1] += 1,
                TimestampBasis::OperatorOffset => clock_bases[2] += 1,
                TimestampBasis::Unknown => clock_bases[3] += 1,
            }
            if !failed {
                schema.add_record(&parsed.fields);
                clock_fields.extend(parser.timestamp_field(&parsed.fields).filter(|field| {
                    field.len() <= SCHEMA_PATH_BYTES && parsed.fields.get(*field).is_some()
                }));
            }
            if preview && samples.len() < SAMPLE_RECORDS {
                let excerpt = message
                    .char_indices()
                    .nth(256)
                    .map_or(message.as_ref(), |(end, _)| &message[..end]);
                let fields_over_limit = serde_json::to_vec(&parsed.fields)?.len() > 512;
                let original_time = parsed.original_timestamp.as_deref().map(|value| {
                    let end = value
                        .char_indices()
                        .nth(256)
                        .map_or(value.len(), |(end, _)| end);
                    (&value[..end], end < value.len())
                });
                samples.push(json!({
                    "byte_offset":frame.byte_offset, "byte_length":frame.byte_length, "start_line":frame.start_line,
                    "end_line":frame.end_line, "text":excerpt, "text_truncated":frame.truncated || excerpt.len() < message.len(),
                    "fields":(!fields_over_limit).then_some(parsed.fields), "fields_truncated":fields_over_limit,
                    "timestamp":parsed.normalized_timestamp, "local_timestamp":parsed.local_timestamp,
                    "original_timestamp":original_time.map(|(text, _)| text),
                    "original_timestamp_truncated":original_time.is_some_and(|(_, truncated)| truncated),
                    "timestamp_basis":parsed.timestamp_basis, "timestamp_status":timestamp_status,
                    "matches":matches, "parse_failed":failed,
                }));
            }
        }
    }
    let timestamp_field = configured_clock
        .filter(|_| !clock_paths_truncated)
        .or_else(|| {
            if clock_fields.len() == 1 {
                clock_fields.first().copied()
            } else {
                None
            }
        });
    let mut result = json!({
        "scope_basis":"parser_sample", "path":path, "byte_size":sample.file_size, "format":format,
        "parser_rule": match options.parser.as_ref().map(|parser| &parser.rule) {
            Some(ParserRule::Regex { .. }) => "regex",
            Some(ParserRule::WebAccess) => "web_access",
            Some(ParserRule::Delimited { .. }) => "delimited",
            Some(ParserRule::KeyValue) => "key_value",
            Some(ParserRule::Native) | None => "native",
        },
        "timestamp_field":timestamp_field,
        "sampled_timestamp_fields":clock_fields,
        "timestamp_fields_truncated":clock_paths_truncated,
        "timestamp_basis_counts":{"source":clock_bases[0],"configured_offset":clock_bases[1],
            "operator_offset":clock_bases[2],"unknown":clock_bases[3]},
        "clock_override": options.clock_override(),
        "timestamp_status_counts":timestamp_status_counts,
        "offset_space":offset_space, "sampled_bytes":extent, "sampled_records":records,
        "sampled_matching_records":matching, "sampled_filtered_records":records-matching,
        "sampled_parse_failures":failures, "sampled_unknown_timestamps":unknown, "sampled_oversized_records":oversized,
        "sampled_local_timestamps":local_times,
        "complete":ended && !sample.more, "sample_has_more_bytes":sample.more,
        "sample_partial_frame_omitted":partial_frame, "sample_record_limit_reached":records == PREVIEW_CHECKED_RECORDS,
        "compressed_input_limit_reached":sample.input_limit_reached,
    });
    let fields = schema.finish(records - failures);
    if preview {
        timestamp_validation.native_recommended = native_parser.is_some()
            && records > 0
            && timestamp_validation.native_sufficient_records == records
            && options.parser.as_ref().is_some_and(|parser| {
                parser.record_start.is_none() && parser.timestamp_offset.is_none()
            });
        result["timestamp_validation"] = json!(timestamp_validation);
        result["field_schema"] = Value::Object(fields);
        result["samples"] = json!(samples);
        // A prefix is enough to suggest a parser, never to switch the active index.
        if web_access && records > 0 {
            result["suggested_parser"] = json!({"type":"web_access"});
        }
    } else {
        result
            .as_object_mut()
            .expect("parser sample is an object")
            .extend(fields);
    }
    Ok(result)
}

#[derive(Default, Serialize)]
struct FieldObservation {
    types: BTreeSet<&'static str>,
    sampled_present: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    declared: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sample_values: Vec<FieldExample>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sample_values_limited: bool,
}

#[derive(PartialEq, Serialize)]
struct FieldExample {
    value: Value,
    truncated: bool,
}

struct FieldSchema {
    fields: BTreeMap<String, FieldObservation>,
    headers: Option<Vec<String>>,
    limit: usize,
    examples: bool,
    truncated: bool,
    presence_complete: bool,
}

impl FieldSchema {
    fn new(preview: bool) -> Self {
        Self {
            fields: BTreeMap::new(),
            headers: None,
            limit: if preview {
                PREVIEW_FIELD_LIMIT
            } else {
                SCHEMA_FIELD_LIMIT
            },
            examples: !preview,
            truncated: false,
            presence_complete: true,
        }
    }

    fn field(&mut self, path: String) -> Option<&mut FieldObservation> {
        if path.len() > SCHEMA_PATH_BYTES
            || (self.fields.len() == self.limit && !self.fields.contains_key(&path))
        {
            self.truncated = true;
            return None;
        }
        Some(self.fields.entry(path).or_default())
    }

    fn add_header_fields(&mut self, headers: &[String]) {
        let mut declared = Vec::new();
        for name in headers.iter().take(self.limit) {
            if name.len() > SCHEMA_PATH_BYTES {
                self.truncated = true;
                continue;
            }
            if let Some(field) = self.field(append_pointer("", name)) {
                field.declared = true;
                field.types.insert("string");
                declared.push(name.clone());
            }
        }
        self.truncated |= headers.len() > self.limit;
        self.headers = Some(declared);
    }

    fn add_record(&mut self, fields: &Value) {
        let mut budget = SCHEMA_NODES_PER_RECORD;
        self.children("", fields, 0, &mut budget);
    }

    fn children(&mut self, parent: &str, value: &Value, depth: usize, budget: &mut usize) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    if !self.observe(parent, key, value, depth, budget) {
                        break;
                    }
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    if !self.observe(parent, &index.to_string(), value, depth, budget) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    fn observe(
        &mut self,
        parent: &str,
        key: &str,
        value: &Value,
        depth: usize,
        budget: &mut usize,
    ) -> bool {
        if depth == SCHEMA_DEPTH {
            self.truncated = true;
            return false;
        }
        if *budget == 0 {
            self.truncated = true;
            self.presence_complete = false;
            return false;
        }
        *budget -= 1;
        if key.len() > SCHEMA_PATH_BYTES {
            self.truncated = true;
            return true;
        }
        let path = append_pointer(parent, key);
        let examples = self.examples;
        if let Some(field) = self.field(path.clone()) {
            field.types.insert(field_type(value));
            field.sampled_present += 1;
            if examples
                && let Some(example) = field_example(value)
                && !field.sample_values.contains(&example)
            {
                if field.sample_values.len() < SCHEMA_VALUES_PER_FIELD {
                    field.sample_values.push(example);
                } else {
                    field.sample_values_limited = true;
                }
            }
            self.children(&path, value, depth + 1, budget);
        }
        true
    }

    fn finish(self, parsed_records: usize) -> Map<String, Value> {
        let fields = self
            .fields
            .into_iter()
            .map(|(path, field)| {
                let missing = self
                    .presence_complete
                    .then_some(parsed_records - field.sampled_present);
                let mut value =
                    serde_json::to_value(field).expect("field observation is serializable");
                value["path"] = json!(path);
                value["sampled_missing"] = json!(missing);
                value
            })
            .collect::<Vec<_>>();
        let mut result = Map::from_iter([
            ("fields".to_owned(), json!(fields)),
            ("sampled_parsed_records".to_owned(), json!(parsed_records)),
            (
                "sampled_presence_complete".to_owned(),
                json!(self.presence_complete),
            ),
            ("fields_truncated".to_owned(), json!(self.truncated)),
        ]);
        if let Some(headers) = self.headers {
            result.insert("headers".to_owned(), json!(headers));
        }
        result
    }
}

fn append_pointer(parent: &str, key: &str) -> String {
    format!("{parent}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn field_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn field_example(value: &Value) -> Option<FieldExample> {
    match value {
        Value::Object(_) | Value::Array(_) => None,
        Value::String(text) => {
            let mut end = text.len().min(SCHEMA_VALUE_BYTES);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            Some(FieldExample {
                value: json!(&text[..end]),
                truncated: end < text.len(),
            })
        }
        value => Some(FieldExample {
            value: value.clone(),
            truncated: false,
        }),
    }
}

struct SourceSample {
    file_size: u64,
    gzip_name: bool,
    compressed: bool,
    more: bool,
    input_limit_reached: bool,
    prefix: Vec<u8>,
    bytes: Vec<u8>,
}

impl SourceSample {
    fn offset_space(&self) -> &'static str {
        if self.compressed {
            "decompressed"
        } else {
            "original"
        }
    }
}

fn source_sample(
    path: &Path,
    offset: u64,
    limit: usize,
    cancelled: &AtomicBool,
) -> Result<SourceSample> {
    check_cancelled(cancelled)?;
    let mut file =
        open_evidence_source(path).map_err(|status| anyhow::anyhow!("Original is {status}"))?;
    let before = file.metadata()?;
    ensure!(before.is_file(), "Source is no longer a regular file");
    let identity = file_identity(&file)?;
    let mut magic = [0; 2];
    let magic_len = file.read(&mut magic)?;
    file.rewind()?;
    let gzip_name = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"));
    let compressed = gzip_name || (magic_len == 2 && magic == [0x1f, 0x8b]);
    let mut bytes = Vec::new();
    let mut prefix = Vec::new();
    let mut input_limit_reached = false;
    if compressed {
        ensure!(
            offset == 0,
            "Compressed samples start at offset zero; use indexed evidence for other positions"
        );
        let mut raw = (&mut file).take(PREVIEW_COMPRESSED_BUDGET);
        let result = MultiGzDecoder::new(&mut raw)
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes);
        input_limit_reached = raw.limit() == 0 && before.len() > PREVIEW_COMPRESSED_BUDGET;
        if let Err(error) = result
            && (!input_limit_reached || error.kind() != io::ErrorKind::UnexpectedEof)
        {
            return Err(error).context("Read gzip sample");
        }
    } else {
        ensure!(
            offset <= before.len(),
            "Sample offset is beyond the file size"
        );
        if offset > 0 {
            (&mut file).take(4096).read_to_end(&mut prefix)?;
            file.seek(SeekFrom::Start(offset))?;
        }
        (&mut file)
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)?;
    }
    let after = file.metadata()?;
    let current =
        open_evidence_source(path).map_err(|status| anyhow::anyhow!("Original is {status}"))?;
    let current_metadata = current.metadata()?;
    ensure!(
        before.len() == after.len()
            && before.modified().ok() == after.modified().ok()
            && before.len() == current_metadata.len()
            && before.modified().ok() == current_metadata.modified().ok()
            && identity == file_identity(&file)?
            && identity == file_identity(&current)?,
        "Source changed while taking a sample"
    );
    check_cancelled(cancelled)?;
    let more = bytes.len() > limit || input_limit_reached;
    bytes.truncate(limit);
    if offset == 0 {
        prefix.extend(bytes.iter().take(4096));
    }
    Ok(SourceSample {
        file_size: before.len(),
        gzip_name,
        compressed,
        more,
        input_limit_reached,
        prefix,
        bytes,
    })
}

#[cfg(test)]
pub fn import(
    conn: &mut Connection,
    paths: &[PathBuf],
    options: &ImportOptions,
) -> Result<ImportSummary> {
    import_with_cancel(conn, paths, options, &AtomicBool::new(false))
}

#[cfg(test)]
pub fn import_with_cancel(
    conn: &mut Connection,
    paths: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<ImportSummary> {
    import_selected(conn, ImportPaths::Discover(paths), options, cancelled, None)
        .map(|(summary, _)| summary)
}

enum ImportPaths<'a> {
    #[cfg(test)]
    Discover(&'a [PathBuf]),
    Registered(&'a Path),
}

pub(crate) struct IndexedInventorySource {
    pub(crate) source_id: i64,
    pub(crate) active: bool,
    pub(crate) records: i64,
    pub(crate) filtered: i64,
}

struct InventorySelection<'a> {
    id: i64,
    path: &'a Path,
    persist_options: bool,
}

pub(crate) fn import_inventory_entry(
    conn: &mut Connection,
    id: i64,
    path: &Path,
    options: &ImportOptions,
    persist_options: bool,
    cancelled: &AtomicBool,
) -> Result<(ImportSummary, IndexedInventorySource)> {
    let (summary, receipt) = import_selected(
        conn,
        ImportPaths::Registered(path),
        options,
        cancelled,
        Some(InventorySelection {
            id,
            path,
            persist_options,
        }),
    )?;
    Ok((
        summary,
        receipt.context("Selected import did not produce an inventory receipt")?,
    ))
}

fn import_selected(
    conn: &mut Connection,
    paths: ImportPaths<'_>,
    options: &ImportOptions,
    cancelled: &AtomicBool,
    inventory_selection: Option<InventorySelection<'_>>,
) -> Result<(ImportSummary, Option<IndexedInventorySource>)> {
    let parser = Parser::new(options)?;
    let paths = match paths {
        #[cfg(test)]
        ImportPaths::Discover(paths) => discover(paths, options, cancelled)?,
        ImportPaths::Registered(path) => {
            ensure!(
                path.canonicalize()? == path && fs::symlink_metadata(path)?.is_file(),
                "Registered input changed before indexing"
            );
            vec![path.to_path_buf()]
        }
    };
    let option_key = serde_json::to_string(options)?;
    let selector = selection_key(options);
    let tx = conn.transaction()?;
    let update_inventory = inventory_present(&tx)?;
    let batch_id = tx.query_row(
        "SELECT coalesce(max(id), 0) + 1 FROM import_batches",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    let mut source_id =
        tx.query_row("SELECT coalesce(max(id), 0) + 1 FROM sources", [], |row| {
            row.get::<_, i64>(0)
        })?;
    let may_have_relocations = source_id > 1;
    let mut next_record_id =
        tx.query_row("SELECT coalesce(max(id), 0) + 1 FROM records", [], |row| {
            row.get::<_, i64>(0)
        })?;
    let mut summary = ImportSummary::default();
    let mut new_failures = 0i64;
    let mut failed_ids = Vec::new();
    let mut raw_text = false;
    let mut selected_identities = None;

    for path in &paths {
        check_cancelled(cancelled)?;
        let path_str = path.to_str().context("Source path is not UTF-8")?;
        let previous = latest_source(&tx, path_str)?;
        let mut location_order = previous
            .as_ref()
            .map_or(0, |source| source.location_order)
            .checked_add(1)
            .context("Source path revision limit reached")?;
        let mut file = File::open(path).with_context(|| format!("Opening {path_str}"))?;
        let previous_prefix = previous
            .as_ref()
            .and_then(|source| source.file_identity.as_deref())
            .and_then(stable_identity_prefix);
        let replaced_identity = match previous_prefix {
            Some(before) => file_identity(&file)?
                .as_deref()
                .and_then(stable_identity_prefix)
                .filter(|&after| after != before)
                .map(|_| before),
            None => None,
        };
        let mut retired_location = false;
        let mut retired_original = None;
        let mut exact_relocation = None;
        let mut append_relocation = None;
        if may_have_relocations
            && (previous.is_none() || replaced_identity.is_some())
            && let Some(relocation) = relocation_candidate(&tx, &file)?
        {
            let prior = &relocation.source;
            let compatible_parser =
                !options.replace_scope && source_parsing_matches(&prior.options, options)?;
            if let Some(fingerprint) = exact_relocation_fingerprint(&mut file, prior, cancelled)? {
                let compatible =
                    compatible_parser && matches_source_format(&mut file, path, &parser, prior)?;
                let origin = check_relocated_original(&relocation, path, &fingerprint)?;
                if previous.is_some() {
                    retire_current_sources(&tx, path_str)?;
                }
                location_order = relocation.move_matching_history(
                    &tx,
                    path_str,
                    &fingerprint,
                    location_order,
                )?;
                tx.execute(
                    "UPDATE sources SET path = ?, modified_unix_ns = ?, file_identity = ?,
                        active = NOT archived AND ?, location_order = ? WHERE id = ?",
                    params![
                        path_str,
                        fingerprint.modified_ns,
                        fingerprint.file_identity,
                        compatible,
                        location_order,
                        prior.id
                    ],
                )?;
                if update_inventory {
                    relocation.move_inventory(&tx, origin, path_str)?;
                }
                summary.relocated_sources += 1;
                if compatible && selection_covered(&tx, prior, options, &selector)? {
                    remember_previous_selection(&tx, prior)?;
                    remember_selection(&tx, prior.id, &selector, prior.batch_id)?;
                    tx.execute(
                        "UPDATE sources SET options=? WHERE id=?",
                        params![option_key, prior.id],
                    )?;
                    if options.group_index {
                        summary.backfilled_group_keys += backfill_group_index(
                            &tx,
                            prior.id,
                            path,
                            &parser,
                            &fingerprint.sha256,
                            cancelled,
                        )?;
                    }
                    if update_inventory {
                        observe_indexed_revision(
                            &tx,
                            path_str,
                            i64::try_from(fingerprint.byte_size)?,
                            fingerprint.modified_ns,
                            &fingerprint.sha256,
                            fingerprint.file_identity.as_deref(),
                        )?;
                    }
                    if prior.archived {
                        summary.archived_sources.push(prior.id);
                    }
                    continue;
                }
                if compatible {
                    exact_relocation = Some(relocation.source);
                } else {
                    retired_location = true;
                    retired_original = Some(relocation.source.id);
                    location_order = location_order
                        .checked_add(1)
                        .context("Source path revision limit reached")?;
                }
            } else if compatible_parser && file.metadata()?.len() > prior.byte_size {
                append_relocation = Some(relocation);
            }
        }
        let same_parser = match previous.as_ref() {
            Some(source)
                if !options.replace_scope
                    && !retired_location
                    && (source.active || source.archived)
                    && source_parsing_matches(&source.options, options)? =>
            {
                Some(source)
            }
            _ => None,
        };
        let metadata = file.metadata()?;
        let same_length = same_parser.filter(|source| source.byte_size == metadata.len());
        let mut original_elsewhere = false;
        if same_length.is_some()
            && let Some(prefix) = replaced_identity
        {
            // Exact copies usually refresh the identity of their path. Leave the
            // earlier ID available for relocation when its native file has another name.
            let identities = match &selected_identities {
                Some(identities) => identities,
                None => selected_identities.insert(selected_native_identities(&paths, cancelled)?),
            };
            original_elsewhere = identities.contains(prefix)
                || (update_inventory
                    && registered_original_elsewhere(&tx, path_str, prefix, cancelled)?);
        }
        let mut preflight = None;
        let mut exact_extension = exact_relocation.as_ref();
        if let Some(moved) = exact_extension {
            preflight = Some(moved.sha256.clone());
        } else if let Some(previous) = same_length.filter(|_| !original_elsewhere) {
            let covered = selection_covered(&tx, previous, options, &selector)?;
            if !covered
                && previous.file_identity.is_some()
                && previous.file_identity == file_identity(&file)?
                && previous.modified_ns == modified_unix_ns(&metadata)
            {
                exact_extension = Some(previous);
                preflight = Some(previous.sha256.clone());
            } else {
                let fingerprint = hash_file(&mut file, cancelled)?;
                if previous.sha256 == fingerprint.sha256 && covered {
                    if previous.modified_ns != fingerprint.modified_ns
                        || previous.file_identity != fingerprint.file_identity
                    {
                        tx.execute(
                        "UPDATE sources SET modified_unix_ns = ?, file_identity = ? WHERE id = ?",
                        params![
                            fingerprint.modified_ns,
                            fingerprint.file_identity,
                            previous.id
                        ],
                    )?;
                        summary.refreshed_sources += 1;
                    }
                    remember_previous_selection(&tx, previous)?;
                    remember_selection(&tx, previous.id, &selector, previous.batch_id)?;
                    tx.execute(
                        "UPDATE sources SET options=? WHERE id=?",
                        params![option_key, previous.id],
                    )?;
                    if previous.archived {
                        summary.archived_sources.push(previous.id);
                    }
                    if options.group_index {
                        summary.backfilled_group_keys += backfill_group_index(
                            &tx,
                            previous.id,
                            path,
                            &parser,
                            &fingerprint.sha256,
                            cancelled,
                        )?;
                    }
                    if update_inventory {
                        observe_indexed_revision(
                            &tx,
                            path_str,
                            i64::try_from(fingerprint.byte_size)?,
                            fingerprint.modified_ns,
                            &fingerprint.sha256,
                            fingerprint.file_identity.as_deref(),
                        )?;
                    }
                    summary.skipped_sources += 1;
                    continue;
                }
                if previous.sha256 == fingerprint.sha256 {
                    exact_extension = Some(previous);
                }
                file.rewind()?;
                preflight = Some(fingerprint.sha256);
            }
        }
        let append_scope = same_parser
            .filter(|prior| replaced_identity.is_none() && metadata.len() > prior.byte_size)
            .or_else(|| {
                append_relocation
                    .as_ref()
                    .map(|candidate| &candidate.source)
            });
        let scan_entire_append = append_scope
            .map(|prior| selection_covered(&tx, prior, options, &selector))
            .transpose()?
            .is_some_and(|covered| !covered);
        let (mut source, appended) = prepare_source(
            file,
            path,
            &parser,
            append_scope,
            scan_entire_append,
            cancelled,
        )
        .with_context(|| format!("Reading {path_str}"))?;
        let existing = if appended {
            Some(append_scope.context("No prior source for appended records")?)
        } else {
            exact_extension
        };
        let extended = exact_extension.is_some() || (appended && scan_entire_append);
        let target_id = existing.map_or(source_id, |source| source.id);
        let mut overlapping = 0i64;
        let mut counts = {
            // Keep one metadata cursor ordered by original byte offset. The
            // appender writes only the new coordinates in the requested scope.
            let reader = extended.then(|| tx.try_clone()).transpose()?;
            let mut statement = reader.as_ref().map(|reader| reader.prepare(
                "SELECT byte_offset, byte_length FROM records WHERE source_id=? ORDER BY byte_offset",
            )).transpose()?;
            let mut prior_rows = statement
                .as_mut()
                .map(|statement| statement.query([target_id]))
                .transpose()?;
            let mut prior_span = next_indexed_span(prior_rows.as_mut())?;
            let mut appender = tx.appender_with_columns(
                "records",
                &[
                    "id",
                    "source_id",
                    "byte_offset",
                    "byte_length",
                    "start_line",
                    "end_line",
                    "original_timestamp",
                    "normalized_timestamp",
                    "normalized_submicro_ns",
                    "local_timestamp",
                    "local_submicro_ns",
                    "batch_id",
                    "truncated",
                    "malformed",
                    "normalized_sha256",
                    "parse_failed",
                ],
            )?;
            let counts = source
                .visit(&parser, path_str, cancelled, |frame, message, parsed| {
                    while prior_span.is_some_and(|(offset, _)| offset < frame.byte_offset) {
                        prior_span = next_indexed_span(prior_rows.as_mut())?;
                    }
                    if let Some((offset, length)) = prior_span
                        && offset == frame.byte_offset
                    {
                        ensure!(
                            length == frame.byte_length,
                            "Original indexed coordinates have changed"
                        );
                        overlapping += 1;
                        prior_span = next_indexed_span(prior_rows.as_mut())?;
                        return Ok(());
                    }
                    let timestamp = parsed.normalized_timestamp.map(|value| {
                        DatabaseValue::Timestamp(TimeUnit::Microsecond, value.timestamp_micros())
                    });
                    let remainder = parsed.normalized_timestamp.map(submicro_ns);
                    let (local_timestamp, local_remainder) = parsed
                        .local_timestamp
                        .map(local_clock_storage)
                        .map_or((None, None), |(local, remainder)| {
                            (Some(local), Some(remainder))
                        });
                    let normalized_sha256 = (options.group_index && !frame.truncated)
                        .then(|| format!("{:x}", Sha256::digest(parser.normalize(message))));
                    appender.append_row(params![
                        next_record_id,
                        target_id,
                        frame.byte_offset,
                        frame.byte_length,
                        frame.start_line,
                        frame.end_line,
                        parsed.original_timestamp,
                        timestamp,
                        remainder,
                        local_timestamp,
                        local_remainder,
                        batch_id,
                        frame.truncated,
                        frame.malformed,
                        normalized_sha256,
                        parsed.failed,
                    ])?;
                    // The scan also counts excluded and overlapping rows. Only
                    // offer references assigned in this batch, in source order.
                    if parsed.failed {
                        new_failures += 1;
                        failed_ids.truncate(1);
                        failed_ids.push(next_record_id);
                    }
                    next_record_id += 1;
                    Ok(())
                })
                .map_err(|error| {
                    if error.is::<TimestampValidationError>() {
                        error
                    } else {
                        error.context(format!("Reading records in {path_str}"))
                    }
                })?;
            appender.flush()?;
            counts
        };
        counts.records -= overlapping;
        let format = source.frames.format;
        raw_text |= counts.records > 0 && format == LogFormat::Text && parser.rule.is_none();
        let indexed_lines = source.frames.line - 1;
        let headers = source
            .headers
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let fingerprint = source.frames.reader.finish()?;
        if let Some(preflight) = preflight {
            ensure!(
                preflight == fingerprint.sha256,
                "Source changed while importing {path_str}"
            );
        }
        let byte_size = i64::try_from(fingerprint.byte_size)?;
        if let Some(prior) = existing {
            if let Some(relocation) = &append_relocation {
                let origin = check_relocated_original(relocation, path, &fingerprint)?;
                if previous.is_some() {
                    retire_current_sources(&tx, path_str)?;
                }
                location_order = relocation.move_matching_history(
                    &tx,
                    path_str,
                    &fingerprint,
                    location_order,
                )?;
                if update_inventory {
                    relocation.move_inventory(&tx, origin, path_str)?;
                }
                summary.relocated_sources += 1;
            }
            remember_previous_selection(&tx, prior)?;
            let filtered = if extended {
                counts.filtered + overlapping - prior.records
            } else {
                prior.filtered + counts.filtered
            };
            ensure!(
                filtered >= 0,
                "Indexed coverage exceeds original record count"
            );
            tx.execute(
                "UPDATE sources SET path = ?, sha256 = ?, byte_size = ?, batch_id = ?, modified_unix_ns = ?, file_identity = ?,
                    options = ?, indexed_lines = ?, records = records + ?, filtered = ?,
                    parse_failures = ? + CASE WHEN ? THEN 0 ELSE parse_failures END,
                    unknown_timestamps = ? + CASE WHEN ? THEN 0 ELSE unknown_timestamps END,
                    oversized_records = ? + CASE WHEN ? THEN 0 ELSE oversized_records END,
                    cached_records = CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END,
                    materialized = materialized AND ? = 0,
                    active = CASE WHEN ? THEN NOT archived ELSE active END,
                    location_order = coalesce(?, location_order)
                 WHERE id = ?",
                params![
                    path_str, fingerprint.sha256, byte_size, batch_id, fingerprint.modified_ns, fingerprint.file_identity,
                    option_key, indexed_lines, counts.records, filtered,
                    counts.parse_failures, extended, counts.unknown_timestamps, extended,
                    counts.oversized_records, extended, counts.records, append_relocation.is_some(),
                    append_relocation.is_some().then_some(location_order), target_id,
                ],
            )?;
            summary.appended_sources += i64::from(appended);
            summary.extended_sources += i64::from(extended);
            summary.retained_records += prior.records;
            summary.overlapping_records += overlapping;
            if prior.archived {
                summary.archived_sources.push(target_id);
            }
            if options.group_index {
                summary.backfilled_group_keys += backfill_group_index(
                    &tx,
                    target_id,
                    path,
                    &parser,
                    &fingerprint.sha256,
                    cancelled,
                )?;
            }
        } else {
            if previous.is_some() || retired_location {
                retire_current_sources(&tx, path_str)?;
                summary.replaced_sources += 1;
            }
            if let Some(previous) = &previous {
                let reason = if options.replace_scope {
                    "explicit"
                } else if !source_parsing_matches(&previous.options, options)? {
                    "parser_changed"
                } else {
                    "original_changed"
                };
                summary.scope_replacements.push(ScopeReplacement {
                    previous_source_id: previous.id,
                    source_id: target_id,
                    reason,
                });
            }
            if let Some(previous_source_id) = retired_original {
                summary.scope_replacements.push(ScopeReplacement {
                    previous_source_id,
                    source_id: target_id,
                    reason: if options.replace_scope {
                        "explicit"
                    } else {
                        "parser_changed"
                    },
                });
            }
            tx.execute(
                "INSERT INTO sources (
                        id, path, sha256, format, compressed, byte_size, batch_id, options, records,
                        filtered, parse_failures, unknown_timestamps, oversized_records, materialized,
                        modified_unix_ns, headers, cached_records, active, archived, indexed_lines,
                        file_identity, location_order
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE, ?, ?, 0, TRUE, FALSE, ?, ?, ?)",
                params![
                    target_id, path_str, fingerprint.sha256, format.name(), source.compressed, byte_size,
                    batch_id, option_key, counts.records, counts.filtered, counts.parse_failures,
                    counts.unknown_timestamps, counts.oversized_records, fingerprint.modified_ns, headers,
                    indexed_lines, fingerprint.file_identity, location_order,
                ],
            )?;
            source_id += 1;
        }
        tx.execute(
            "INSERT INTO source_revisions
             SELECT id, batch_id, sha256, byte_size, modified_unix_ns, records FROM sources WHERE id = ?",
            [target_id],
        )?;
        remember_selection(&tx, target_id, &selector, batch_id)?;
        if update_inventory {
            observe_indexed_revision(
                &tx,
                path_str,
                byte_size,
                fingerprint.modified_ns,
                &fingerprint.sha256,
                fingerprint.file_identity.as_deref(),
            )?;
        }
        summary.sources += 1;
        summary.records += counts.records;
        summary.filtered += counts.filtered;
        summary.parse_failures += counts.parse_failures;
        summary.unknown_timestamps += counts.unknown_timestamps;
        summary
            .timestamp_status_counts
            .add(&counts.timestamp_status_counts);
        summary.oversized_records += counts.oversized_records;
    }
    summary.reference_records = summary.records;
    if summary.parse_failures > 0 {
        let mut recovery = json!({
            "newly_indexed_failures": new_failures,
            "guidance": "parse_failures includes filtered and overlapping records scanned this batch. Inspect available examples with lia_read. For fixable gaps, preview revised options, preserve filters and reindex the same inventory_id. Recheck coverage and use the new references."
        });
        if !failed_ids.is_empty() {
            let ids = failed_ids
                .iter()
                .map(|id| format!("E{id}"))
                .collect::<Vec<_>>();
            recovery["read_args"] = json!({"ids":ids});
        }
        summary.parse_recovery = Some(recovery);
    } else if raw_text {
        summary.parse_recovery = Some(json!({
            "raw_text": true,
            "guidance": "Plain text indexing extracts no structured fields. For field-based analysis, sample different parts of the file and preview a parser before reindexing."
        }));
    }
    check_cancelled(cancelled)?;
    if summary.sources > 0 {
        tx.execute(
            "INSERT INTO import_batches
                (id, records, filtered, parse_failures, unknown_timestamps, oversized_records)
             VALUES (?, ?, ?, ?, ?, ?)",
            params![
                batch_id,
                summary.records,
                summary.filtered,
                summary.parse_failures,
                summary.unknown_timestamps,
                summary.oversized_records,
            ],
        )?;
        summary.batch_id = Some(batch_id);
    }
    let indexed = inventory_selection.map(|selection| {
        let path = selection.path.to_str().context("Source path is not UTF-8")?;
        if selection.persist_options {
            let count = tx.execute(
                "UPDATE inventory_files SET options=?, options_overridden=TRUE WHERE id=? AND path=?",
                params![option_key, selection.id, path],
            )?;
            ensure!(count == 1, "Inventory source changed while indexing");
        }
        let archived = summary.archived_sources.first().copied();
        let (source_id, indexed_options, active, records, filtered): (i64, String, bool, i64, i64) = tx.query_row(
            "SELECT id, options, active, records, filtered
             FROM sources WHERE path=? AND ((? IS NULL AND active) OR id=?)",
            params![path, archived, archived],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )?;
        ensure!(source_options_match(&indexed_options, options)?, "Indexed source options do not match the requested inventory scope");
        Ok(IndexedInventorySource { source_id, active, records, filtered })
    }).transpose()?;
    check_cancelled(cancelled)?;
    tx.commit()?;
    Ok((summary, indexed))
}

fn next_indexed_span(rows: Option<&mut duckdb::Rows<'_>>) -> duckdb::Result<Option<(i64, i64)>> {
    let Some(rows) = rows else {
        return Ok(None);
    };
    rows.next()?
        .map(|row| Ok((row.get(0)?, row.get(1)?)))
        .transpose()
}

fn backfill_group_index(
    conn: &Connection,
    source_id: i64,
    path: &Path,
    parser: &Parser,
    expected_sha256: &str,
    cancelled: &AtomicBool,
) -> Result<i64> {
    let missing: i64 = conn.query_row(
        "SELECT count(*) FROM records WHERE source_id = ? AND normalized_sha256 IS NULL AND NOT truncated",
        [source_id],
        |row| row.get(0),
    )?;
    if missing == 0 {
        return Ok(0);
    }
    conn.execute_batch(
        "CREATE TEMP TABLE lia_group_index_stage (
            byte_offset BIGINT NOT NULL, byte_length BIGINT NOT NULL, normalized_sha256 VARCHAR NOT NULL
        )",
    )?;
    {
        // An appended suffix already has its keys in the writer transaction.
        // A separate cursor over the prior committed records can coexist with the appender.
        let index = conn.try_clone()?;
        let mut statement = index.prepare(
            "SELECT byte_offset, byte_length FROM records
             WHERE source_id = ? AND normalized_sha256 IS NULL AND NOT truncated
             ORDER BY byte_offset",
        )?;
        let mut targets = statement.query([source_id])?;
        let mut next_target = || -> duckdb::Result<Option<(i64, i64)>> {
            targets
                .next()?
                .map(|row| Ok((row.get(0)?, row.get(1)?)))
                .transpose()
        };
        let mut next = next_target()?;
        let mut appender =
            conn.appender_to_catalog_and_db("lia_group_index_stage", "temp", "main")?;
        let indexed_format: String = conn.query_row(
            "SELECT format FROM sources WHERE id=?",
            [source_id],
            |row| row.get(0),
        )?;
        let mut framing = parser.options.clone();
        framing.format = Some(indexed_format.parse()?);
        let framing = Parser::new(&framing)?;
        visit_verified_payloads(
            path,
            &framing,
            expected_sha256,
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
                        let digest = format!("{:x}", Sha256::digest(parser.normalize(raw)));
                        appender.append_row(params![offset, length, digest])?;
                        next = next_target()?;
                    }
                }
                Ok(())
            },
        )?;
        ensure!(next.is_none(), "Original is missing indexed record ranges");
        appender.flush()?;
    }
    let updated = conn.execute(
        "UPDATE records AS r SET normalized_sha256 = stage.normalized_sha256
         FROM lia_group_index_stage AS stage
         WHERE r.source_id = ? AND r.normalized_sha256 IS NULL
           AND r.byte_offset = stage.byte_offset AND r.byte_length = stage.byte_length",
        [source_id],
    )?;
    ensure!(
        i64::try_from(updated)? == missing,
        "Group key count differs from the index"
    );
    conn.execute_batch("DROP TABLE lia_group_index_stage")?;
    Ok(missing)
}

struct IndexedSource {
    id: i64,
    location_order: i64,
    batch_id: i64,
    records: i64,
    filtered: i64,
    sha256: String,
    byte_size: u64,
    modified_ns: Option<i64>,
    file_identity: Option<String>,
    format: String,
    compressed: bool,
    options: String,
    active: bool,
    archived: bool,
    indexed_lines: Option<i64>,
}

impl IndexedSource {
    fn from_row(row: &duckdb::Row<'_>) -> duckdb::Result<Self> {
        let id = row.get("id")?;
        Ok(Self {
            id,
            location_order: row.get::<_, Option<i64>>("location_order")?.unwrap_or(id),
            batch_id: row.get("batch_id")?,
            records: row.get("records")?,
            filtered: row.get("filtered")?,
            sha256: row.get("sha256")?,
            byte_size: row.get("byte_size")?,
            modified_ns: row.get("modified_unix_ns")?,
            file_identity: row.get("file_identity")?,
            format: row.get("format")?,
            compressed: row.get("compressed")?,
            options: row.get("options")?,
            active: row.get("active")?,
            archived: row.get("archived")?,
            indexed_lines: row.get("indexed_lines")?,
        })
    }
}

fn latest_source(conn: &Connection, path: &str) -> Result<Option<IndexedSource>> {
    Ok(conn
        .query_row(
            "SELECT * FROM sources WHERE path = ? ORDER BY coalesce(location_order, id) DESC LIMIT 1",
            [path],
            IndexedSource::from_row,
        )
        .optional()?)
}

fn retire_current_sources(conn: &Connection, path: &str) -> Result<()> {
    conn.execute(
        "UPDATE sources SET active = FALSE WHERE path = ? AND active",
        [path],
    )?;
    Ok(())
}

fn stable_identity_prefix(identity: &str) -> Option<&str> {
    if !identity.starts_with("unix:") && !identity.starts_with("windows:") {
        return None;
    }
    // Reference fingerprints end in change time. A rename can change that
    // time while preserving the volume and operating-system file ID.
    let last = identity.match_indices(':').nth(2)?.0;
    Some(&identity[..=last])
}

pub(crate) fn same_native_file(first: Option<&str>, second: Option<&str>) -> bool {
    let first = first.and_then(stable_identity_prefix);
    first.is_some() && first == second.and_then(stable_identity_prefix)
}

fn observed_native_identity(path: &Path, metadata: &fs::Metadata) -> Option<String> {
    metadata_identity(metadata).or_else(|| {
        File::open(path)
            .ok()
            .and_then(|file| file_identity(&file).ok().flatten())
    })
}

fn selected_native_identities(
    paths: &[PathBuf],
    cancelled: &AtomicBool,
) -> Result<BTreeSet<String>> {
    let mut identities = BTreeSet::new();
    for path in paths {
        check_cancelled(cancelled)?;
        if let Ok(metadata) = path.symlink_metadata()
            && metadata.is_file()
            && let Some(identity) = observed_native_identity(path, &metadata)
            && let Some(prefix) = stable_identity_prefix(&identity)
        {
            identities.insert(prefix.to_owned());
        }
    }
    Ok(identities)
}

fn registered_original_elsewhere(
    conn: &Connection,
    path: &str,
    prefix: &str,
    cancelled: &AtomicBool,
) -> Result<bool> {
    if !has_column(conn, "inventory_files", "file_identity")? {
        return Ok(false);
    }
    let mut statement = conn.prepare(
        "SELECT path FROM inventory_files WHERE present AND path <> ? AND starts_with(file_identity, ?)",
    )?;
    let mut rows = statement.query(params![path, prefix])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let other: String = row.get(0)?;
        let other = Path::new(&other);
        if let Ok(metadata) = other.symlink_metadata()
            && metadata.is_file()
            && let Some(identity) = observed_native_identity(other, &metadata)
            && stable_identity_prefix(&identity) == Some(prefix)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

enum RelocationOrigin {
    Missing,
    Replaced,
}

fn vacated_source_origin(path: &str, moved_prefix: &str) -> Option<RelocationOrigin> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Some(RelocationOrigin::Missing);
        }
        _ => return None,
    };
    let identity = observed_native_identity(Path::new(path), &metadata);
    let present_prefix = stable_identity_prefix(identity.as_deref()?)?;
    (present_prefix != moved_prefix).then_some(RelocationOrigin::Replaced)
}

struct SourceRelocation {
    old_path: String,
    source: IndexedSource,
}

impl SourceRelocation {
    fn move_matching_history(
        &self,
        conn: &Connection,
        path: &str,
        fingerprint: &SourceFingerprint,
        first_order: i64,
    ) -> Result<i64> {
        let native_prefix = fingerprint
            .file_identity
            .as_deref()
            .and_then(stable_identity_prefix)
            .context("Verified relocation has no native identity")?;
        // The current relocation already authenticated this extent, including
        // the prior prefix when it indexed only an appended suffix.
        let moved = conn.execute(
            "UPDATE sources AS history SET path=?1, modified_unix_ns=?2, file_identity=?3,
                   location_order=?4 + (ranked.arrival - 1)
             FROM (
                 SELECT id, row_number() OVER (ORDER BY coalesce(location_order, id), id) AS arrival
                 FROM sources WHERE path=?5 AND NOT active AND coalesce(location_order, id)<?6
                     AND starts_with(file_identity, ?7) AND byte_size=?8 AND sha256=?9
             ) ranked WHERE history.id=ranked.id",
            params![
                path,
                fingerprint.modified_ns,
                fingerprint.file_identity,
                first_order,
                self.old_path,
                self.source.location_order,
                native_prefix,
                i64::try_from(self.source.byte_size)?,
                self.source.sha256,
            ],
        )?;
        first_order
            .checked_add(i64::try_from(moved)?)
            .context("Source path revision limit reached")
    }

    fn move_inventory(
        &self,
        conn: &Connection,
        origin: RelocationOrigin,
        path: &str,
    ) -> Result<()> {
        if matches!(origin, RelocationOrigin::Missing) {
            let newer_at_origin: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sources WHERE path=? AND coalesce(location_order, id)>?)",
                params![self.old_path, self.source.location_order],
                |row| row.get(0),
            )?;
            if !newer_at_origin {
                move_observed_path(conn, &self.old_path, path)?;
            }
        }
        Ok(())
    }
}

fn relocation_candidate(conn: &Connection, file: &File) -> Result<Option<SourceRelocation>> {
    let identity = file_identity(file)?;
    let Some(prefix) = identity.as_deref().and_then(stable_identity_prefix) else {
        return Ok(None);
    };
    let mut statement = conn.prepare(
        "SELECT * FROM sources WHERE starts_with(file_identity, ?)
         QUALIFY row_number() OVER (PARTITION BY path ORDER BY coalesce(location_order, id) DESC) = 1",
    )?;
    let mut paths = statement.query([prefix])?;
    let mut candidate = None;
    while let Some(row) = paths.next()? {
        let path: String = row.get("path")?;
        // A registered name still linked to this file, or an unverified
        // origin, prevents attributing these bytes to a single source.
        if candidate.is_some() || vacated_source_origin(&path, prefix).is_none() {
            return Ok(None);
        }
        candidate = Some(SourceRelocation {
            old_path: path,
            source: IndexedSource::from_row(row)?,
        });
    }
    Ok(candidate)
}

fn exact_relocation_fingerprint(
    file: &mut File,
    previous: &IndexedSource,
    cancelled: &AtomicBool,
) -> Result<Option<SourceFingerprint>> {
    let metadata = file.metadata()?;
    if metadata.len() != previous.byte_size {
        return Ok(None);
    }
    let fingerprint = hash_file(file, cancelled)?;
    file.rewind()?;
    Ok(
        (fingerprint.sha256 == previous.sha256 && fingerprint.byte_size == previous.byte_size)
            .then_some(fingerprint),
    )
}

fn check_relocated_original(
    relocation: &SourceRelocation,
    path: &Path,
    fingerprint: &SourceFingerprint,
) -> Result<RelocationOrigin> {
    let origin = fingerprint
        .file_identity
        .as_deref()
        .and_then(stable_identity_prefix)
        .and_then(|prefix| vacated_source_origin(&relocation.old_path, prefix))
        .with_context(|| format!("Previous source location changed: {}", relocation.old_path))?;
    ensure!(
        same_native_file(
            relocation.source.file_identity.as_deref(),
            fingerprint.file_identity.as_deref(),
        ) && path.symlink_metadata()?.is_file()
            && path.canonicalize()? == path
            && file_identity(&File::open(path)?)? == fingerprint.file_identity,
        "Source changed while relocating {}",
        path.display(),
    );
    Ok(origin)
}

fn matches_source_format(
    file: &mut File,
    path: &Path,
    parser: &Parser,
    prior: &IndexedSource,
) -> Result<bool> {
    let (frames, compressed, _) = open_frames(
        HashReader::new(file.try_clone()?)?,
        path,
        &parser.options,
        parser.record_start.clone(),
    )?;
    file.rewind()?;
    Ok(compressed == prior.compressed && frames.format.name() == prior.format)
}

fn prepare_source(
    mut file: File,
    path: &Path,
    parser: &Parser,
    prior: Option<&IndexedSource>,
    include_prefix: bool,
    cancelled: &AtomicBool,
) -> Result<(ParsedSource, bool)> {
    if let Some(prior) = prior.filter(|prior| {
        !prior.compressed
            && prior.byte_size > 0
            && parser.record_start.is_none()
            && matches!(prior.format.as_str(), "text" | "jsonl")
    }) {
        let mut hash = HashReader::new(file)?;
        let byte_size = hash.metadata.len();
        if byte_size > prior.byte_size
            && let Some((format, line)) =
                verified_append_boundary(&mut hash, prior, path, parser, cancelled)?
        {
            if include_prefix {
                // This selector has only been proved for an earlier version,
                // or has no proof yet. Visit old offsets as well as the suffix.
                hash.file.rewind()?;
                hash.hasher = Sha256::new();
                hash.bytes_read = 0;
                return Ok((
                    ParsedSource::open_hashed(hash, path, parser, cancelled)?,
                    true,
                ));
            }
            let frames = Frames::new(
                SourceStream::Plain(BufReader::with_capacity(INPUT_BUFFER, hash)),
                format,
                parser.options.max_record_bytes,
                None,
                i64::try_from(prior.byte_size)?,
                line,
            );
            return Ok((
                ParsedSource {
                    frames,
                    headers: None,
                    compressed: false,
                },
                true,
            ));
        }
        file = hash.file;
        file.rewind()?;
    }
    Ok((ParsedSource::open(file, path, parser, cancelled)?, false))
}

fn verified_append_boundary(
    hash: &mut HashReader,
    prior: &IndexedSource,
    path: &Path,
    parser: &Parser,
    cancelled: &AtomicBool,
) -> Result<Option<(LogFormat, i64)>> {
    if path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("gz"))
    {
        return Ok(None);
    }
    let mut buffer = vec![0; INPUT_BUFFER];
    let sampled = hash.file.read(&mut buffer)?;
    hash.file.rewind()?;
    let format = infer_format(path, false, &parser.options, None, &buffer[..sampled]);
    if format.name() != prior.format {
        return Ok(None);
    }

    let mut remaining = prior.byte_size;
    let mut newlines = prior.indexed_lines.unwrap_or(0);
    let mut last = 0;
    while remaining > 0 {
        check_cancelled(cancelled)?;
        let length = remaining.min(buffer.len() as u64) as usize;
        hash.read_exact(&mut buffer[..length])?;
        if prior.indexed_lines.is_none() {
            newlines += buffer[..length]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count() as i64;
        }
        remaining -= length as u64;
        last = buffer[length - 1];
    }
    if last != b'\n' || format!("{:x}", hash.hasher.clone().finalize()) != prior.sha256 {
        return Ok(None);
    }
    Ok(Some((format, newlines + 1)))
}

struct ParsedSource {
    frames: Frames,
    headers: Option<Vec<String>>,
    compressed: bool,
}

impl ParsedSource {
    fn open(file: File, path: &Path, parser: &Parser, cancelled: &AtomicBool) -> Result<Self> {
        Self::open_hashed(HashReader::new(file)?, path, parser, cancelled)
    }

    fn open_hashed(
        hash: HashReader,
        path: &Path,
        parser: &Parser,
        cancelled: &AtomicBool,
    ) -> Result<Self> {
        let (mut frames, compressed, _) =
            open_frames(hash, path, &parser.options, parser.record_start.clone())?;
        let headers = read_headers(&mut frames, &mut Frame::default(), cancelled)
            .context("Reading delimited header")?;
        Ok(Self {
            frames,
            headers,
            compressed,
        })
    }

    fn visit(
        &mut self,
        parser: &Parser,
        path: &str,
        cancelled: &AtomicBool,
        mut visit: impl FnMut(&Frame, &str, Parsed) -> Result<()>,
    ) -> Result<ImportSummary> {
        let mut frame = Frame::default();
        let mut counts = ImportSummary::default();
        while self.frames.next(&mut frame, cancelled)? {
            let message = decode_message(&frame.bytes, frame.truncated);
            let mut parsed = parser.parse(
                &message,
                self.frames.format,
                self.headers.as_deref(),
                frame.truncated || frame.malformed,
            );
            if let Some(mut conflict) = parser
                .compare_timestamp(&parsed)
                .and_then(|comparison| comparison.conflict(&parsed, frame.start_line))
            {
                conflict.path = Some(path.chars().take(256).collect());
                return Err(conflict.into());
            }
            parsed.failed |= matches!(message, Cow::Owned(_));
            counts.parse_failures += i64::from(parsed.failed);
            counts.unknown_timestamps += i64::from(parsed.normalized_timestamp.is_none());
            counts
                .timestamp_status_counts
                .observe(parsed.timestamp_status());
            counts.oversized_records += i64::from(frame.truncated);
            if parser.matches(&message, parsed.normalized_timestamp) {
                visit(&frame, &message, parsed)?;
                counts.records += 1;
            } else {
                counts.filtered += 1;
            }
        }
        Ok(counts)
    }
}

pub(crate) struct IndexedPayloadPrefix<'a> {
    pub(crate) indexed_size: u64,
    pub(crate) byte_size: u64,
    pub(crate) sha256: &'a str,
    pub(crate) file_identity: &'a str,
}

pub(crate) fn visit_payloads(
    path: &Path,
    options_json: &str,
    format: &str,
    known_prefix: Option<IndexedPayloadPrefix<'_>>,
    cancelled: &AtomicBool,
    visit: impl FnMut(i64, i64, &str) -> Result<()>,
) -> Result<SourceFingerprint> {
    let mut options: ImportOptions =
        serde_json::from_str(options_json).context("Reading stored import options")?;
    options.format = Some(format.parse()?);
    let parser = Parser::new(&options)?;
    stream_payloads(path, &parser, known_prefix, cancelled, visit)
}

pub(crate) fn indexed_revision_batch(
    conn: &Connection,
    source_id: i64,
    fingerprint: &SourceFingerprint,
) -> Result<Option<i64>> {
    Ok(conn.query_row(
        "SELECT max(batch_id) FROM source_revisions WHERE source_id = ? AND byte_size = ? AND sha256 = ?",
        params![source_id, i64::try_from(fingerprint.byte_size)?, fingerprint.sha256],
        |row| row.get(0),
    )?)
}

fn visit_verified_payloads(
    path: &Path,
    parser: &Parser,
    expected_sha256: &str,
    cancelled: &AtomicBool,
    visit: impl FnMut(i64, i64, &str) -> Result<()>,
) -> Result<()> {
    let fingerprint = stream_payloads(path, parser, None, cancelled, visit)?;
    ensure!(
        fingerprint.sha256 == expected_sha256,
        "Original source hash has changed"
    );
    Ok(())
}

fn stream_payloads(
    path: &Path,
    parser: &Parser,
    known_prefix: Option<IndexedPayloadPrefix<'_>>,
    cancelled: &AtomicBool,
    mut visit: impl FnMut(i64, i64, &str) -> Result<()>,
) -> Result<SourceFingerprint> {
    ensure!(
        path.canonicalize()? == path && path.is_file(),
        "Original source has changed"
    );
    let mut hash = HashReader::new(File::open(path)?)?;
    let known_prefix = known_prefix.filter(|prefix| {
        prefix.byte_size > 0
            && prefix.byte_size <= prefix.indexed_size
            && hash.metadata.len() > prefix.byte_size
            && same_native_file(Some(prefix.file_identity), hash.file_identity.as_deref())
    });
    if let Some(prefix) = &known_prefix {
        hash.indexed_extent = Some(prefix.byte_size);
    }
    let mut source = ParsedSource::open_hashed(hash, path, parser, cancelled)?;
    let mut frame = Frame::default();
    while source.frames.next(&mut frame, cancelled)? {
        // Stored byte coordinates select the indexed records across all scopes.
        // The most recent selector has no bearing on reconstruction.
        let message = decode_message(&frame.bytes, frame.truncated);
        visit(frame.byte_offset, frame.byte_length, &message)?;
    }
    let fingerprint = source.frames.reader.finish()?;
    if let Some(prefix) = known_prefix {
        ensure!(
            fingerprint.sha256 == prefix.sha256,
            "Original source hash does not match the indexed prefix"
        );
        let current = open_evidence_source(path)
            .map_err(|status| anyhow::anyhow!("Original source became {status}"))?;
        ensure!(
            file_identity(&current)? == fingerprint.file_identity,
            "Source changed while reading"
        );
    }
    check_cancelled(cancelled)?;
    Ok(fingerprint)
}

#[cfg(test)]
fn read_evidence(conn: &Connection, record_id: i64) -> Result<Evidence> {
    read_evidence_with_cancel(conn, record_id, &AtomicBool::new(false))
}

pub fn read_evidence_with_cancel(
    conn: &Connection,
    record_id: i64,
    cancelled: &AtomicBool,
) -> Result<Evidence> {
    read_evidence_many(conn, &[record_id], cancelled)?
        .pop()
        .context("Evidence result is missing")
}

pub(crate) const MAX_EVIDENCE_IDS: usize = 16;
pub(crate) const MAX_CITATION_REVIEW_RECORD_BYTES: i64 = 128 * 1024;
// Invalid UTF-8 can expand to three bytes per captured byte when displayed.
const MAX_EVIDENCE_BYTES: usize = 3 * MAX_RECORD_BYTES;
pub(crate) const MAX_NEIGHBORS_PER_SIDE: usize = 20;
pub(crate) const NEIGHBOR_PREVIEW_CHARS: usize = 2048;
// Capture a character beyond the preview to detect clipping, plus any CRLF.
const NEIGHBOR_CAPTURE_BYTES: usize = (NEIGHBOR_PREVIEW_CHARS + 1) * 4 + 2;

#[derive(Clone, Copy)]
struct EvidenceSpan {
    offset: u64,
    captured_bytes: usize,
    truncated: bool,
}

impl EvidenceSpan {
    fn from_record(evidence: &Evidence, options_json: &str) -> Result<Self> {
        let options: ImportOptions = serde_json::from_str(options_json)?;
        let offset = u64::try_from(evidence.byte_offset)?;
        let length = usize::try_from(evidence.byte_length)?;
        let limit = options.max_record_bytes;
        ensure!(
            (1..=MAX_RECORD_BYTES).contains(&limit),
            "Invalid record size limit"
        );
        ensure!(
            evidence.truncated == (length > limit),
            "Invalid record span"
        );
        let captured_bytes = length.min(limit);
        offset
            .checked_add(captured_bytes as u64)
            .context("Invalid record offset")?;
        Ok(Self {
            offset,
            captured_bytes,
            truncated: evidence.truncated,
        })
    }
}

struct EvidenceRead {
    evidence: Evidence,
    original_size: i64,
    batch_id: i64,
    file_identity: Option<String>,
    span: Option<EvidenceSpan>,
}

#[derive(Clone, Copy)]
enum EvidenceMode {
    Full,
    CitationMetadata,
    CitationReview,
    OriginalSample,
}

pub fn read_evidence_many(
    conn: &Connection,
    record_ids: &[i64],
    cancelled: &AtomicBool,
) -> Result<Vec<Evidence>> {
    ensure!(
        (1..=MAX_EVIDENCE_IDS).contains(&record_ids.len()),
        "Evidence reads accept 1–16 record IDs"
    );
    read_selected_evidence(conn, record_ids, None, EvidenceMode::Full, cancelled)
}

/// Authenticate sources once per batch without retaining full record bodies.
pub(crate) fn read_citation_metadata(
    conn: &Connection,
    record_ids: &[i64],
    cancelled: &AtomicBool,
) -> Result<Vec<Evidence>> {
    ensure!(
        (1..=100).contains(&record_ids.len()),
        "Citations accept 1–100 record IDs"
    );
    read_selected_evidence(
        conn,
        record_ids,
        None,
        EvidenceMode::CitationMetadata,
        cancelled,
    )
}

pub(crate) fn read_citation_review(
    conn: &Connection,
    record_ids: &[i64],
    cancelled: &AtomicBool,
) -> Result<Vec<Evidence>> {
    ensure!(
        (1..=MAX_EVIDENCE_IDS).contains(&record_ids.len()),
        "Citation review accepts 1–16 record IDs"
    );
    read_selected_evidence(
        conn,
        record_ids,
        None,
        EvidenceMode::CitationReview,
        cancelled,
    )
}

/// Capture small records directly from the same stream used to verify the
/// source, including when a materialized copy already exists.
pub(crate) fn read_original_sample(
    conn: &Connection,
    record_ids: &[i64],
    cancelled: &AtomicBool,
) -> Result<Vec<Evidence>> {
    ensure!(
        (1..=MAX_EVIDENCE_IDS).contains(&record_ids.len()),
        "Original sample accepts 1–16 record IDs"
    );
    read_selected_evidence(
        conn,
        record_ids,
        None,
        EvidenceMode::OriginalSample,
        cancelled,
    )
}

pub fn read_evidence_with_neighbors(
    conn: &Connection,
    record_id: i64,
    neighbor_ids: &[i64],
    cancelled: &AtomicBool,
) -> Result<(Evidence, Vec<Evidence>)> {
    ensure!(
        neighbor_ids.len() <= 2 * MAX_NEIGHBORS_PER_SIDE,
        "Too many evidence neighbors"
    );
    let ids = std::iter::once(record_id)
        .chain(neighbor_ids.iter().copied())
        .collect::<Vec<_>>();
    let mut records =
        read_selected_evidence(conn, &ids, Some(record_id), EvidenceMode::Full, cancelled)?
            .into_iter();
    let evidence = records.next().context("Evidence result is missing")?;
    Ok((evidence, records.collect()))
}

fn read_selected_evidence(
    conn: &Connection,
    record_ids: &[i64],
    primary: Option<i64>,
    mode: EvidenceMode,
    cancelled: &AtomicBool,
) -> Result<Vec<Evidence>> {
    ensure!(
        !cancelled.load(Ordering::Relaxed),
        "Evidence verification cancelled"
    );

    let mut results = load_evidence_records(conn, record_ids, primary, mode)?;
    let mut sources = BTreeMap::<i64, Vec<&mut EvidenceRead>>::new();
    for result in results.values_mut() {
        sources
            .entry(result.evidence.source_id)
            .or_default()
            .push(result);
    }
    for mut records in sources.into_values() {
        ensure!(
            !cancelled.load(Ordering::Relaxed),
            "Evidence verification cancelled"
        );
        verify_evidence_source(conn, &mut records, cancelled);
    }
    ensure!(
        !cancelled.load(Ordering::Relaxed),
        "Evidence verification cancelled"
    );

    if results.len() == record_ids.len() {
        return record_ids
            .iter()
            .map(|id| {
                results
                    .remove(id)
                    .map(|entry| entry.evidence)
                    .with_context(|| format!("Unknown record {id}"))
            })
            .collect();
    }
    record_ids
        .iter()
        .map(|id| {
            results
                .get(id)
                .map(|entry| entry.evidence.clone())
                .with_context(|| format!("Unknown record {id}"))
        })
        .collect()
}

fn load_evidence_records(
    conn: &Connection,
    record_ids: &[i64],
    primary: Option<i64>,
    mode: EvidenceMode,
) -> Result<BTreeMap<i64, EvidenceRead>> {
    let parameters = vec!["?"; record_ids.len()].join(", ");
    let cached_preview_chars = NEIGHBOR_PREVIEW_CHARS + 1;
    let mut statement = conn.prepare(&format!(
        "SELECT r.id, r.source_id, s.path, s.sha256, s.compressed, r.byte_offset,
                r.byte_length, r.start_line, r.end_line,
                CASE WHEN ? THEN NULL
                     WHEN ? THEN LEFT(r.raw_message, 1)
                     WHEN ? AND r.byte_length > {MAX_CITATION_REVIEW_RECORD_BYTES}
                       THEN LEFT(r.raw_message, {cached_preview_chars})
                     WHEN r.id <> ? THEN LEFT(r.raw_message, {cached_preview_chars}) ELSE r.raw_message END,
                r.truncated,
                s.byte_size, s.options, coalesce(rev.sha256, s.sha256),
                coalesce(rev.byte_size, s.byte_size), r.batch_id, s.file_identity
         FROM records r JOIN sources s ON s.id = r.source_id
         LEFT JOIN source_revisions rev ON rev.source_id = r.source_id AND rev.batch_id = r.batch_id
         WHERE r.id IN ({parameters})",
    ))?;
    let mut rows = statement.query(duckdb::params_from_iter(
        [
            duckdb::types::Value::Boolean(matches!(mode, EvidenceMode::OriginalSample)),
            duckdb::types::Value::Boolean(matches!(mode, EvidenceMode::CitationMetadata)),
            duckdb::types::Value::Boolean(matches!(mode, EvidenceMode::CitationReview)),
        ]
        .into_iter()
        .chain(
            std::iter::once(primary)
                .chain(record_ids.iter().copied().map(Some))
                .map(|id| id.map_or(duckdb::types::Value::Null, duckdb::types::Value::BigInt)),
        ),
    ))?;
    let byte_budget = MAX_EVIDENCE_BYTES
        + primary.map_or(0, |_| 3 * NEIGHBOR_CAPTURE_BYTES * (record_ids.len() - 1));
    let mut reserved_bytes = 0usize;
    let mut results = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let compressed: bool = row.get(4)?;
        let raw_message: Option<String> = row.get(9)?;
        let current_sha256: String = row.get(3)?;
        let byte_length: i64 = row.get(6)?;
        ensure!(
            !matches!(mode, EvidenceMode::OriginalSample)
                || byte_length <= MAX_CITATION_REVIEW_RECORD_BYTES,
            "Original sample exceeds record size limit"
        );
        let evidence = Evidence {
            record_id: row.get(0)?,
            source_id: row.get(1)?,
            path: row.get(2)?,
            sha256: current_sha256.clone(),
            current_sha256,
            indexed_sha256: row.get(13)?,
            indexed_byte_size: row.get(14)?,
            verified_byte_size: None,
            offset_space: if compressed {
                "decompressed"
            } else {
                "original"
            },
            byte_offset: row.get(5)?,
            byte_length,
            start_line: row.get(7)?,
            end_line: row.get(8)?,
            payload_available: raw_message.is_some(),
            materialized: raw_message.is_some(),
            raw_message: raw_message.unwrap_or_default(),
            truncated: row.get(10)?,
            original_status: "unavailable",
        };
        let mut span = if evidence.materialized {
            None
        } else {
            EvidenceSpan::from_record(&evidence, &row.get::<_, String>(12)?).ok()
        };
        let metadata_only = matches!(mode, EvidenceMode::CitationMetadata)
            || (matches!(mode, EvidenceMode::CitationReview)
                && byte_length > MAX_CITATION_REVIEW_RECORD_BYTES);
        let capture_limit = if matches!(mode, EvidenceMode::CitationMetadata) {
            1
        } else {
            NEIGHBOR_CAPTURE_BYTES
        };
        if (metadata_only || primary.is_some_and(|id| id != evidence.record_id))
            && let Some(span) = &mut span
            && span.captured_bytes > capture_limit
        {
            span.captured_bytes = capture_limit;
            span.truncated = true;
        }
        let bytes = span.map_or(evidence.raw_message.len(), |span| 3 * span.captured_bytes);
        let occurrences = record_ids
            .iter()
            .filter(|&&id| id == evidence.record_id)
            .count();
        reserved_bytes = reserved_bytes.saturating_add(bytes.saturating_mul(occurrences));
        ensure!(
            reserved_bytes <= byte_budget,
            "Evidence byte budget exceeded. Request fewer records."
        );
        results.insert(
            evidence.record_id,
            EvidenceRead {
                evidence,
                original_size: row.get(11)?,
                batch_id: row.get(15)?,
                file_identity: row.get(16)?,
                span,
            },
        );
    }
    if let Some(id) = record_ids.iter().find(|id| !results.contains_key(id)) {
        bail!("Unknown record {id}");
    }
    Ok(results)
}

fn open_evidence_source(path: &Path) -> Result<File, &'static str> {
    match path.canonicalize() {
        Ok(current) if current != path => return Err("changed"),
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err("missing"),
        Err(_) => return Err("unavailable"),
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err("changed"),
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err("missing"),
        Err(_) => return Err("unavailable"),
    }
    File::open(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            "missing"
        } else {
            "unavailable"
        }
    })
}

struct OriginalSpans {
    size: i64,
    sha256: String,
    revision_batch: Option<i64>,
    prefix: bool,
    messages: BTreeMap<i64, String>,
}

fn verify_evidence_source(
    conn: &Connection,
    records: &mut [&mut EvidenceRead],
    cancelled: &AtomicBool,
) {
    records.sort_by_key(|record| record.span.map(|span| span.offset));
    let OriginalSpans {
        size,
        sha256,
        revision_batch,
        prefix,
        mut messages,
    } = match read_original_spans(conn, records, cancelled) {
        Ok(verified) => verified,
        Err(status) => {
            for record in records {
                record.evidence.original_status = status;
            }
            return;
        }
    };
    for record in records {
        let evidence = &mut record.evidence;
        let current = size == record.original_size && sha256 == evidence.current_sha256;
        let indexed = (size == evidence.indexed_byte_size && sha256 == evidence.indexed_sha256)
            || revision_batch.is_some_and(|batch| record.batch_id <= batch);
        if !current && !indexed {
            evidence.original_status = "changed";
            continue;
        }
        if evidence_fits(evidence, size) {
            if let Some(message) = messages.remove(&evidence.record_id) {
                evidence.raw_message = message;
                evidence.payload_available = true;
            }
            if evidence.payload_available {
                evidence.sha256.clone_from(&sha256);
                evidence.verified_byte_size = Some(size);
                evidence.original_status = match (prefix, current) {
                    (true, _) => "verified_prefix",
                    (false, true) => "verified",
                    (false, false) => "verified_indexed",
                };
            }
        }
    }
}

fn evidence_fits(evidence: &Evidence, size: i64) -> bool {
    evidence.byte_offset >= 0
        && evidence.byte_length >= 0
        && (evidence.offset_space == "decompressed"
            || evidence
                .byte_offset
                .checked_add(evidence.byte_length)
                .is_some_and(|end| end <= size))
}

fn read_original_spans(
    conn: &Connection,
    records: &[&mut EvidenceRead],
    cancelled: &AtomicBool,
) -> Result<OriginalSpans, &'static str> {
    let first = &records[0];
    let evidence = &first.evidence;
    let path = Path::new(&evidence.path);
    let file = open_evidence_source(path)?;
    let hash = HashReader::new(file).map_err(|_| "unavailable")?;
    let live_size = i64::try_from(hash.metadata.len()).map_err(|_| "unavailable")?;
    let compressed = evidence.offset_space == "decompressed";
    let known_plain_original = !compressed
        && same_native_file(
            first.file_identity.as_deref(),
            hash.file_identity.as_deref(),
        );
    // An older exact size can identify a possible restored prefix. It may
    // contain records from earlier append batches as well as its own.
    let possible_batch: Option<i64> = if live_size == first.original_size {
        None
    } else {
        conn.query_row(
            "SELECT max(batch_id) FROM source_revisions WHERE source_id = ? AND byte_size = ?",
            params![evidence.source_id, live_size],
            |row| row.get(0),
        )
        .map_err(|_| "unavailable")?
    };
    let (size, possible_batch) = if live_size == first.original_size
        || possible_batch.is_some()
        || records
            .iter()
            .any(|record| live_size == record.evidence.indexed_byte_size)
    {
        (live_size, possible_batch)
    } else if known_plain_original {
        if live_size > first.original_size {
            (first.original_size, None)
        } else {
            conn.query_row(
                "SELECT byte_size, batch_id FROM source_revisions
                 WHERE source_id=? AND byte_size<? ORDER BY byte_size DESC, batch_id DESC LIMIT 1",
                params![evidence.source_id, live_size],
                |row| Ok((row.get(0)?, Some(row.get(1)?))),
            )
            .optional()
            .map_err(|_| "unavailable")?
            .ok_or("changed")?
        }
    } else {
        return Err("changed");
    };
    let applicable = |record: &&mut EvidenceRead| {
        size == record.original_size
            || size == record.evidence.indexed_byte_size
            || possible_batch.is_some_and(|batch| record.batch_id <= batch)
    };
    if !records.iter().any(applicable) {
        return Err("changed");
    }
    let spans = records
        .iter()
        .filter_map(|record| {
            (applicable(record) && evidence_fits(&record.evidence, size))
                .then_some((record.evidence.record_id, record.span?))
        })
        .collect::<Vec<_>>();
    let extent = u64::try_from(size).map_err(|_| "unavailable")?;
    let mut checkpoints = Vec::new();
    if known_plain_original {
        // One checkpoint per requested indexed extent is sufficient. The same
        // SHA state then continues to the latest candidate without a second read.
        checkpoints.extend(records.iter().filter_map(|record| {
            let size = u64::try_from(record.evidence.indexed_byte_size).ok()?;
            (size > 0 && size < extent).then_some(IndexedEvidenceExtent {
                size,
                sha256: &record.evidence.indexed_sha256,
                batch_id: record.batch_id,
            })
        }));
        checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.size);
    }
    let EvidenceCapture {
        fingerprint,
        messages,
        earlier,
    } = read_evidence_spans(hash, extent, compressed, &spans, &checkpoints, cancelled)
        .map_err(|_| "unavailable")?;
    let current = size == first.original_size && fingerprint.sha256 == evidence.current_sha256;
    let revision_batch = if current {
        None
    } else {
        indexed_revision_batch(conn, evidence.source_id, &fingerprint).map_err(|_| "unavailable")?
    };
    let (size, sha256, revision_batch) = if current || revision_batch.is_some() {
        (size, fingerprint.sha256, revision_batch)
    } else if let Some(proof) = earlier {
        (proof.size as i64, proof.sha256, Some(proof.batch_id))
    } else {
        return Err("changed");
    };
    let prefix = size < live_size;
    if prefix
        && file_identity(&open_evidence_source(path)?).map_err(|_| "unavailable")?
            != fingerprint.file_identity
    {
        return Err("changed");
    }
    Ok(OriginalSpans {
        size,
        sha256,
        revision_batch,
        prefix,
        messages,
    })
}

struct IndexedEvidenceExtent<'a> {
    size: u64,
    sha256: &'a str,
    batch_id: i64,
}

struct VerifiedEvidenceExtent {
    size: u64,
    sha256: String,
    batch_id: i64,
}

struct EvidenceCapture {
    fingerprint: SourceFingerprint,
    messages: BTreeMap<i64, String>,
    earlier: Option<VerifiedEvidenceExtent>,
}

struct EvidenceHashReader<'a, 'b> {
    hash: &'a mut HashReader,
    checkpoints: &'a [IndexedEvidenceExtent<'b>],
    verified: Option<VerifiedEvidenceExtent>,
}

impl Read for EvidenceHashReader<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(next) = self.checkpoints.first() else {
            return self.hash.read(buffer);
        };
        let size = next.size;
        let limit = (size - self.hash.bytes_read).min(buffer.len() as u64) as usize;
        let read = self.hash.read(&mut buffer[..limit])?;
        if self.hash.bytes_read == size {
            let end = self
                .checkpoints
                .partition_point(|checkpoint| checkpoint.size == size);
            let sha256 = format!("{:x}", self.hash.hasher.clone().finalize());
            let batch_id = self.checkpoints[..end]
                .iter()
                .filter(|checkpoint| checkpoint.sha256 == sha256)
                .map(|checkpoint| checkpoint.batch_id)
                .max();
            if let Some(batch_id) = batch_id {
                self.verified = Some(VerifiedEvidenceExtent {
                    size,
                    sha256,
                    batch_id,
                });
            }
            self.checkpoints = &self.checkpoints[end..];
        }
        Ok(read)
    }
}

fn read_evidence_spans(
    mut hash: HashReader,
    extent: u64,
    compressed: bool,
    spans: &[(i64, EvidenceSpan)],
    checkpoints: &[IndexedEvidenceExtent<'_>],
    cancelled: &AtomicBool,
) -> Result<EvidenceCapture> {
    let mut buffer = vec![0; INPUT_BUFFER];
    let mut input = EvidenceHashReader {
        hash: &mut hash,
        checkpoints,
        verified: None,
    }
    .take(extent);
    let messages = if compressed && !spans.is_empty() {
        let mut decoded = MultiGzDecoder::new(&mut input);
        capture_spans(&mut decoded, spans, &mut buffer, cancelled)
    } else {
        capture_spans(&mut input, spans, &mut buffer, cancelled)
    };
    loop {
        check_cancelled(cancelled)?;
        if input.read(&mut buffer)? == 0 {
            break;
        }
    }
    let earlier = input.into_inner().verified;
    Ok(EvidenceCapture {
        fingerprint: hash.finish_extent(extent)?,
        messages,
        earlier,
    })
}

fn capture_spans(
    reader: &mut impl Read,
    spans: &[(i64, EvidenceSpan)],
    buffer: &mut [u8],
    cancelled: &AtomicBool,
) -> BTreeMap<i64, String> {
    let mut captured = BTreeMap::new();
    let mut position = 0;
    for (id, span) in spans {
        let Some(gap) = span.offset.checked_sub(position) else {
            continue;
        };
        let mut bytes = vec![0; span.captured_bytes];
        if fill_span(reader, gap, &mut bytes, buffer, cancelled).is_err() {
            // Continue hashing the raw stream. A changed compressed source
            // can fail decoding before its raw bytes have been verified.
            break;
        }
        position = span.offset + span.captured_bytes as u64;
        captured.insert(*id, decode_message(&bytes, span.truncated).into_owned());
    }
    captured
}

fn fill_span(
    reader: &mut impl Read,
    mut offset: u64,
    bytes: &mut [u8],
    buffer: &mut [u8],
    cancelled: &AtomicBool,
) -> Result<()> {
    while offset > 0 {
        check_cancelled(cancelled)?;
        let size = offset.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..size])?;
        offset -= size as u64;
    }
    for chunk in bytes.chunks_mut(INPUT_BUFFER) {
        check_cancelled(cancelled)?;
        reader.read_exact(chunk)?;
    }
    Ok(())
}

#[cfg(test)]
fn discover(
    paths: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    let roots = paths
        .iter()
        .map(|path| {
            check_cancelled(cancelled)?;
            path.canonicalize()
                .with_context(|| format!("Opening {}", path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    discover_canonical_paths(&roots, options, cancelled)
}

pub(crate) fn discover_canonical_paths(
    roots: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    let excluded = options
        .excluded_directory
        .as_deref()
        .map(|path| path.canonicalize().unwrap_or_else(|_| path.into()));
    let mut stack = roots.to_vec();
    let mut files = BTreeSet::new();
    while let Some(path) = stack.pop() {
        check_cancelled(cancelled)?;
        if excluded
            .as_ref()
            .is_some_and(|excluded| path.starts_with(excluded))
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for entry in
                fs::read_dir(&path).with_context(|| format!("Listing {}", path.display()))?
            {
                stack.push(entry?.path());
            }
        } else if metadata.is_file()
            && options.filename_contains.as_ref().is_none_or(|part| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(part))
            })
        {
            files.insert(path);
        }
    }
    Ok(files.into_iter().collect())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    ensure!(!cancelled.load(Ordering::Relaxed), "Import cancelled");
    Ok(())
}

struct HashReader {
    file: File,
    hasher: Sha256,
    bytes_read: u64,
    metadata: fs::Metadata,
    file_identity: Option<String>,
    indexed_extent: Option<u64>,
}

pub(crate) struct SourceFingerprint {
    pub(crate) sha256: String,
    pub(crate) byte_size: u64,
    modified_ns: Option<i64>,
    file_identity: Option<String>,
}

impl HashReader {
    fn new(file: File) -> Result<Self> {
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "Source is not a regular file");
        let file_identity = file_identity(&file)?;
        Ok(Self {
            file,
            hasher: Sha256::new(),
            bytes_read: 0,
            metadata,
            file_identity,
            indexed_extent: None,
        })
    }

    fn finish(self) -> Result<SourceFingerprint> {
        let extent = self.indexed_extent.unwrap_or(self.metadata.len());
        self.finish_extent(extent)
    }

    fn finish_extent(self, extent: u64) -> Result<SourceFingerprint> {
        ensure!(
            self.bytes_read == extent && extent <= self.metadata.len(),
            "Source changed while reading"
        );
        finish_fingerprint(
            &self.file,
            &self.metadata,
            self.bytes_read,
            self.file_identity,
            self.hasher,
        )
    }
}

impl Read for HashReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = self.indexed_extent.map_or(buffer.len(), |extent| {
            (extent - self.bytes_read).min(buffer.len() as u64) as usize
        });
        let read = self.file.read(&mut buffer[..limit])?;
        self.hasher.update(&buffer[..read]);
        self.bytes_read += read as u64;
        Ok(read)
    }
}

fn hash_file(file: &mut File, cancelled: &AtomicBool) -> Result<SourceFingerprint> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Source is not a regular file");
    let identity = file_identity(file)?;
    let mut bytes_read = 0;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; INPUT_BUFFER];
    loop {
        check_cancelled(cancelled)?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes_read += read as u64;
    }
    ensure!(bytes_read == metadata.len(), "Source changed while reading");
    finish_fingerprint(file, &metadata, bytes_read, identity, hasher)
}

pub(crate) fn verify_reference_source(
    path: &Path,
    expected_size: i64,
    expected_sha256: &str,
    cancelled: &AtomicBool,
) -> Result<()> {
    ensure!(
        path.canonicalize()? == path && path.symlink_metadata()?.is_file(),
        "Indexed original cannot be reopened; refresh the source before removing cached records"
    );
    let mut file = File::open(path)?;
    ensure!(
        file.metadata()?.len() == u64::try_from(expected_size)?,
        "Original source size has changed"
    );
    let fingerprint = hash_file(&mut file, cancelled)?;
    ensure!(
        fingerprint.sha256 == expected_sha256
            && fingerprint.byte_size == u64::try_from(expected_size)?,
        "Original source has changed; refresh the source before removing cached records"
    );
    Ok(())
}

fn finish_fingerprint(
    file: &File,
    before: &fs::Metadata,
    bytes_read: u64,
    identity: Option<String>,
    hasher: Sha256,
) -> Result<SourceFingerprint> {
    let after = file.metadata()?;
    ensure!(
        before.len() == after.len()
            && before.modified().ok() == after.modified().ok()
            && identity == file_identity(file)?,
        "Source changed while reading",
    );
    Ok(SourceFingerprint {
        sha256: format!("{:x}", hasher.finalize()),
        byte_size: bytes_read,
        modified_ns: modified_unix_ns(before),
        file_identity: identity,
    })
}

enum SourceStream {
    Plain(BufReader<HashReader>),
    Gzip(BufReader<MultiGzDecoder<HashReader>>),
    Preview(io::Cursor<Vec<u8>>),
}

impl SourceStream {
    fn finish(self) -> Result<SourceFingerprint> {
        match self {
            Self::Plain(reader) => reader.into_inner().finish(),
            Self::Gzip(reader) => reader.into_inner().into_inner().finish(),
            Self::Preview(_) => bail!("A bounded sample has no verified fingerprint"),
        }
    }

    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Plain(reader) => reader.fill_buf(),
            Self::Gzip(reader) => reader.fill_buf(),
            Self::Preview(reader) => reader.fill_buf(),
        }
    }

    fn consume(&mut self, amount: usize) {
        match self {
            Self::Plain(reader) => reader.consume(amount),
            Self::Gzip(reader) => reader.consume(amount),
            Self::Preview(reader) => reader.consume(amount),
        }
    }
}

fn open_frames(
    mut hash: HashReader,
    path: &Path,
    options: &ImportOptions,
    record_start: Option<regex::bytes::Regex>,
) -> Result<(Frames, bool, u64)> {
    let byte_size = hash.indexed_extent.unwrap_or(hash.metadata.len());
    let mut magic = [0, 0];
    let magic_bytes = byte_size.min(magic.len() as u64) as usize;
    let read = hash.file.read(&mut magic[..magic_bytes])?;
    hash.file.rewind()?;
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    let gzip_extension = extension.eq_ignore_ascii_case("gz");
    let compressed = gzip_extension || (read == 2 && magic == [0x1f, 0x8b]);
    ensure!(
        !compressed || hash.indexed_extent.is_none(),
        "Original source compression changed"
    );
    let mut reader = if compressed {
        SourceStream::Gzip(BufReader::with_capacity(
            INPUT_BUFFER,
            MultiGzDecoder::new(hash),
        ))
    } else {
        SourceStream::Plain(BufReader::with_capacity(INPUT_BUFFER, hash))
    };
    let sample = reader.fill_buf()?;
    let format = infer_format(path, gzip_extension, options, record_start.as_ref(), sample);
    ensure!(
        record_start.is_none() || format == LogFormat::Text,
        "record_start is only supported for text input",
    );
    let has_bom = sample.starts_with(b"\xef\xbb\xbf");
    let mut frames = Frames::new(reader, format, options.max_record_bytes, record_start, 0, 1);
    if has_bom && format != LogFormat::Text {
        frames.consume(3, 0);
    }
    Ok((frames, compressed, byte_size))
}

fn infer_format(
    path: &Path,
    gzip_extension: bool,
    options: &ImportOptions,
    record_start: Option<&regex::bytes::Regex>,
    sample: &[u8],
) -> LogFormat {
    let path = if gzip_extension {
        Path::new(path.file_stem().unwrap_or_default())
    } else {
        path
    };
    options
        .format
        .or_else(|| record_start.map(|_| LogFormat::Text))
        .or_else(|| {
            path.extension()?
                .to_str()?
                .parse()
                .ok()
                .filter(|hint| *hint != LogFormat::Text)
        })
        .unwrap_or_else(|| detect_format(sample))
}

fn detect_format(sample: &[u8]) -> LogFormat {
    let sample = sample
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(sample)
        .trim_ascii_start();
    if let Some(format) = detect_json_format(sample) {
        return format;
    }
    for (format, delimiter) in [(LogFormat::Tsv, b'\t'), (LogFormat::Csv, b',')] {
        if detect_delimited_format(sample, delimiter) {
            return format;
        }
    }
    LogFormat::Text
}

fn detect_json_format(sample: &[u8]) -> Option<LogFormat> {
    match sample.first()? {
        b'{' => {
            let line = sample.split(|byte| *byte == b'\n').next()?;
            if serde_json::from_slice::<IgnoredAny>(line).is_ok() {
                return Some(LogFormat::Jsonl);
            }
            serde_json::from_slice::<IgnoredAny>(sample)
                .ok()
                .map(|_| LogFormat::Json)
        }
        b'[' => {
            match serde_json::from_slice::<IgnoredAny>(sample) {
                Ok(_) => return Some(LogFormat::Json),
                Err(error) if error.is_eof() => {}
                Err(_) => return None,
            }
            let rest = sample[1..].trim_ascii_start();
            let mut first = serde_json::Deserializer::from_slice(rest).into_iter::<IgnoredAny>();
            first.next()?.ok()?;
            let separator = rest[first.byte_offset()..].trim_ascii_start().first()?;
            (*separator == b',').then_some(LogFormat::Json)
        }
        _ => None,
    }
}

fn detect_delimited_format(sample: &[u8], delimiter: u8) -> bool {
    if !sample
        .split(|byte| *byte == b'\n')
        .next()
        .is_some_and(|line| line.contains(&delimiter))
    {
        return false;
    }
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .from_reader(sample);
    let mut rows = reader.records();
    let (Some(Ok(headers)), Some(Ok(first))) = (rows.next(), rows.next()) else {
        return false;
    };
    (2..=512).contains(&headers.len())
        && headers.iter().all(plausible_header)
        && headers.iter().collect::<BTreeSet<_>>().len() == headers.len()
        && (headers.iter().any(|header| {
            let name = header.trim();
            NATIVE_TIMESTAMP_FIELDS
                .iter()
                .any(|candidate| name.eq_ignore_ascii_case(candidate))
                || [
                    "id",
                    "eventid",
                    "event_id",
                    "recordnumber",
                    "channel",
                    "message",
                    "level",
                    "name",
                ]
                .iter()
                .any(|candidate| name.eq_ignore_ascii_case(candidate))
        }) || first.iter().any(|field| !plausible_header(field)))
}

fn plausible_header(value: &str) -> bool {
    let mut words = value.split_whitespace().peekable();
    words.peek().is_some()
        && value.len() <= SCHEMA_PATH_BYTES
        && words.all(|word| {
            word.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '@' | '(' | '['))
                && word.chars().all(|c| {
                    c.is_alphanumeric()
                        || matches!(c, '_' | '@' | '.' | '-' | '/' | '(' | ')' | '[' | ']' | '%')
                })
        })
}

#[derive(Default)]
struct Frame {
    bytes: Vec<u8>,
    byte_offset: i64,
    byte_length: i64,
    start_line: i64,
    end_line: i64,
    truncated: bool,
    malformed: bool,
    last: Option<u8>,
}

impl Frame {
    fn append(&mut self, bytes: &[u8], max: usize) -> i64 {
        let keep = bytes.len().min(max - self.bytes.len());
        self.bytes.extend_from_slice(&bytes[..keep]);
        self.truncated |= keep < bytes.len();
        self.byte_length += bytes.len() as i64;
        self.last = bytes.last().copied().or(self.last);
        bytes.iter().filter(|byte| **byte == b'\n').count() as i64
    }
}

struct Frames {
    reader: SourceStream,
    format: LogFormat,
    offset: i64,
    line: i64,
    max_record_bytes: usize,
    json_state: JsonState,
    record_start: Option<regex::bytes::Regex>,
    lookahead: Frame,
    has_lookahead: bool,
}

#[derive(PartialEq, Eq)]
enum JsonState {
    Start,
    FirstElement,
    NextElement,
    Separator,
    Finished,
}

impl Frames {
    fn new(
        reader: SourceStream,
        format: LogFormat,
        max_record_bytes: usize,
        record_start: Option<regex::bytes::Regex>,
        offset: i64,
        line: i64,
    ) -> Self {
        Self {
            reader,
            format,
            offset,
            line,
            max_record_bytes,
            json_state: JsonState::Start,
            record_start,
            lookahead: Frame::default(),
            has_lookahead: false,
        }
    }

    fn consume(&mut self, bytes: usize, lines: i64) {
        self.reader.consume(bytes);
        self.offset += bytes as i64;
        self.line += lines;
    }

    fn next(&mut self, frame: &mut Frame, cancelled: &AtomicBool) -> Result<bool> {
        if self.record_start.is_none() {
            return self.next_frame(frame, cancelled);
        }
        if self.has_lookahead {
            std::mem::swap(frame, &mut self.lookahead);
            self.has_lookahead = false;
        } else if !self.next_frame(frame, cancelled)? {
            return Ok(false);
        }
        let mut next = std::mem::take(&mut self.lookahead);
        while self.next_frame(&mut next, cancelled)? {
            if self
                .record_start
                .as_ref()
                .is_some_and(|pattern| pattern.is_match(message_bytes(&next)))
            {
                self.has_lookahead = true;
                break;
            }
            frame.append(&next.bytes, self.max_record_bytes);
            frame.byte_length += next.byte_length - next.bytes.len() as i64;
            frame.end_line = next.end_line;
            frame.last = next.last;
            frame.truncated |= next.truncated;
            frame.malformed |= next.malformed;
        }
        self.lookahead = next;
        Ok(true)
    }

    fn next_frame(&mut self, frame: &mut Frame, cancelled: &AtomicBool) -> Result<bool> {
        check_cancelled(cancelled)?;
        let json_array_item = self.format == LogFormat::Json && self.prepare_json(cancelled)?;
        if self.format == LogFormat::Json && self.json_state == JsonState::Finished {
            return Ok(false);
        }
        frame.bytes.clear();
        frame.byte_offset = self.offset;
        frame.byte_length = 0;
        frame.start_line = self.line;
        frame.end_line = self.line;
        frame.truncated = false;
        frame.malformed = false;
        frame.last = None;

        let mut csv = CsvBoundary::FieldStart;
        let mut json = JsonBoundary::default();
        loop {
            check_cancelled(cancelled)?;
            let chunk = self.reader.fill_buf()?;
            if chunk.is_empty() {
                ensure!(!json_array_item, "Unterminated JSON array");
                frame.malformed = matches!(csv, CsvBoundary::Quoted);
                if self.format == LogFormat::Json {
                    self.json_state = JsonState::Finished;
                }
                break;
            }
            let boundary = if json_array_item {
                chunk.iter().position(|&byte| json.separator(byte))
            } else if self.format == LogFormat::Json {
                None
            } else if let Some(delimiter) = self.format.delimiter() {
                chunk
                    .iter()
                    .position(|&byte| csv.end_of_record(byte, delimiter))
            } else {
                chunk.iter().position(|&byte| byte == b'\n')
            };
            let size = boundary.map_or(chunk.len(), |position| {
                position + usize::from(!json_array_item)
            });
            let lines = frame.append(&chunk[..size], self.max_record_bytes);
            self.consume(size, lines);
            if boundary.is_some() {
                if json_array_item {
                    ensure!(frame.byte_length > 0, "Missing JSON array element");
                    self.json_state = JsonState::Separator;
                }
                break;
            }
        }
        frame.end_line = self.line - i64::from(frame.last == Some(b'\n'));
        Ok(frame.byte_length > 0)
    }

    fn prepare_json(&mut self, cancelled: &AtomicBool) -> Result<bool> {
        if self.json_state == JsonState::Finished {
            return Ok(false);
        }
        if self.json_state == JsonState::Separator {
            match self.skip_json_space(cancelled)? {
                Some(b',') => {
                    self.consume(1, 0);
                    self.json_state = JsonState::NextElement;
                }
                Some(b']') => return self.finish_array(cancelled),
                _ => bail!("Expected a separator in JSON array"),
            }
        }
        let first = self.skip_json_space(cancelled)?;
        if self.json_state == JsonState::Start && first == Some(b'[') {
            self.consume(1, 0);
            self.json_state = JsonState::FirstElement;
            return self.prepare_json(cancelled);
        }
        match (&self.json_state, first) {
            (JsonState::FirstElement, Some(b']')) => self.finish_array(cancelled),
            (JsonState::NextElement, Some(b']')) => {
                bail!("Unexpected trailing comma in JSON array")
            }
            (JsonState::FirstElement | JsonState::NextElement, None) => {
                bail!("Unterminated JSON array")
            }
            (JsonState::FirstElement | JsonState::NextElement, _) => Ok(true),
            (JsonState::Start, None) => {
                self.json_state = JsonState::Finished;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn finish_array(&mut self, cancelled: &AtomicBool) -> Result<bool> {
        self.consume(1, 0);
        ensure!(
            self.skip_json_space(cancelled)?.is_none(),
            "Data follows JSON array"
        );
        self.json_state = JsonState::Finished;
        Ok(false)
    }

    fn skip_json_space(&mut self, cancelled: &AtomicBool) -> Result<Option<u8>> {
        loop {
            check_cancelled(cancelled)?;
            let bytes = self.reader.fill_buf()?;
            if bytes.is_empty() {
                return Ok(None);
            }
            let next = bytes
                .iter()
                .position(|byte| !matches!(*byte, b' ' | b'\r' | b'\n' | b'\t'));
            let size = next.unwrap_or(bytes.len());
            let lines = bytes[..size].iter().filter(|byte| **byte == b'\n').count() as i64;
            let first = next.map(|position| bytes[position]);
            self.consume(size, lines);
            if first.is_some() {
                return Ok(first);
            }
        }
    }
}

enum CsvBoundary {
    FieldStart,
    Unquoted,
    Quoted,
    Quote,
}

impl CsvBoundary {
    fn end_of_record(&mut self, byte: u8, delimiter: u8) -> bool {
        if matches!(self, Self::Quoted) {
            if byte == b'"' {
                *self = Self::Quote;
            }
            return false;
        }
        match byte {
            b'\n' => return true,
            b'"' if matches!(self, Self::FieldStart | Self::Quote) => *self = Self::Quoted,
            _ if byte == delimiter => *self = Self::FieldStart,
            _ => *self = Self::Unquoted,
        }
        false
    }
}

#[derive(Default)]
struct JsonBoundary {
    depth: u64,
    quoted: bool,
    escaped: bool,
}

impl JsonBoundary {
    fn separator(&mut self, byte: u8) -> bool {
        if self.quoted {
            if self.escaped {
                self.escaped = false;
            } else if byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.quoted = false;
            }
            return false;
        }
        match byte {
            b',' | b']' if self.depth == 0 => return true,
            b'{' | b'[' => self.depth += 1,
            b'}' | b']' => self.depth = self.depth.saturating_sub(1),
            b'"' => self.quoted = true,
            _ => (),
        }
        false
    }
}

fn message_bytes(frame: &Frame) -> &[u8] {
    trim_record_bytes(&frame.bytes, frame.truncated)
}

fn trim_record_bytes(bytes: &[u8], truncated: bool) -> &[u8] {
    if truncated {
        return bytes;
    }
    if let Some(line) = bytes.strip_suffix(b"\n") {
        return line.strip_suffix(b"\r").unwrap_or(line);
    }
    bytes
}

pub(crate) fn decode_message(bytes: &[u8], truncated: bool) -> Cow<'_, str> {
    String::from_utf8_lossy(trim_record_bytes(bytes, truncated))
}

fn read_headers(
    frames: &mut Frames,
    frame: &mut Frame,
    cancelled: &AtomicBool,
) -> Result<Option<Vec<String>>> {
    let Some(delimiter) = frames.format.delimiter() else {
        return Ok(None);
    };
    if !frames.next(frame, cancelled)? {
        return Ok(None);
    }
    ensure!(
        !frame.truncated,
        "Delimited header exceeds the record size limit"
    );
    ensure!(!frame.malformed, "Unterminated quote in delimited header");
    let header =
        std::str::from_utf8(message_bytes(frame)).context("Delimited header is not UTF-8")?;
    let row = delimited_row(header, delimiter).context("Invalid delimited header")?;
    let fields = row.iter().map(str::to_owned).collect::<Vec<_>>();
    let unique = fields.iter().collect::<BTreeSet<_>>();
    ensure!(
        !fields.iter().any(|field| field.is_empty()) && fields.len() == unique.len(),
        "Delimited header needs distinct, nonempty field names",
    );
    Ok(Some(fields))
}

fn delimited_row(message: &str, delimiter: u8) -> Option<csv::StringRecord> {
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .terminator(csv::Terminator::Any(b'\n'))
        .from_reader(message.as_bytes());
    let mut rows = reader.records();
    let row = rows.next()?.ok()?;
    if rows.next().is_some() {
        return None;
    }
    Some(row)
}

enum CompiledRule {
    WebAccess,
    Regex(Regex),
    Delimited(u8, Vec<String>),
    KeyValue(Regex),
}

struct Parser {
    options: ImportOptions,
    search_regex: Option<Regex>,
    rule: Option<CompiledRule>,
    text_timestamp: Regex,
    variable: Regex,
    spaces: Regex,
    record_start: Option<regex::bytes::Regex>,
    timestamp_offset: Option<FixedOffset>,
}

struct Parsed {
    fields: Value,
    original_timestamp: Option<String>,
    normalized_timestamp: Option<DateTime<Utc>>,
    local_timestamp: Option<NaiveDateTime>,
    timestamp_basis: TimestampBasis,
    failed: bool,
}

impl Parsed {
    fn timestamp_status(&self) -> TimestampStatus {
        if self.normalized_timestamp.is_some() {
            TimestampStatus::Normalized
        } else if self.local_timestamp.is_some() {
            TimestampStatus::TimezoneUnknown
        } else if self.original_timestamp.is_some() {
            TimestampStatus::ParseFailed
        } else {
            TimestampStatus::Missing
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum TimestampStatus {
    Normalized,
    TimezoneUnknown,
    ParseFailed,
    Missing,
}

#[derive(Debug, Default, Serialize)]
struct TimestampStatusCounts {
    normalized: i64,
    timezone_unknown: i64,
    parse_failed: i64,
    missing: i64,
}

impl TimestampStatusCounts {
    fn observe(&mut self, status: TimestampStatus) {
        match status {
            TimestampStatus::Normalized => self.normalized += 1,
            TimestampStatus::TimezoneUnknown => self.timezone_unknown += 1,
            TimestampStatus::ParseFailed => self.parse_failed += 1,
            TimestampStatus::Missing => self.missing += 1,
        }
    }

    fn add(&mut self, other: &Self) {
        self.normalized += other.normalized;
        self.timezone_unknown += other.timezone_unknown;
        self.parse_failed += other.parse_failed;
        self.missing += other.missing;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TimestampBasis {
    Source,
    ConfiguredOffset,
    OperatorOffset,
    #[default]
    Unknown,
}

#[derive(Debug, Default, Serialize)]
struct ClockResolution {
    #[serde(rename = "local_timestamp")]
    local: Option<NaiveDateTime>,
    #[serde(rename = "timestamp")]
    normalized: Option<DateTime<Utc>>,
    #[serde(rename = "timestamp_basis")]
    basis: TimestampBasis,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum TimestampDifference {
    FractionalSeconds,
    AbsoluteTime,
    WallClock,
}

struct TimestampComparison {
    standard: ClockResolution,
    difference: Option<TimestampDifference>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TimestampValidationError {
    start_line: i64,
    original_timestamp: String,
    reason: TimestampDifference,
    standard: ClockResolution,
    proposed: ClockResolution,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

impl TimestampComparison {
    fn conflict(self, parsed: &Parsed, start_line: i64) -> Option<TimestampValidationError> {
        let reason = self.difference?;
        Some(TimestampValidationError {
            start_line,
            original_timestamp: parsed
                .original_timestamp
                .as_deref()?
                .chars()
                .take(128)
                .collect(),
            reason,
            standard: self.standard,
            proposed: ClockResolution {
                local: parsed.local_timestamp,
                normalized: parsed.normalized_timestamp,
                basis: parsed.timestamp_basis,
            },
            path: None,
        })
    }
}

impl std::fmt::Display for TimestampValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = |clock: &ClockResolution| {
            match self.reason {
                TimestampDifference::AbsoluteTime => {
                    clock.normalized.map(|value| value.to_rfc3339())
                }
                TimestampDifference::FractionalSeconds | TimestampDifference::WallClock => {
                    clock.local.map(|value| value.to_string())
                }
            }
            .unwrap_or_else(|| "unknown".to_owned())
        };
        write!(
            f,
            "Timestamp format conflict: line {} timestamp {:?} is {} in the standard parser and {} with the proposed format. Use native parsing or correct timestamp_format.",
            self.start_line,
            self.original_timestamp,
            label(&self.standard),
            label(&self.proposed)
        )?;
        if matches!(self.reason, TimestampDifference::FractionalSeconds) {
            write!(
                f,
                " Use %.f for decimal seconds (including the dot). %f reads a nanosecond count."
            )?;
        }
        if let Some(path) = &self.path {
            write!(f, " Source {path}.")?;
        }
        Ok(())
    }
}

impl std::error::Error for TimestampValidationError {}

#[derive(Default, Serialize)]
struct TimestampValidation {
    checked_records: usize,
    comparable_records: usize,
    conflicting_records: usize,
    blocking: bool,
    native_recommended: bool,
    native_timestamp_status_counts: TimestampStatusCounts,
    native_sampled_parse_failures: usize,
    native_sufficient_records: usize,
    examples: Vec<TimestampValidationError>,
}

impl TimestampValidation {
    fn observe(&mut self, parser: &Parser, proposed: &Parsed, line: i64) {
        self.checked_records += usize::from(
            parser.timestamp_format().is_some() && proposed.original_timestamp.is_some(),
        );
        if let Some(comparison) = parser.compare_timestamp(proposed) {
            self.comparable_records += 1;
            if let Some(conflict) = comparison.conflict(proposed, line) {
                self.conflicting_records += 1;
                self.blocking = true;
                if self.examples.len() < SAMPLE_RECORDS {
                    self.examples.push(conflict);
                }
            }
        }
    }

    fn observe_native(&mut self, native: &Parsed, proposed: &Parsed, invalid_utf8: bool) {
        self.native_timestamp_status_counts
            .observe(native.timestamp_status());
        self.native_sampled_parse_failures += usize::from(native.failed || invalid_utf8);
        let native_has_clock = (native.normalized_timestamp.is_some()
            || proposed.normalized_timestamp.is_none())
            && (native.local_timestamp.is_some() || proposed.local_timestamp.is_none());
        self.native_sufficient_records += usize::from(
            !invalid_utf8
                && !native.failed
                && native.fields == proposed.fields
                && native.original_timestamp == proposed.original_timestamp
                && native_has_clock,
        );
    }
}

fn named_fields(regex: &Regex, captures: regex::Captures<'_>) -> Value {
    Value::Object(
        regex
            .capture_names()
            .flatten()
            .filter_map(|name| Some((name.into(), captures.name(name)?.as_str().into())))
            .collect(),
    )
}

impl Parser {
    fn new(options: &ImportOptions) -> Result<Self> {
        ensure!(
            (1..=MAX_RECORD_BYTES).contains(&options.max_record_bytes),
            "max_record_bytes must be between 1 and 16777216",
        );
        if let (Some(since), Some(until)) = (options.since, options.until) {
            ensure!(since < until, "since must precede until");
        }
        let rule = match options.parser.as_ref().map(|parser| &parser.rule) {
            Some(ParserRule::WebAccess) => Some(CompiledRule::WebAccess),
            Some(ParserRule::Regex { pattern }) => {
                let regex = Regex::new(pattern).context("Invalid parser regular expression")?;
                ensure!(
                    regex.capture_names().any(|name| name.is_some()),
                    "Parser regular expression needs named captures",
                );
                Some(CompiledRule::Regex(regex))
            }
            Some(ParserRule::Delimited { delimiter, fields }) => {
                ensure!(
                    delimiter.is_ascii() && !matches!(*delimiter, '\n' | '\r' | '"' | '\0'),
                    "Delimited parser requires an ASCII field delimiter"
                );
                let unique = fields.iter().collect::<BTreeSet<_>>();
                ensure!(
                    !fields.is_empty()
                        && fields.iter().all(|field| !field.is_empty())
                        && unique.len() == fields.len(),
                    "Delimited parser needs distinct, nonempty field names",
                );
                Some(CompiledRule::Delimited(*delimiter as u8, fields.clone()))
            }
            Some(ParserRule::KeyValue) => Some(CompiledRule::KeyValue(Regex::new(
                r#"(?:^|\s)([A-Za-z_][A-Za-z0-9_.-]*)=(?:"([^"]*)"|'([^']*)'|([^\s]+))"#,
            )?)),
            Some(ParserRule::Native) | None => None,
        };
        Ok(Self {
            options: options.clone(),
            search_regex: options
                .regex
                .as_ref()
                .map(|value| Regex::new(value))
                .transpose()
                .context("Invalid filter regular expression")?,
            rule,
            text_timestamp: Regex::new(
                r"^\s*\[?(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)",
            )?,
            variable: Regex::new(
                r"(?i)[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|0x[a-f0-9]+|[0-9]+",
            )?,
            spaces: Regex::new(r"\s{2,}|[^\S ]")?,
            record_start: options
                .parser
                .as_ref()
                .and_then(|parser| parser.record_start.as_deref())
                .map(regex::bytes::Regex::new)
                .transpose()
                .context("Invalid record_start regular expression")?,
            timestamp_offset: options
                .parser
                .as_ref()
                .and_then(|parser| parser.timestamp_offset.as_deref())
                .map(timestamp_offset)
                .transpose()?,
        })
    }

    fn parse(
        &self,
        message: &str,
        format: LogFormat,
        headers: Option<&[String]>,
        truncated: bool,
    ) -> Parsed {
        let message = message.strip_prefix('\u{feff}').unwrap_or(message);
        let fields = if truncated {
            None
        } else if let Some(rule) = &self.rule {
            match rule {
                CompiledRule::WebAccess => crate::access_log::captures(message)
                    .map(|captures| named_fields(&crate::access_log::LINE, captures)),
                CompiledRule::Regex(regex) => regex
                    .captures(message)
                    .map(|captures| named_fields(regex, captures)),
                CompiledRule::Delimited(delimiter, names) => columns(message, *delimiter, names),
                CompiledRule::KeyValue(regex) => {
                    let fields =
                        regex
                            .captures_iter(message)
                            .fold(Map::new(), |mut map, capture| {
                                if let Some(value) = (2..=4).find_map(|index| capture.get(index)) {
                                    map.insert(capture[1].into(), value.as_str().into());
                                }
                                map
                            });
                    (!fields.is_empty()).then_some(Value::Object(fields))
                }
            }
        } else {
            match format {
                LogFormat::Jsonl | LogFormat::Json => serde_json::from_str(message).ok(),
                LogFormat::Csv | LogFormat::Tsv => {
                    headers.and_then(|fields| columns(message, format.delimiter().unwrap(), fields))
                }
                LogFormat::Text => Some(Value::Object(Map::new())),
            }
        };
        let original_timestamp = fields
            .as_ref()
            .and_then(|fields| {
                let value = fields.get(self.timestamp_field(fields)?)?;
                match value {
                    Value::String(text) => Some(text.clone()),
                    Value::Number(number) => Some(number.to_string()),
                    _ => None,
                }
            })
            .or_else(|| {
                if truncated
                    || format != LogFormat::Text
                    || self
                        .options
                        .parser
                        .as_ref()
                        .is_some_and(|rule| rule.timestamp_field.is_some())
                {
                    return None;
                }
                self.text_timestamp
                    .captures(message)
                    .map(|value| value[1].to_owned())
            });
        let clock = original_timestamp
            .as_deref()
            .map_or_else(ClockResolution::default, |timestamp| {
                self.resolve_clock(timestamp)
            });
        Parsed {
            failed: fields.is_none(),
            fields: fields.unwrap_or_else(|| Value::Object(Map::new())),
            original_timestamp,
            normalized_timestamp: clock.normalized,
            local_timestamp: clock.local,
            timestamp_basis: clock.basis,
        }
    }

    fn timestamp_format(&self) -> Option<&str> {
        self.options
            .parser
            .as_ref()
            .and_then(|parser| parser.timestamp_format.as_deref())
    }

    fn resolve_clock(&self, timestamp: &str) -> ClockResolution {
        let mut clock =
            resolve_timestamp(timestamp, self.timestamp_format(), self.timestamp_offset);
        if clock.basis == TimestampBasis::ConfiguredOffset
            && self
                .options
                .parser
                .as_ref()
                .is_some_and(|parser| parser.timestamp_offset_provenance.is_some())
        {
            clock.basis = TimestampBasis::OperatorOffset;
        }
        clock
    }

    fn compare_timestamp(&self, proposed: &Parsed) -> Option<TimestampComparison> {
        self.timestamp_format()?;
        let standard = standard_comparison_clock(proposed.original_timestamp.as_deref()?)?;
        let fraction_differs =
            standard
                .local
                .zip(proposed.local_timestamp)
                .is_some_and(|(standard, proposed)| {
                    let standard = standard.and_utc();
                    let proposed = proposed.and_utc();
                    standard.timestamp() == proposed.timestamp()
                        && standard.timestamp_subsec_nanos() != proposed.timestamp_subsec_nanos()
                });
        let difference = if fraction_differs {
            Some(TimestampDifference::FractionalSeconds)
        } else if standard.normalized.is_some()
            && standard.normalized != proposed.normalized_timestamp
        {
            Some(TimestampDifference::AbsoluteTime)
        } else if standard.local.is_some() && standard.local != proposed.local_timestamp {
            Some(TimestampDifference::WallClock)
        } else {
            None
        };
        Some(TimestampComparison {
            standard,
            difference,
        })
    }

    fn timestamp_field(&self, fields: &Value) -> Option<&str> {
        self.options
            .parser
            .as_ref()
            .and_then(|parser| parser.timestamp_field.as_deref())
            .or_else(|| {
                NATIVE_TIMESTAMP_FIELDS
                    .into_iter()
                    .find(|field| fields.get(*field).is_some())
            })
    }

    fn matches(&self, message: &str, timestamp: Option<DateTime<Utc>>) -> bool {
        self.options
            .contains
            .as_ref()
            .is_none_or(|needle| message.contains(needle))
            && self
                .search_regex
                .as_ref()
                .is_none_or(|regex| regex.is_match(message))
            && self
                .options
                .since
                .is_none_or(|since| timestamp.is_some_and(|value| value >= since))
            && self
                .options
                .until
                .is_none_or(|until| timestamp.is_some_and(|value| value < until))
    }

    fn normalize(&self, message: &str) -> String {
        let message = self.text_timestamp.replace(message, "<time>");
        let message = self.variable.replace_all(&message, "<n>");
        self.spaces.replace_all(message.trim(), " ").into_owned()
    }
}

pub(crate) fn timestamp_offset(value: &str) -> Result<FixedOffset> {
    let seconds = if value == "Z" {
        0
    } else {
        let bytes = value.as_bytes();
        ensure!(
            bytes.len() == 6
                && matches!(bytes[0], b'+' | b'-')
                && bytes[3] == b':'
                && [bytes[1], bytes[2], bytes[4], bytes[5]]
                    .iter()
                    .all(u8::is_ascii_digit),
            "timestamp_offset must be Z or a fixed offset such as +09:00"
        );
        let hours = value[1..3].parse::<i32>()?;
        let minutes = value[4..6].parse::<i32>()?;
        ensure!(
            hours < 24 && minutes < 60,
            "timestamp_offset is outside the supported range"
        );
        let sign = if bytes[0] == b'-' { -1 } else { 1 };
        sign * (hours * 3600 + minutes * 60)
    };
    FixedOffset::east_opt(seconds).context("Invalid timestamp_offset")
}

fn normalize_timestamp(
    timestamp: &str,
    format: Option<&str>,
    offset: Option<FixedOffset>,
) -> Option<(DateTime<Utc>, TimestampBasis)> {
    let clock = resolve_timestamp(timestamp, format, offset);
    Some((clock.normalized?, clock.basis))
}

fn resolve_timestamp(
    timestamp: &str,
    format: Option<&str>,
    offset: Option<FixedOffset>,
) -> ClockResolution {
    let components = format.and_then(|format| {
        let mut parsed = chrono_format::Parsed::new();
        chrono_format::parse(
            &mut parsed,
            timestamp,
            chrono_format::StrftimeItems::new(format),
        )
        .ok()?;
        Some(parsed)
    });
    if let Some(components) = &components
        && let Ok(explicit) = components.to_datetime()
    {
        // Seconds since the Unix epoch identify an absolute instant, but do
        // not themselves record a local calendar date or wall-clock reading.
        let wall_clock = components.timestamp().is_none()
            || (components.to_naive_date().is_ok() && components.to_naive_time().is_ok());
        return ClockResolution {
            local: wall_clock.then(|| explicit.naive_local()),
            normalized: Some(explicit.to_utc()),
            basis: TimestampBasis::Source,
        };
    }
    if let Ok(explicit) = DateTime::parse_from_rfc3339(timestamp) {
        return ClockResolution {
            local: Some(explicit.naive_local()),
            normalized: Some(explicit.to_utc()),
            basis: TimestampBasis::Source,
        };
    }
    let configured_local = if format.is_some() {
        // Retain the valid wall clock of a bare timestamp. Invalid embedded
        // offsets and absolute epochs must not acquire an assumed offset.
        components
            .filter(|parsed| parsed.offset().is_none() && parsed.timestamp().is_none())
            .and_then(|parsed| parsed.to_naive_datetime_with_offset(0).ok())
    } else {
        native_local_clock(timestamp)
    };
    let normalized = configured_local.zip(offset).and_then(|(time, offset)| {
        time.and_local_timezone(offset)
            .single()
            .map(|time| time.to_utc())
    });
    ClockResolution {
        // A supported ISO wall-clock token is useful even when the custom
        // layout expects an offset. That fallback does not authorize UTC.
        local: configured_local.or_else(|| format.and_then(|_| native_local_clock(timestamp))),
        normalized,
        basis: if normalized.is_some() {
            TimestampBasis::ConfiguredOffset
        } else {
            TimestampBasis::Unknown
        },
    }
}

fn native_local_clock(timestamp: &str) -> Option<NaiveDateTime> {
    timestamp
        .parse::<NaiveDateTime>()
        .or_else(|_| NaiveDateTime::parse_from_str(timestamp, "%Y-%m-%d %H:%M:%S%.f"))
        .ok()
}

fn standard_comparison_clock(timestamp: &str) -> Option<ClockResolution> {
    let timestamp = timestamp.trim();
    let standard = resolve_timestamp(timestamp, None, None);
    if standard.local.is_some() || standard.normalized.is_some() {
        return Some(standard);
    }
    let bytes = timestamp.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    // Recognize conventional ISO-like numeric offsets that RFC3339 parsing
    // does not cover, without guessing an offset for a bare timestamp.
    let explicit = ["%Y-%m-%dT%H:%M:%S%.f %z", "%Y-%m-%d %H:%M:%S%.f %z"]
        .into_iter()
        .find_map(|format| DateTime::parse_from_str(timestamp, format).ok())?;
    Some(ClockResolution {
        local: Some(explicit.naive_local()),
        normalized: Some(explicit.to_utc()),
        basis: TimestampBasis::Source,
    })
}

fn submicro_ns(timestamp: DateTime<Utc>) -> i16 {
    (timestamp.timestamp_subsec_nanos() % 1_000) as i16
}

fn local_clock_storage(local: NaiveDateTime) -> (DatabaseValue, i16) {
    // Use the same calendar encoding as DuckDB's TIMESTAMP. This does not
    // interpret the wall-clock reading as an instant in UTC.
    let value = local.and_utc();
    (
        DatabaseValue::Timestamp(TimeUnit::Microsecond, value.timestamp_micros()),
        submicro_ns(value),
    )
}

fn columns(message: &str, delimiter: u8, names: &[String]) -> Option<Value> {
    let row = delimited_row(message, delimiter)?;
    if row.len() != names.len() {
        return None;
    }
    Some(Value::Object(
        names
            .iter()
            .cloned()
            .zip(row.iter().map(Value::from))
            .collect(),
    ))
}

pub(crate) struct ReferenceParser {
    parser: Parser,
    format: LogFormat,
    headers: Option<Vec<String>>,
}

impl ReferenceParser {
    pub(crate) fn new(options_json: &str, format: &str, headers_json: &str) -> Result<Self> {
        let options =
            serde_json::from_str(options_json).context("Reading stored import options")?;
        let headers = if headers_json.is_empty() {
            None
        } else {
            serde_json::from_str(headers_json).context("Reading stored delimited header")?
        };
        Ok(Self {
            parser: Parser::new(&options)?,
            format: format.parse()?,
            headers,
        })
    }

    pub(crate) fn fields(&self, raw: &str, unreadable: bool) -> Result<String> {
        Ok(serde_json::to_string(&self.fields_value(raw, unreadable))?)
    }

    pub(crate) fn fields_value(&self, raw: &str, unreadable: bool) -> Value {
        self.parser
            .parse(raw, self.format, self.headers.as_deref(), unreadable)
            .fields
    }

    pub(crate) fn projectable_fields(&self, raw: &str) -> Option<Value> {
        let parsed = self
            .parser
            .parse(raw, self.format, self.headers.as_deref(), false);
        (!parsed.failed).then_some(parsed.fields)
    }

    pub(crate) fn indexed_timestamp_basis(&self, original: &str, indexed: &str) -> &'static str {
        let clock = self.parser.resolve_clock(original);
        let indexed = DateTime::parse_from_rfc3339(indexed)
            .ok()
            .map(|value| value.to_utc());
        match clock.basis {
            TimestampBasis::Source if indexed.is_some() && indexed == clock.normalized => "source",
            TimestampBasis::ConfiguredOffset
                if indexed.is_some() && indexed == clock.normalized =>
            {
                "configured_offset"
            }
            TimestampBasis::OperatorOffset if indexed.is_some() && indexed == clock.normalized => {
                "operator_offset"
            }
            _ => "unknown",
        }
    }

    pub(crate) fn normalize(&self, raw: &str) -> String {
        self.parser.normalize(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn database() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        init(&conn)?;
        Ok(conn)
    }

    fn replay_fields(conn: &Connection, evidence: &Evidence) -> Result<Value> {
        let (options, format, headers, unreadable) = conn.query_row(
            "SELECT s.options, s.format, coalesce(s.headers, ''), r.truncated OR r.malformed
             FROM records r JOIN sources s ON s.id = r.source_id WHERE r.id = ?",
            [evidence.record_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )?;
        let parser = ReferenceParser::new(&options, &format, &headers)?;
        Ok(serde_json::from_str(
            &parser.fields(&evidence.raw_message, unreadable)?,
        )?)
    }

    #[test]
    fn import_filters_unsorted_timestamps_and_reuses_identical_batch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("app.log");
        let original = b"2026-01-03T12:00:00Z worker 13 started\r\nunknown\n2026-01-02T04:00:00+02:00 worker 72 started\n";
        fs::write(&path, original)?;
        let options = ImportOptions {
            since: Some("2026-01-01T00:00:00Z".parse()?),
            until: Some("2026-01-03T00:00:00Z".parse()?),
            group_index: true,
            ..Default::default()
        };
        let mut conn = database()?;
        let first = import(&mut conn, std::slice::from_ref(&path), &options)?;
        assert_eq!(first.batch_id, Some(1));
        assert_eq!(first.records, 1);
        assert_eq!(first.reference_records, 1);
        assert_eq!(first.filtered, 2);
        assert_eq!(first.unknown_timestamps, 1);
        let evidence = read_evidence(&conn, 1)?;
        let start = evidence.byte_offset as usize;
        let end = start + evidence.byte_length as usize;
        assert_eq!(evidence.start_line, 3);
        assert_eq!(evidence.end_line, 3);
        assert_eq!(evidence.original_status, "verified");
        assert_eq!(evidence.offset_space, "original");
        assert!(evidence.payload_available);
        assert!(!evidence.materialized);
        assert_eq!(
            &original[start..end],
            b"2026-01-02T04:00:00+02:00 worker 72 started\n"
        );
        let (timestamp, group, has_payload) = conn.query_row(
            "SELECT epoch(normalized_timestamp)::BIGINT, normalized_sha256,
                    raw_message IS NOT NULL OR parsed_fields IS NOT NULL OR normalized_message IS NOT NULL
             FROM records",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?)),
        )?;
        let time: DateTime<Utc> = "2026-01-02T02:00:00Z".parse()?;
        assert_eq!(timestamp, time.timestamp());
        assert_eq!(
            group,
            format!("{:x}", Sha256::digest("<time> worker <n> started"))
        );
        assert!(!has_payload);
        let repeated = import(&mut conn, std::slice::from_ref(&path), &options)?;
        assert_eq!(repeated.batch_id, None);
        assert_eq!(repeated.skipped_sources, 1);
        assert_eq!(repeated.records, 0);
        let mut altered = original.to_vec();
        altered[0] = b'9';
        fs::write(&path, altered)?;
        let changed = read_evidence(&conn, 1)?;
        assert_eq!(changed.original_status, "changed");
        assert!(!changed.payload_available);
        let cancelled = AtomicBool::new(true);
        assert!(read_evidence_with_cancel(&conn, 1, &cancelled).is_err());
        fs::remove_file(&path)?;
        let missing = read_evidence(&conn, 1)?;
        assert_eq!(missing.original_status, "missing");
        assert!(!missing.payload_available);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn identical_copy_refreshes_file_identity_even_when_mtime_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let replacement = dir.path().join("identical-copy");
        let paths = std::slice::from_ref(&path);
        fs::write(&path, "routine event\n")?;
        let options = ImportOptions::default();
        let mut conn = database()?;
        import(&mut conn, paths, &options)?;
        let original = File::open(&path)?;
        let expected_mtime = original.metadata()?.modified()?;
        let before: Option<String> = conn.query_row(
            "SELECT file_identity FROM sources WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        fs::copy(&path, &replacement)?;
        File::open(&replacement)?
            .set_times(std::fs::FileTimes::new().set_modified(expected_mtime))?;
        fs::rename(replacement, &path)?;
        let expected_identity = file_identity(&File::open(&path)?)?;

        let refreshed = import(&mut conn, paths, &options)?;
        assert_eq!(refreshed.batch_id, None);
        assert_eq!(refreshed.skipped_sources, 1);
        assert_eq!(
            refreshed.refreshed_sources,
            i64::from(before != expected_identity)
        );
        let persisted: Option<String> = conn.query_row(
            "SELECT file_identity FROM sources WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(persisted, expected_identity);
        Ok(())
    }

    #[test]
    fn group_index_backfills_without_replacing_the_source_or_record_ids() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let paths = std::slice::from_ref(&path);
        let mut conn = database()?;
        let reference_only = ImportOptions::default();
        let group_index = ImportOptions {
            filename_contains: Some("events".to_owned()),
            group_index: true,
            ..Default::default()
        };
        fs::write(&path, "observed 1\nobserved 2\n")?;
        let original = import(&mut conn, paths, &reference_only)?;
        assert_eq!(original.records, 2);
        let optimized = import(&mut conn, paths, &group_index)?;
        assert_eq!(optimized.batch_id, None);
        assert_eq!(optimized.backfilled_group_keys, 2);
        assert_eq!(optimized.replaced_sources, 0);
        let repeated = import(&mut conn, paths, &group_index)?;
        assert_eq!(repeated.backfilled_group_keys, 0);

        fs::write(&path, "observed 1\nobserved 2\nobserved 3\n")?;
        let appended = import(&mut conn, paths, &reference_only)?;
        assert_eq!(appended.appended_sources, 1);
        fs::write(&path, "observed 1\nobserved 2\nobserved 3\nobserved 4\n")?;
        let appended = import(&mut conn, paths, &group_index)?;
        assert_eq!(appended.appended_sources, 1);
        assert_eq!(appended.backfilled_group_keys, 1);
        let mut query = conn.prepare(
            "SELECT id, source_id, batch_id, normalized_sha256 FROM records ORDER BY id",
        )?;
        let records = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<duckdb::Result<Vec<_>>>()?;
        let digest = format!("{:x}", Sha256::digest("observed <n>"));
        assert_eq!(
            records,
            vec![
                (1, 1, 1, digest.clone()),
                (2, 1, 1, digest.clone()),
                (3, 1, 2, digest.clone()),
                (4, 1, 3, digest)
            ]
        );
        Ok(())
    }

    #[test]
    fn parser_failures_are_visible_per_record() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.jsonl");
        fs::write(
            &path,
            b"{\"message\":\"valid\"}\n{invalid}\n{\"message\":\"\xff\"}\n",
        )?;
        let mut conn = database()?;
        let summary = import(&mut conn, &[path], &ImportOptions::default())?;
        assert_eq!(summary.records, 3);
        assert_eq!(summary.parse_failures, 2);
        assert_eq!(
            summary.parse_recovery.unwrap()["read_args"]["ids"],
            json!(["E2", "E3"])
        );
        let failures = conn
            .prepare("SELECT parse_failed FROM records ORDER BY id")?
            .query_map([], |row| row.get::<_, bool>(0))?
            .collect::<duckdb::Result<Vec<_>>>()?;
        assert_eq!(failures, [false, true, true]);
        Ok(())
    }

    #[test]
    fn parse_recovery_samples_only_new_ids_across_filtered_and_repaired_indexes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        fs::write(&path, "a:one\nb=two\nc:three\nd:four\ne:five\n")?;
        let conn = database()?;
        crate::inventory::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        crate::inventory::refresh(&conn, &[path], &ImportOptions::default(), &cancelled)?;
        let index = |options| {
            crate::inventory::index_with_options(&conn, 1, Some(options), false, &cancelled)
        };
        let options = |pattern: &str, contains| ImportOptions {
            format: Some(LogFormat::Text),
            contains,
            parser: Some(ParserDefinition {
                rule: ParserRule::Regex {
                    pattern: pattern.into(),
                },
                timestamp_field: None,
                timestamp_format: None,
                timestamp_offset: None,
                timestamp_offset_provenance: None,
                record_start: None,
            }),
            ..Default::default()
        };
        let raw = index(ImportOptions::default())?;
        assert_eq!(raw["parse_recovery"]["raw_text"], true);
        let pattern = "^(?P<key>.)=(?P<value>.+)$";
        let filtered = index(options(pattern, Some("a:".into())))?;
        assert_eq!(filtered["parse_failures"], 4);
        assert_eq!(filtered["parse_recovery"]["newly_indexed_failures"], 1);
        assert_eq!(
            filtered["parse_recovery"]["read_args"]["ids"],
            json!(["E6"])
        );
        let expanded = index(options(pattern, None))?;
        assert_eq!(expanded["overlapping_records"], 1);
        assert_eq!(expanded["parse_recovery"]["newly_indexed_failures"], 3);
        assert_eq!(
            expanded["parse_recovery"]["read_args"]["ids"],
            json!(["E8", "E10"])
        );
        let repaired = index(options("^(?P<key>.)[=:](?P<value>.+)$", None))?;
        assert_eq!(repaired["parse_failures"], 0);
        assert!(repaired.get("parse_recovery").is_none());
        assert_ne!(expanded["source_id"], repaired["source_id"]);
        assert_eq!(read_evidence(&conn, 8)?.raw_message, "c:three");
        assert_eq!(read_evidence(&conn, 10)?.raw_message, "e:five");
        Ok(())
    }

    #[test]
    fn cached_payload_survives_missing_original_without_parsed_copies() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cached.log");
        fs::write(&path, "accepted 42\r\n")?;
        let mut conn = database()?;
        import(
            &mut conn,
            std::slice::from_ref(&path),
            &ImportOptions::default(),
        )?;
        conn.execute(
            "UPDATE records SET raw_message = ? WHERE id = 1",
            ["accepted 42"],
        )?;
        fs::remove_file(&path)?;
        let evidence = read_evidence(&conn, 1)?;
        assert_eq!(evidence.original_status, "missing");
        assert_eq!(evidence.raw_message, "accepted 42");
        assert!(evidence.payload_available);
        assert!(evidence.materialized);
        Ok(())
    }

    #[test]
    fn batch_evidence_preserves_order_and_withholds_changed_live_payloads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let second = dir.path().join("other.log");
        fs::write(&path, "first\nsecond\nthird\n")?;
        fs::write(&second, "separate\n")?;
        let mut conn = database()?;
        let cancelled = AtomicBool::new(false);
        import(
            &mut conn,
            &[path.clone(), second],
            &ImportOptions::default(),
        )?;
        conn.execute(
            "UPDATE records SET raw_message = 'cached second' WHERE id = 2",
            [],
        )?;

        let requested = [3, 1, 4, 2, 3];
        let read = read_evidence_many(&conn, &requested, &cancelled)?;
        assert_eq!(
            read.iter().map(|item| item.record_id).collect::<Vec<_>>(),
            requested
        );
        assert_eq!(
            read.iter()
                .map(|item| item.raw_message.as_str())
                .collect::<Vec<_>>(),
            ["third", "first", "separate", "cached second", "third"]
        );
        assert!(read.iter().all(|item| item.original_status == "verified"));
        assert!(read_evidence_many(&conn, &[1; 17], &cancelled).is_err());
        assert!(read_evidence_many(&conn, &[1, 999], &cancelled).is_err());

        // A same-size replacement defeats a size check. None of its live
        // excerpts may be returned until its content digest matches.
        fs::write(path, "FIRST\nsecond\nTHIRD\n")?;
        let changed = read_evidence_many(&conn, &[3, 2, 1], &cancelled)?;
        assert!(changed.iter().all(|item| item.original_status == "changed"));
        assert!(!changed[0].payload_available);
        assert!(changed[0].raw_message.is_empty());
        assert_eq!(changed[1].raw_message, "cached second");
        assert!(changed[1].materialized);
        assert!(!changed[2].payload_available);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn evidence_keeps_the_largest_requested_indexed_prefix_that_still_matches() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("events.log");
        let paths = std::slice::from_ref(&source);
        let first = "older evidence\n";
        let second = format!("{first}second evidence\n");
        let latest = format!("{second}newer evidence\n");
        let mut conn = database()?;
        let options = ImportOptions::default();
        fs::write(&source, first)?;
        if file_identity(&File::open(&source)?)?.is_none() {
            return Ok(());
        }
        import(&mut conn, paths, &options)?;
        fs::write(&source, &second)?;
        import(&mut conn, paths, &options)?;
        fs::write(&source, &latest)?;
        import(&mut conn, paths, &options)?;

        fs::write(
            &source,
            format!("{second}edited evidence and additional unindexed text\n"),
        )?;
        let evidence = read_evidence_many(&conn, &[3, 2, 1], &AtomicBool::new(false))?;
        assert_eq!(evidence[0].original_status, "changed");
        assert!(!evidence[0].payload_available);
        assert_eq!(evidence[1].raw_message, "second evidence");
        assert_eq!(evidence[2].raw_message, "older evidence");
        for old in &evidence[1..] {
            assert_eq!(old.original_status, "verified_prefix");
            assert_eq!(old.verified_byte_size, Some(second.len() as i64));
            assert_eq!(old.sha256, evidence[1].indexed_sha256);
        }
        let selected = read_evidence(&conn, 1)?;
        assert_eq!(selected.verified_byte_size, Some(first.len() as i64));
        assert_eq!(selected.sha256, selected.indexed_sha256);

        // The full length can match the current index while an indexed suffix differs.
        fs::write(&source, format!("{second}alter evidence\n"))?;
        assert_eq!(source.metadata()?.len(), latest.len() as u64);
        let selected = read_evidence(&conn, 1)?;
        assert_eq!(selected.original_status, "verified_prefix");
        assert_eq!(selected.raw_message, "older evidence");

        let foreign = directory.path().join("foreign.log");
        fs::copy(&source, &foreign)?;
        fs::rename(&foreign, &source)?;
        let unverified = read_evidence(&conn, 1)?;
        assert_eq!(unverified.original_status, "changed");
        assert!(!unverified.payload_available);
        Ok(())
    }

    #[test]
    fn migration_retains_legacy_payloads_and_initializes_cache_counts() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE sources (
                 id BIGINT, path VARCHAR, batch_id BIGINT, sha256 VARCHAR,
                 byte_size BIGINT, records BIGINT NOT NULL, options VARCHAR NOT NULL
             );
             INSERT INTO sources VALUES (1, 'events.log', 1, 'old', 9, 1, '{}');
             INSERT INTO sources VALUES (2, 'events.log', 2, 'new', 11, 1, '{}');
             CREATE TABLE records (
                 id BIGINT, source_id BIGINT, original_timestamp VARCHAR, normalized_timestamp TIMESTAMP,
                 raw_message VARCHAR NOT NULL, parsed_fields VARCHAR NOT NULL,
                 normalized_message VARCHAR NOT NULL
             );
             INSERT INTO records VALUES
                 (1, 2, '1969-12-31T23:59:59.999999999Z',
                  TIMESTAMP '1969-12-31 23:59:59.999999', 'event 12', '{}', 'event <n>');",
        )?;
        assert!(needs_migration(&conn)?);
        conn.execute(
            "ALTER TABLE sources ADD COLUMN materialized BOOLEAN DEFAULT TRUE",
            [],
        )?;
        conn.execute(
            "ALTER TABLE records ALTER COLUMN raw_message DROP NOT NULL",
            [],
        )?;
        assert!(needs_migration(&conn)?);
        init(&conn)?;
        init(&conn)?;
        assert!(!needs_migration(&conn)?);
        let (count, marked_cached, raw, normalized) = conn.query_row(
            "SELECT CASE WHEN materialized THEN records ELSE coalesce(cached_records, 0) END,
                    materialized, raw_message, normalized_message
             FROM records CROSS JOIN sources WHERE sources.active",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )?;
        assert_eq!(count, 1);
        assert!(marked_cached);
        assert_eq!(raw, "event 12");
        assert_eq!(normalized, "event <n>");
        let residual: i16 =
            conn.query_row("SELECT normalized_submicro_ns FROM records", [], |row| {
                row.get(0)
            })?;
        assert_eq!(residual, 999);
        let (active, revisions) = conn.query_row(
            "SELECT (SELECT count(*) FROM sources WHERE active), (SELECT count(*) FROM source_revisions)",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        assert_eq!((active, revisions), (1, 2));
        Ok(())
    }

    #[test]
    fn new_imports_retain_submicroseconds_across_the_rfc3339_range() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let first = "0001-01-01T00:00:00.123456789Z";
        let last = "9999-12-31T23:59:59.000123456Z";
        fs::write(&path, format!("{first} early\n{last} late\n"))?;
        let mut conn = database()?;
        import(&mut conn, &[path], &ImportOptions::default())?;
        let mut statement = conn.prepare(
            "SELECT epoch_us(normalized_timestamp), normalized_submicro_ns FROM records ORDER BY id",
        )?;
        let values = statement
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i16>(1)?)))?
            .collect::<duckdb::Result<Vec<_>>>()?;
        assert_eq!(
            values,
            [
                (first.parse::<DateTime<Utc>>()?.timestamp_micros(), 789),
                (last.parse::<DateTime<Utc>>()?.timestamp_micros(), 456),
            ]
        );
        Ok(())
    }

    #[test]
    fn fixed_offset_parses_local_clocks_and_preserves_embedded_offsets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("facility.jsonl");
        fs::write(
            &path,
            concat!(
                "{\"clock\":\"2024/01/02 03:04:05.000001234\",\"event\":\"local clock\"}\n",
                "{\"clock\":\"2024-01-02T03:04:05.000001234-04:00\",\"event\":\"own offset\"}\n",
                "{\"clock\":\"unreadable\",\"event\":\"unknown clock\"}\n",
            ),
        )?;
        let options: ImportOptions = serde_json::from_value(json!({
            "parser":{"type":"native","timestamp_field":"clock","timestamp_format":"%Y/%m/%d %H:%M:%S%.f", "timestamp_offset":"+09:00"}
        }))?;
        let preview = preview_import(&path, &options, &AtomicBool::new(false))?;
        assert_eq!(preview["sampled_unknown_timestamps"], 1);
        assert_eq!(
            preview["samples"][0]["timestamp_basis"],
            "configured_offset"
        );
        assert_eq!(preview["samples"][1]["timestamp_basis"], "source");
        assert_eq!(preview["samples"][2]["timestamp_basis"], "unknown");
        assert_eq!(
            preview["samples"][0]["timestamp"],
            "2024-01-01T18:04:05.000001234Z"
        );
        assert_eq!(
            preview["samples"][1]["timestamp"],
            "2024-01-02T07:04:05.000001234Z"
        );
        let mut conn = database()?;
        let imported = import(&mut conn, &[path], &options)?;
        assert_eq!(imported.unknown_timestamps, 1);
        let recovered: (i64, i16) = conn.query_row(
            "SELECT epoch_us(normalized_timestamp), normalized_submicro_ns FROM records WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(
            recovered,
            (
                DateTime::parse_from_rfc3339("2024-01-01T18:04:05.000001234Z")?.timestamp_micros(),
                234
            )
        );
        assert!(timestamp_offset("+14:60").is_err());
        assert!(timestamp_offset("Asia/Tokyo").is_err());
        assert_eq!(normalize_timestamp("2024-01-02T03:04:05", None, None), None);
        Ok(())
    }

    #[test]
    fn windows_csv_never_infers_a_timezone_for_naive_time_created() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Security.csv");
        let local = "2026-01-02 03:04:05.123456789";
        let expected = "2026-01-02T03:04:05.123456789Z";
        fs::write(
            &path,
            format!(
                "TimeCreated,RecordNumber\n{local},7\n{expected},8\n2026-01-02T12:04:05.123456789+09:00,9\n"
            ),
        )?;
        let custom = serde_json::from_value(json!({"parser":{
            "type":"native", "timestamp_field":"TimeCreated", "timestamp_format":"%Y-%m-%d %H:%M:%S%.f"
        }}))?;
        for options in [ImportOptions::default(), custom] {
            let preview = preview_import(&path, &options, &AtomicBool::new(false))?;
            assert_eq!(preview["sampled_unknown_timestamps"], 1);
            let samples = preview["samples"].as_array().unwrap();
            assert_eq!(samples[0]["original_timestamp"], local);
            assert_eq!(samples[0]["timestamp"], Value::Null);
            assert_eq!(
                samples[0]["local_timestamp"],
                "2026-01-02T03:04:05.123456789"
            );
            assert_eq!(samples[0]["timestamp_basis"], "unknown");
            assert_eq!(samples[0]["parse_failed"], false);
            for sample in &samples[1..] {
                assert_eq!(sample["timestamp"], expected);
                assert_eq!(sample["timestamp_basis"], "source");
            }

            let mut conn = database()?;
            let summary = import(&mut conn, std::slice::from_ref(&path), &options)?;
            assert_eq!(summary.unknown_timestamps, 1);
            let indexed = conn.query_row(
                "SELECT original_timestamp, normalized_timestamp IS NULL FROM records WHERE id=1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
            )?;
            assert_eq!(indexed, (local.to_owned(), true));
            let precise: i64 = conn.query_row(
                "SELECT count(*) FROM records WHERE normalized_submicro_ns=789",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(precise, 2);
            let mut statement = conn.prepare(
                "SELECT strftime(local_timestamp, '%Y-%m-%d %H:%M:%S.%f'), local_submicro_ns
                 FROM records ORDER BY id",
            )?;
            let local_times = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i16>(1)?))
                })?
                .collect::<duckdb::Result<Vec<_>>>()?;
            assert_eq!(
                local_times,
                [
                    ("2026-01-02 03:04:05.123456".to_owned(), 789),
                    ("2026-01-02 03:04:05.123456".to_owned(), 789),
                    ("2026-01-02 12:04:05.123456".to_owned(), 789),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn preview_and_import_reject_distorted_decimal_seconds_in_csv() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("clock.csv");
        fs::write(
            &path,
            "timestamp,action\n2026-03-04 10:02:01.5,one\n2026-03-04 10:02:01.123,three\n2026-03-04 10:02:01.509504,six\n2026-03-04 10:02:01.123456789,nine\nunknown,invalid\n",
        )?;
        let incorrect = serde_json::from_value(json!({"parser":{
            "type":"native", "timestamp_field":"timestamp", "timestamp_format":"%Y-%m-%d %H:%M:%S.%f"
        }}))?;
        let cancelled = AtomicBool::new(false);
        let preview = preview_import(&path, &incorrect, &cancelled)?;
        let check = &preview["timestamp_validation"];
        assert_eq!(check["checked_records"], 5);
        assert_eq!(check["comparable_records"], 4);
        assert_eq!(check["conflicting_records"], 3);
        assert_eq!(check["blocking"], true);
        assert_eq!(check["native_recommended"], true);
        assert_eq!(check["examples"][0]["reason"], "fractional_seconds");
        assert_eq!(
            check["examples"][0]["standard"]["local_timestamp"],
            "2026-03-04T10:02:01.500"
        );
        assert_eq!(check["examples"][0]["standard"]["timestamp"], Value::Null);
        assert_eq!(
            check["examples"][0]["proposed"]["local_timestamp"],
            "2026-03-04T10:02:01.000000005"
        );
        assert_eq!(
            preview["timestamp_status_counts"],
            json!({
                "normalized":0,"timezone_unknown":4,"parse_failed":1,"missing":0
            })
        );
        assert_eq!(
            preview["samples"][0]["timestamp_status"],
            "timezone_unknown"
        );
        assert_eq!(preview["samples"][4]["timestamp_status"], "parse_failed");

        let mut conn = database()?;
        let error = import(&mut conn, std::slice::from_ref(&path), &incorrect).unwrap_err();
        assert!(error.is::<TimestampValidationError>());
        assert!(
            error
                .to_string()
                .starts_with("Timestamp format conflict: line 2")
        );
        assert!(error.to_string().contains("Use %.f for decimal seconds"));
        let records: i64 = conn.query_row("SELECT count(*) FROM records", [], |row| row.get(0))?;
        assert_eq!(records, 0);

        let corrected = serde_json::from_value(json!({"parser":{
            "type":"native", "timestamp_field":"timestamp", "timestamp_format":"%Y-%m-%d %H:%M:%S%.f"
        }}))?;
        assert_eq!(
            preview_import(&path, &corrected, &cancelled)?["timestamp_validation"]["blocking"],
            false
        );
        let result = serde_json::to_value(import(&mut conn, &[path], &corrected)?)?;
        assert_eq!(result["records"], 5);
        assert_eq!(
            result["timestamp_status_counts"],
            preview["timestamp_status_counts"]
        );
        let nanos: i16 = conn.query_row(
            "SELECT local_submicro_ns FROM records WHERE id=4",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(nanos, 789);
        Ok(())
    }

    #[test]
    fn timezone_offsets_are_compared_without_overriding_the_source_clock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rotations.jsonl");
        fs::write(
            &path,
            concat!(
                "{\"clock\":\"2026-03-04T10:02:01.03-04:00\"}\n",
                "{\"clock\":\"2026-03-04T10:02:01.02+0930\"}\n",
                "{\"event\":\"without clock\"}\n",
            ),
        )?;
        let options = |layout| {
            serde_json::from_value::<ImportOptions>(json!({"parser":{
                "type":"native", "timestamp_field":"clock", "timestamp_format":layout,
                "timestamp_offset":"+01:00"
            }}))
        };
        let cancelled = AtomicBool::new(false);
        let bad = options("%Y-%m-%dT%H:%M:%S.%f%z")?;
        let preview = preview_import(&path, &bad, &cancelled)?;
        let check = &preview["timestamp_validation"];
        assert_eq!(check["comparable_records"], 2);
        assert_eq!(check["conflicting_records"], 2);
        assert_eq!(
            check["examples"][0]["standard"]["timestamp"],
            "2026-03-04T14:02:01.030Z"
        );
        assert_eq!(
            check["examples"][1]["standard"]["timestamp"],
            "2026-03-04T00:32:01.020Z"
        );
        assert_eq!(preview["timestamp_status_counts"]["missing"], 1);

        let good = options("%Y-%m-%dT%H:%M:%S%.f%z")?;
        let mut conn = database()?;
        let result = import(&mut conn, &[path], &good)?;
        assert_eq!(result.records, 3);
        assert_eq!(result.timestamp_status_counts.normalized, 2);
        Ok(())
    }

    #[test]
    fn late_conflicts_do_not_commit_even_when_filtered_and_custom_nanosecond_counts_work()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let content = "tick:2026-03-04 10:02:01.000000001|probe\n".repeat(PREVIEW_CHECKED_RECORDS)
            + "tick:2026-03-04 10:02:01.02|skip\n";
        fs::write(&path, content)?;
        let options = |layout| {
            serde_json::from_value::<ImportOptions>(json!({"parser":{
                "type":"regex", "pattern":"^tick:(?P<clock>[^|]+)\\|(?P<message>.+)$",
                "timestamp_field":"clock", "timestamp_format":layout
            }}))
        };
        let mut conn = database()?;
        let good = options("%Y-%m-%d %H:%M:%S%.f")?;
        let original = import(&mut conn, std::slice::from_ref(&path), &good)?;
        let mut wrong = options("%Y-%m-%d %H:%M:%S.%f")?;
        wrong.contains = Some("probe".to_owned());
        let cancelled = AtomicBool::new(false);
        assert_eq!(
            preview_import(&path, &wrong, &cancelled)?["timestamp_validation"]["blocking"],
            false
        );
        let error = import(&mut conn, std::slice::from_ref(&path), &wrong).unwrap_err();
        assert!(error.is::<TimestampValidationError>());
        let stable = conn.query_row(
            "SELECT (SELECT count(*) FROM sources WHERE active), (SELECT count(*) FROM import_batches),
                    (SELECT count(*) FROM records), (SELECT max(id) FROM records)", [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?)),
        )?;
        assert_eq!(stable, (1, 1, original.records, original.records));

        let independent = dir.path().join("independent.txt");
        fs::write(&independent, "tick:04/03/2026 10:02:01 ns=75|precision\n")?;
        let nanos = options("%d/%m/%Y %H:%M:%S ns=%f")?;
        let projected = preview_import(&independent, &nanos, &cancelled)?;
        assert_eq!(projected["timestamp_validation"]["blocking"], false);
        assert_eq!(
            projected["samples"][0]["local_timestamp"],
            "2026-03-04T10:02:01.000000075"
        );
        assert_eq!(projected["samples"][0]["timestamp"], Value::Null);
        assert_eq!(
            projected["samples"][0]["timestamp_status"],
            "timezone_unknown"
        );
        assert_eq!(import(&mut conn, &[independent], &nanos)?.records, 1);
        Ok(())
    }

    #[test]
    fn migration_recovers_wall_clocks_offline_without_changing_indexed_instants() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let path = folder.path().join("legacy.csv");
        let bare = "2026/01/02 03:04:05.987654321";
        let explicit = "2026-01-02T03:04:05.987654321-04:00";
        fs::write(
            &path,
            format!("TimeCreated,event\n{bare},bare\n{explicit},explicit\nunknown,invalid\n"),
        )?;
        let options = serde_json::from_value(json!({"parser":{
            "type":"native", "timestamp_field":"TimeCreated", "timestamp_format":"%Y/%m/%d %H:%M:%S%.f",
            "timestamp_offset":"+09:00"
        }}))?;
        let mut conn = database()?;
        import(&mut conn, std::slice::from_ref(&path), &options)?;
        type IndexedInstant = (i64, String, Option<i64>, Option<i16>);
        let original_instants = |conn: &Connection| -> Result<Vec<IndexedInstant>> {
            let mut statement = conn.prepare(
                "SELECT id, original_timestamp, epoch_us(normalized_timestamp), normalized_submicro_ns
                 FROM records ORDER BY id"
            )?;
            Ok(statement
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<duckdb::Result<Vec<_>>>()?)
        };
        let before = original_instants(&conn)?;
        conn.execute("ALTER TABLE records DROP COLUMN local_timestamp", [])?;
        conn.execute("ALTER TABLE records DROP COLUMN local_submicro_ns", [])?;
        conn.execute(
            "DELETE FROM log_index_migrations WHERE name='local_clock'",
            [],
        )?;
        fs::remove_file(path)?;
        assert!(needs_migration(&conn)?);
        init(&conn)?;
        assert!(!needs_migration(&conn)?);
        assert_eq!(original_instants(&conn)?, before);
        let local_stamp: NaiveDateTime = "2026-01-02T03:04:05.987654321".parse()?;
        let recovered: i64 = conn.query_row(
            "SELECT count(*) FROM records WHERE epoch_us(local_timestamp)=? AND local_submicro_ns=321",
            [local_stamp.and_utc().timestamp_micros()],
            |row| row.get(0),
        )?;
        assert_eq!(recovered, 2);
        let invalid: bool = conn.query_row(
            "SELECT local_timestamp IS NULL AND local_submicro_ns IS NULL FROM records WHERE id=3",
            [],
            |row| row.get(0),
        )?;
        assert!(invalid);
        init(&conn)?;
        assert_eq!(original_instants(&conn)?, before);
        assert!(resolve_timestamp("0", Some("%s"), None).local.is_none());
        let local_only = resolve_timestamp(
            "2026-01-02T03:04:05.987654321",
            Some("%+"),
            Some(timestamp_offset("+09:00")?),
        );
        assert_eq!(local_only.local, Some(local_stamp));
        assert!(local_only.normalized.is_none());
        Ok(())
    }

    #[test]
    fn native_sampling_detects_headered_csv_without_renaming_or_parser_options() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("windows-export.log");
        let time = "2026-01-02 03:04:05.123456789";
        fs::write(
            &path,
            format!("\u{feff}TimeCreated,Event ID,Message\r\n{time},4625,\"one\r\ntwo\"\r\n"),
        )?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        let sample = sample_field_schema(&path, &options, &cancelled)?;
        assert_eq!(sample["format"], "csv");
        assert_eq!(
            sample["headers"],
            json!(["TimeCreated", "Event ID", "Message"])
        );
        assert_eq!(sample["parser_rule"], "native");
        assert_eq!(sample["timestamp_field"], "TimeCreated");
        assert_eq!(sample["timestamp_basis_counts"]["unknown"], 1);
        assert_eq!(sample["sampled_parsed_records"], 1);
        assert_eq!(sample["fields"][0]["path"], "/Event ID");
        assert_eq!(sample["fields"][0]["types"], json!(["string"]));
        assert_eq!(sample["fields"][0]["sample_values"][0]["value"], "4625");
        assert_eq!(sample["fields"][0]["sampled_missing"], 0);
        assert_eq!(sample["fields"][0]["declared"], true);

        let preview = preview_import(&path, &options, &cancelled)?;
        assert_eq!(preview["samples"][0]["timestamp"], Value::Null);
        assert_eq!(preview["samples"][0]["original_timestamp"], time);
        assert!(
            preview["field_schema"]["fields"][0]
                .get("sample_values")
                .is_none()
        );
        assert_eq!(preview["field_schema"]["fields"][0]["path"], "/Event ID");
        let mut conn = database()?;
        let summary = import(&mut conn, &[path], &options)?;
        assert_eq!((summary.records, summary.unknown_timestamps), (1, 1));
        let format: String = conn.query_row("SELECT format FROM sources", [], |row| row.get(0))?;
        assert_eq!(format, "csv");
        Ok(())
    }

    #[test]
    fn native_json_schema_samples_escaped_nested_paths_types_and_exact_values() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.capture");
        let data = json!([
            {"winlog":{"a/b":[null, "€".repeat(40)], "~":9007199254740993_u64}},
            {"winlog":{"a/b":[true]}},
            {"other":"missing"},
        ]);
        fs::write(&path, serde_json::to_vec_pretty(&data)?)?;
        let cancelled = AtomicBool::new(false);
        let sampled = sample_field_schema(&path, &ImportOptions::default(), &cancelled)?;
        assert_eq!(sampled["format"], "json");
        assert_eq!(sampled["sampled_parsed_records"], 3);
        assert_eq!(sampled["sampled_presence_complete"], true);
        let fields = sampled["fields"].as_array().unwrap();
        let field = |path| fields.iter().find(|field| field["path"] == path).unwrap();
        let variants = field("/winlog/a~1b/0");
        assert_eq!(variants["types"], json!(["boolean", "null"]));
        assert_eq!(variants["sampled_present"], 2);
        assert_eq!(variants["sampled_missing"], 1);
        assert_eq!(
            variants["sample_values"],
            json!([
                {"value":null,"truncated":false}, {"value":true,"truncated":false}
            ])
        );
        let clipped = &field("/winlog/a~1b/1")["sample_values"][0];
        assert_eq!(clipped["value"], "€".repeat(32));
        assert_eq!(clipped["truncated"], true);
        assert_eq!(
            field("/winlog/~0")["sample_values"][0]["value"],
            9007199254740993_u64
        );
        assert!(field("/winlog").get("sample_values").is_none());
        Ok(())
    }

    #[test]
    fn schema_reports_unknown_absence_when_traversal_cuts_off_a_record() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.ndjson");
        fs::write(
            &path,
            format!(
                "{{\"zeta\":1}}\n{}\n",
                json!({"alphabet":vec![0; 320], "zeta":2})
            ),
        )?;
        let sampled =
            sample_field_schema(&path, &ImportOptions::default(), &AtomicBool::new(false))?;
        assert_eq!(sampled["sampled_parsed_records"], 2);
        assert_eq!(sampled["sampled_presence_complete"], false);
        assert_eq!(sampled["fields_truncated"], true);
        let fields = sampled["fields"].as_array().unwrap();
        assert_eq!(fields.len(), SCHEMA_FIELD_LIMIT);
        let already_seen = fields
            .iter()
            .find(|field| field["path"] == "/zeta")
            .unwrap();
        assert_eq!(already_seen["sampled_present"], 1);
        assert_eq!(already_seen["sampled_missing"], Value::Null);
        Ok(())
    }

    #[test]
    fn indexed_payloads_keep_stored_framing_when_native_detection_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy.log");
        let content = "TimeCreated,Message\n2026-01-02T03:04:05Z,\"first\nsecond\"\n";
        fs::write(&path, content)?;
        assert_eq!(detect_format(content.as_bytes()), LogFormat::Csv);
        assert_eq!(detect_format(b"[\"worker\"] started\n"), LogFormat::Text);
        assert_eq!(
            detect_format(b"Name\tEvent ID\nWorker\t4625\n"),
            LogFormat::Tsv
        );

        let options = ImportOptions::default();
        let options_json = serde_json::to_string(&options)?;
        let mut captured = Vec::new();
        visit_payloads(
            &path,
            &options_json,
            "text",
            None,
            &AtomicBool::new(false),
            |_, _, raw| {
                captured.push(raw.to_owned());
                Ok(())
            },
        )?;
        assert_eq!(
            captured,
            [
                "TimeCreated,Message",
                "2026-01-02T03:04:05Z,\"first",
                "second\""
            ]
        );
        let mut conn = database()?;
        let legacy = ImportOptions {
            format: Some(LogFormat::Text),
            ..Default::default()
        };
        import(&mut conn, std::slice::from_ref(&path), &legacy)?;
        conn.execute("UPDATE sources SET options=?", [options_json])?;
        let grouped = ImportOptions {
            group_index: true,
            ..Default::default()
        };
        let summary = import(&mut conn, &[path], &grouped)?;
        assert_eq!((summary.records, summary.backfilled_group_keys), (0, 3));
        Ok(())
    }

    #[test]
    fn a_configured_local_offset_does_not_replace_an_invalid_embedded_offset() -> Result<()> {
        assert_eq!(
            normalize_timestamp(
                "2026-01-02 03:04:05 +24:00",
                Some("%Y-%m-%d %H:%M:%S %z"),
                Some(timestamp_offset("+09:00")?)
            ),
            None
        );
        let (absolute, basis) = normalize_timestamp("0", Some("%s"), None).unwrap();
        assert_eq!(absolute.timestamp(), 0);
        assert_eq!(basis, TimestampBasis::Source);
        Ok(())
    }

    #[test]
    fn indexed_inventory_receipt_is_validated_before_the_batch_commits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("runtime.log");
        fs::write(&path, "2024-01-02T03:04:05Z synthetic event\n")?;
        let mut conn = database()?;
        crate::inventory::init(&conn)?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        let files = std::slice::from_ref(&path);
        crate::inventory::refresh(&conn, files, &options, &cancelled)?;

        let error = import_inventory_entry(&mut conn, 100, &path, &options, true, &cancelled)
            .err()
            .context("Invalid inventory ID unexpectedly committed")?;
        assert!(error.to_string().contains("Inventory source changed"));
        let pending: i64 = conn.query_row("SELECT count(*) FROM records", [], |row| row.get(0))?;
        assert_eq!(pending, 0);
        let (summary, receipt) =
            import_inventory_entry(&mut conn, 1, &path, &options, true, &cancelled)?;
        assert_eq!(summary.records, 1);
        assert_eq!(receipt.source_id, 1);
        assert!(receipt.active);
        let (resumed, same) =
            import_inventory_entry(&mut conn, 1, &path, &options, false, &cancelled)?;
        assert_eq!(resumed.skipped_sources, 1);
        assert_eq!(same.source_id, receipt.source_id);
        Ok(())
    }

    #[test]
    fn migration_recovers_custom_timestamp_precision_without_guessing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("custom.log");
        fs::write(
            &path,
            concat!(
                "2024/01/02 03:04:05.000001234 +0900|first\n",
                "2024/01/02 03:04:05.000001000 +0900|second\n",
                "2024/01/02 03:04:05.000001345 +0900|third\n"
            ),
        )?;
        let mut conn = database()?;
        let options = ImportOptions {
            parser: Some(ParserDefinition {
                rule: ParserRule::Delimited {
                    delimiter: '|',
                    fields: vec!["time".to_owned(), "message".to_owned()],
                },
                timestamp_field: Some("time".to_owned()),
                timestamp_format: Some("%Y/%m/%d %H:%M:%S%.f %z".to_owned()),
                timestamp_offset: None,
                timestamp_offset_provenance: None,
                record_start: None,
            }),
            ..Default::default()
        };
        let imported = import(&mut conn, &[path], &options)?;
        assert_eq!(imported.unknown_timestamps, 0);
        conn.execute_batch(
            "UPDATE records SET normalized_submicro_ns = NULL;
             UPDATE records SET original_timestamp = '2024/01/02 03:04:05.000002345 +0900' WHERE id = 3;
             DELETE FROM log_index_migrations WHERE name = 'timestamp_precision';",
        )?;
        assert!(needs_migration(&conn)?);
        init(&conn)?;
        assert!(!needs_migration(&conn)?);
        let mut statement =
            conn.prepare("SELECT normalized_submicro_ns FROM records ORDER BY id")?;
        let values = statement
            .query_map([], |row| row.get::<_, Option<i16>>(0))?
            .collect::<duckdb::Result<Vec<_>>>()?;
        assert_eq!(values, [Some(234), Some(0), None]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_verified_rename_preserves_source_and_record_ids_but_copies_stay_distinct() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let old_path = dir.path().join("events.log");
        let copy_path = dir.path().join("copy.log");
        let new_path = dir.path().join("relocated.log");
        fs::write(&old_path, "routine evidence\n")?;
        fs::copy(&old_path, &copy_path)?;
        let options = ImportOptions::default();
        let mut conn = database()?;
        import(&mut conn, std::slice::from_ref(&old_path), &options)?;
        let duplicate = import(&mut conn, &[copy_path], &options)?;
        assert_eq!((duplicate.records, duplicate.relocated_sources), (1, 0));
        let evidence = read_evidence(&conn, 1)?;
        conn.execute(
            "UPDATE records SET raw_message = ? WHERE id = 1",
            [&evidence.raw_message],
        )?;
        let old_identity = file_identity(&File::open(&old_path)?)?;
        fs::rename(&old_path, &new_path)?;
        let new_identity = file_identity(&File::open(&new_path)?)?;
        let renamed = import(&mut conn, std::slice::from_ref(&new_path), &options)?;
        if old_identity.is_some() && new_identity.is_some() {
            assert_eq!(
                (renamed.records, renamed.batch_id, renamed.relocated_sources),
                (0, None, 1)
            );
            let resolved = read_evidence(&conn, 1)?;
            assert_eq!(resolved.path, new_path.canonicalize()?.to_string_lossy());
            assert_eq!(resolved.source_id, evidence.source_id);
            assert_eq!(resolved.sha256, evidence.sha256);
            assert_eq!(resolved.original_status, "verified");
            assert!(resolved.materialized);

            let changed_format = dir.path().join("relocated.jsonl");
            fs::rename(&new_path, &changed_format)?;
            if file_identity(&File::open(&changed_format)?)?.is_some() {
                let reindexed = import(&mut conn, std::slice::from_ref(&changed_format), &options)?;
                assert_eq!(
                    (
                        reindexed.records,
                        reindexed.relocated_sources,
                        reindexed.replaced_sources
                    ),
                    (1, 1, 1),
                );
                let active: bool =
                    conn.query_row("SELECT active FROM sources WHERE id = 1", [], |row| {
                        row.get(0)
                    })?;
                assert!(!active);
                assert_eq!(read_evidence(&conn, 1)?.original_status, "verified");
                assert_eq!(read_evidence(&conn, 3)?.source_id, 3);
            }
        } else {
            assert_eq!(renamed.relocated_sources, 0);
        }
        Ok(())
    }

    #[test]
    fn a_verified_append_leaves_an_archived_source_hidden() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archived.log");
        let paths = std::slice::from_ref(&path);
        let options = ImportOptions::default();
        let mut conn = database()?;
        fs::write(&path, "older line\n")?;
        import(&mut conn, paths, &options)?;
        archive_source(&conn, 1)?;
        fs::write(&path, "older line\nnewer line\n")?;
        let updated = import(&mut conn, paths, &options)?;
        assert_eq!(
            (
                updated.records,
                updated.appended_sources,
                updated.replaced_sources
            ),
            (1, 1, 0)
        );
        assert_eq!(updated.archived_sources, [1]);
        let registered = conn.query_row(
            "SELECT active, archived, records FROM sources WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, bool>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        assert_eq!(registered, (false, true, 2));
        let evidence = read_evidence(&conn, 2)?;
        assert_eq!(evidence.source_id, 1);
        assert_eq!(evidence.raw_message, "newer line");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_relocated_append_indexes_only_the_suffix_and_keeps_cached_evidence() -> Result<()> {
        for archived in [false, true] {
            let dir = tempfile::tempdir()?;
            let old = dir.path().join("events.log");
            let new = dir.path().join("moved.log");
            fs::write(&old, "first event\n")?;
            let mut conn = database()?;
            let options = ImportOptions::default();
            import(&mut conn, std::slice::from_ref(&old), &options)?;
            let original = read_evidence(&conn, 1)?;
            conn.execute_batch(
                "UPDATE records SET raw_message = 'first event' WHERE id = 1;
                 UPDATE sources SET materialized = TRUE, cached_records = 1 WHERE id = 1;",
            )?;
            if archived {
                archive_source(&conn, 1)?;
            }
            let original_identity = file_identity(&File::open(&old)?)?;
            fs::rename(&old, &new)?;
            fs::OpenOptions::new()
                .append(true)
                .open(&new)?
                .write_all(b"second event\n")?;
            let moved_identity = file_identity(&File::open(&new)?)?;
            let outcome = import(&mut conn, std::slice::from_ref(&new), &options)?;
            if !same_native_file(original_identity.as_deref(), moved_identity.as_deref()) {
                assert_eq!(
                    (outcome.relocated_sources, outcome.appended_sources),
                    (0, 0)
                );
                continue;
            }
            assert_eq!(
                (
                    outcome.records,
                    outcome.relocated_sources,
                    outcome.appended_sources
                ),
                (1, 1, 1)
            );
            assert_eq!(
                outcome.archived_sources,
                if archived { vec![1] } else { vec![] }
            );
            let indexed = conn.query_row(
                "SELECT path, records, cached_records, active, archived, materialized FROM sources",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, bool>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                },
            )?;
            assert_eq!(
                indexed,
                (
                    new.canonicalize()?.to_string_lossy().into_owned(),
                    2,
                    1,
                    !archived,
                    archived,
                    false
                )
            );
            let first = read_evidence(&conn, 1)?;
            let second = read_evidence(&conn, 2)?;
            assert!(first.materialized);
            assert_eq!(first.indexed_sha256, original.sha256);
            assert_eq!(first.original_status, "verified");
            assert_eq!(
                (second.source_id, second.start_line, second.byte_offset),
                (1, 2, 12)
            );
            assert_eq!(second.raw_message, "second event");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn same_inode_without_the_indexed_prefix_creates_a_separate_source() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let old = dir.path().join("old.log");
        let new = dir.path().join("renamed.log");
        fs::write(&old, "before\n")?;
        let mut conn = database()?;
        let options = ImportOptions::default();
        import(&mut conn, std::slice::from_ref(&old), &options)?;
        fs::rename(&old, &new)?;
        fs::write(&new, "change\nsuffix\n")?;
        let outcome = import(&mut conn, std::slice::from_ref(&new), &options)?;
        assert_eq!(
            (
                outcome.records,
                outcome.appended_sources,
                outcome.relocated_sources
            ),
            (2, 0, 0)
        );
        assert_eq!(read_evidence(&conn, 1)?.original_status, "missing");
        let second = read_evidence(&conn, 2)?;
        assert_eq!(
            (second.source_id, second.raw_message.as_str()),
            (2, "change")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rotation_requires_proven_bytes_and_a_vacated_native_identity() -> Result<()> {
        for rewritten in [false, true] {
            let dir = tempfile::tempdir()?;
            let original = dir.path().join("app.log");
            let rotated = dir.path().join("app.log.1");
            fs::write(&original, "indexed event\n")?;
            let mut conn = database()?;
            let options = ImportOptions::default();
            import(&mut conn, std::slice::from_ref(&original), &options)?;
            if rewritten {
                fs::rename(&original, &rotated)?;
                fs::write(&original, "recreated file\n")?;
                fs::write(&rotated, "edited before\nand appended\n")?;
            } else {
                fs::hard_link(&original, &rotated)?;
            }
            let imported = import(&mut conn, &[rotated], &options)?;
            assert_eq!(imported.relocated_sources, 0);
            assert_eq!(imported.appended_sources, 0);
            assert_eq!(imported.records, if rewritten { 2 } else { 1 });
            let indexed = read_evidence(&conn, 1)?;
            assert_eq!(indexed.path, original.canonicalize()?.to_string_lossy());
            assert_eq!(indexed.payload_available, !rewritten);
            assert_eq!(read_evidence(&conn, 2)?.source_id, 2);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_recreated_path_keeps_the_rotated_originals_evidence() -> Result<()> {
        for rotated_name in ["app.log.1", "0-rotated.log"] {
            for suffix in ["", "new file event\n"] {
                let dir = tempfile::tempdir()?;
                let current = dir.path().join("app.log");
                let rotated = dir.path().join(rotated_name);
                let options = ImportOptions::default();
                let mut conn = database()?;
                fs::write(&current, "original event\n")?;
                import(&mut conn, std::slice::from_ref(&current), &options)?;
                let original = read_evidence(&conn, 1)?;
                let original_identity = file_identity(&File::open(&current)?)?;
                fs::rename(&current, &rotated)?;
                fs::write(&current, format!("original event\n{suffix}"))?;
                if !same_native_file(
                    original_identity.as_deref(),
                    file_identity(&File::open(&rotated)?)?.as_deref(),
                ) || file_identity(&File::open(&current)?)?.is_none()
                {
                    continue;
                }

                let outcome = import(&mut conn, &[dir.path().to_owned()], &options)?;
                assert_eq!(outcome.relocated_sources, 1);
                assert_eq!(outcome.appended_sources, 0);
                assert_eq!(outcome.records, 1 + i64::from(!suffix.is_empty()));
                let moved = read_evidence(&conn, 1)?;
                assert_eq!(moved.path, rotated.canonicalize()?.to_string_lossy());
                assert_eq!(moved.source_id, original.source_id);
                assert_eq!(moved.sha256, original.sha256);
                assert_eq!(moved.original_status, "verified");
                let replacement = read_evidence(&conn, 2)?;
                assert_eq!(replacement.path, current.canonicalize()?.to_string_lossy());
                assert_ne!(replacement.source_id, moved.source_id);
            }
        }
        Ok(())
    }

    #[test]
    fn additive_windows_keep_their_overlap_ids_and_report_verified_union_coverage() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("app.log");
        let files = std::slice::from_ref(&source);
        fs::write(
            &source,
            concat!(
                "2026-12-01T11:00:00Z first event\n",
                "2026-12-02T11:00:00Z overlap event\n",
                "2026-12-03T11:00:00Z selected later\n",
                "2026-12-04T11:00:00Z outside windows\n",
            ),
        )?;
        let from = "2026-12-01T00:00:00Z".parse()?;
        let middle = "2026-12-02T00:00:00Z".parse()?;
        let overlap_end = "2026-12-03T00:00:00Z".parse()?;
        let last = "2026-12-04T00:00:00Z".parse()?;
        let first = ImportOptions {
            since: Some(from),
            until: Some(overlap_end),
            ..ImportOptions::default()
        };
        let second = ImportOptions {
            since: Some(middle),
            until: Some(last),
            ..ImportOptions::default()
        };
        let cancelled = AtomicBool::new(false);
        let mut conn = database()?;
        crate::inventory::init(&conn)?;
        crate::inventory::refresh(&conn, files, &first, &cancelled)?;
        assert_eq!(import(&mut conn, files, &first)?.records, 2);
        let earlier = read_evidence(&conn, 2)?;

        let extension = import(&mut conn, files, &second)?;
        assert_eq!(
            (
                extension.records,
                extension.extended_sources,
                extension.retained_records,
                extension.overlapping_records
            ),
            (1, 1, 2, 1)
        );
        let scope = crate::query::source_scope(&conn, &crate::query::Search::default())?;
        assert_eq!(scope["sources"], 1);
        assert_eq!(scope["filtered_records"], 1);
        assert_eq!(scope["complete"], false);
        let record_count: i64 = conn.query_row(
            "SELECT count(*) FROM records WHERE source_id=1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(record_count, 3);
        assert_eq!(read_evidence(&conn, 2)?.raw_message, earlier.raw_message);
        assert_eq!(read_evidence(&conn, 3)?.source_id, 1);
        let entries = crate::inventory::search(&conn, 10, 0, None, None)?;
        assert_eq!(entries["items"][0]["source_id"], 1);

        let repeated = import(
            &mut conn,
            files,
            &ImportOptions {
                group_index: true,
                ..first
            },
        )?;
        assert_eq!(
            (
                repeated.skipped_sources,
                repeated.batch_id,
                repeated.backfilled_group_keys
            ),
            (1, None, 3)
        );
        let cached = crate::materialize::materialize(
            &mut conn,
            1,
            overlap_end,
            last,
            1024,
            1024,
            &cancelled,
        )?;
        assert_eq!(cached["cached_now"], 1);
        assert!(read_evidence(&conn, 3)?.materialized);

        let whole = import(&mut conn, files, &ImportOptions::default())?;
        assert_eq!(
            (
                whole.records,
                whole.retained_records,
                whole.overlapping_records
            ),
            (1, 3, 3)
        );
        assert_eq!(
            crate::query::source_scope(&conn, &crate::query::Search::default())?["complete"],
            true
        );
        let replacement = import(
            &mut conn,
            files,
            &ImportOptions {
                since: Some(last),
                replace_scope: true,
                ..ImportOptions::default()
            },
        )?;
        assert_eq!(replacement.scope_replacements[0].previous_source_id, 1);
        assert_eq!(replacement.scope_replacements[0].source_id, 2);
        assert_eq!(replacement.scope_replacements[0].reason, "explicit");
        assert_eq!(read_evidence(&conn, 2)?.source_id, 1);
        let current = latest_source(&conn, &source.canonicalize()?.to_string_lossy())?.unwrap();
        assert_eq!((current.id, current.records, current.filtered), (2, 1, 3));

        let parser_update = import(
            &mut conn,
            files,
            &ImportOptions {
                format: Some(LogFormat::Text),
                ..ImportOptions::default()
            },
        )?;
        assert_eq!(parser_update.scope_replacements[0].reason, "parser_changed");
        assert_eq!(parser_update.scope_replacements[0].previous_source_id, 2);
        Ok(())
    }

    #[test]
    fn import_scope_details_separate_same_bytes_from_earlier_revisions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("app.log");
        let files = std::slice::from_ref(&path);
        fs::write(
            &path,
            concat!(
                "2026-12-01T11:00:00Z start alpha\n",
                "2026-12-05T11:00:00Z gap\n",
                "2026-12-07T11:00:00Z end beta\n",
            ),
        )?;
        let first = ImportOptions {
            since: Some("2026-12-01T00:00:00Z".parse()?),
            until: Some("2026-12-04T00:00:00Z".parse()?),
            contains: Some("alpha".into()),
            regex: Some("start".into()),
            ..ImportOptions::default()
        };
        let second = ImportOptions {
            since: Some("2026-12-07T00:00:00Z".parse()?),
            until: Some("2026-12-10T00:00:00Z".parse()?),
            regex: Some("end beta$".into()),
            ..ImportOptions::default()
        };
        let mut conn = database()?;
        assert_eq!(import(&mut conn, files, &first)?.records, 1);
        assert_eq!(import(&mut conn, files, &second)?.records, 1);

        let page = source_import_scope_details(&conn, 1, 1, 0)?;
        assert_eq!(page["indexed_records"], 2);
        assert_eq!(page["filtered_records"], 1);
        assert_eq!(page["all_records_selected"], false);
        assert_eq!(page["truncated"], true);
        assert_eq!(page["next_offset"], 1);
        let first_proof = &page["import_scopes"][0];
        assert_eq!(first_proof["from"], "2026-12-01T00:00:00Z");
        assert_eq!(first_proof["to"], "2026-12-04T00:00:00Z");
        assert_eq!(first_proof["contains"], "alpha");
        assert_eq!(first_proof["regex"], "start");
        assert_eq!(first_proof["provenance"], "scope_proof");
        assert_eq!(first_proof["revision_coverage"], "indexed_revision");
        assert_eq!(first_proof["revision"]["batch_id"], 1);
        assert_eq!(page["indexed_revision"]["batch_id"], 2);
        assert_eq!(
            first_proof["revision"]["sha256"],
            page["indexed_revision"]["sha256"]
        );
        let next = source_import_scope_details(&conn, 1, 1, 1)?;
        assert_eq!(next["truncated"], false);
        assert_eq!(next["next_offset"], Value::Null);
        assert_eq!(next["import_scopes"][0]["from"], "2026-12-07T00:00:00Z");

        fs::OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(b"2026-12-08T11:00:00Z end beta\n")?;
        assert_eq!(import(&mut conn, files, &second)?.appended_sources, 1);
        archive_source(&conn, 1)?;
        fs::remove_file(&path)?;
        let after_append = source_import_scope_details(&conn, 1, 20, 0)?;
        assert_eq!(after_append["archived"], true);
        assert_eq!(after_append["active"], false);
        assert_eq!(after_append["indexed_records"], 3);
        assert_eq!(after_append["filtered_records"], 1);
        assert_eq!(
            after_append["import_scopes"][0]["revision"],
            first_proof["revision"]
        );
        assert_eq!(
            after_append["import_scopes"][0]["revision_coverage"],
            "earlier_revision"
        );
        assert_eq!(
            after_append["import_scopes"][1]["revision_coverage"],
            "indexed_revision"
        );
        assert_eq!(
            after_append["import_scopes"][1]["revision"],
            after_append["indexed_revision"]
        );
        assert_ne!(
            after_append["indexed_revision"]["sha256"],
            page["indexed_revision"]["sha256"]
        );
        Ok(())
    }

    #[test]
    fn import_scope_details_bound_long_filters_and_mark_legacy_options() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("app.log");
        let contains = format!("{}€", "z".repeat(MAX_IMPORT_SCOPE_FILTER_BYTES - 1));
        fs::write(&path, format!("{contains}\n"))?;
        let mut conn = database()?;
        let options = ImportOptions {
            contains: Some(contains),
            ..ImportOptions::default()
        };
        import(&mut conn, &[path], &options)?;
        conn.execute("DROP TABLE source_import_scopes", [])?;
        init(&conn)?;

        let details = source_import_scope_details(&conn, 1, 1, 0)?;
        assert_eq!(details["all_records_selected"], true);
        assert_eq!(details["truncated"], false);
        let scope = &details["import_scopes"][0];
        assert_eq!(scope["provenance"], "legacy_source_options");
        assert_eq!(scope["revision"], details["indexed_revision"]);
        assert_eq!(
            scope["contains"],
            "z".repeat(MAX_IMPORT_SCOPE_FILTER_BYTES - 1)
        );
        assert_eq!(scope["contains_truncated"], true);
        assert_eq!(scope["regex"], Value::Null);
        assert_eq!(scope["regex_truncated"], false);
        assert_eq!(
            source_import_scope_details(&conn, 1, 1, 1)?["import_scopes"],
            json!([])
        );
        assert!(source_import_scope_details(&conn, 2, 20, 0).is_err());
        assert!(source_import_scope_details(&conn, 1, 21, 0).is_err());
        Ok(())
    }

    #[test]
    fn a_new_selector_after_verified_append_reads_old_and_new_offsets_on_the_same_source()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("app.log");
        let files = std::slice::from_ref(&source);
        let mut conn = database()?;
        let alpha = ImportOptions {
            contains: Some("alpha".into()),
            ..ImportOptions::default()
        };
        let beta = ImportOptions {
            contains: Some("beta".into()),
            ..ImportOptions::default()
        };
        let original = "alpha first\nbeta earlier\n";
        fs::write(&source, original)?;
        import(&mut conn, files, &alpha)?;
        archive_source(&conn, 1)?;
        fs::OpenOptions::new()
            .append(true)
            .open(&source)?
            .write_all(b"beta now\noutside\n")?;
        let outcome = import(&mut conn, files, &beta)?;
        assert_eq!(
            (
                outcome.records,
                outcome.appended_sources,
                outcome.extended_sources,
                outcome.retained_records
            ),
            (2, 1, 1, 1)
        );
        assert_eq!(outcome.archived_sources, [1]);
        let current = latest_source(&conn, &source.canonicalize()?.to_string_lossy())?.unwrap();
        assert_eq!(
            (
                current.id,
                current.records,
                current.filtered,
                current.active
            ),
            (1, 3, 1, false)
        );
        assert_eq!(read_evidence(&conn, 1)?.raw_message, "alpha first");
        assert_eq!(read_evidence(&conn, 2)?.raw_message, "beta earlier");
        assert_eq!(read_evidence(&conn, 3)?.raw_message, "beta now");

        fs::write(
            &source,
            format!("{}beta now\noutside\n", original.replace("alpha", "other")),
        )?;
        let rewrite = import(&mut conn, files, &ImportOptions::default())?;
        assert_eq!(rewrite.scope_replacements[0].reason, "original_changed");
        assert_eq!(rewrite.scope_replacements[0].previous_source_id, 1);
        assert!(!read_evidence(&conn, 1)?.payload_available);
        assert_eq!(read_evidence(&conn, 4)?.source_id, 2);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_inventoried_rotation_keeps_its_identity_when_indexing_the_copy_first() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let current = dir.path().join("app.log");
        let rotated = dir.path().join("app.log.1");
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        let mut conn = database()?;
        crate::inventory::init(&conn)?;
        fs::write(&current, "original event\n")?;
        let original_identity = file_identity(&File::open(&current)?)?;
        crate::inventory::refresh(&conn, &[dir.path().to_owned()], &options, &cancelled)?;
        import(&mut conn, std::slice::from_ref(&current), &options)?;
        fs::rename(&current, &rotated)?;
        fs::copy(&rotated, &current)?;
        if !same_native_file(
            original_identity.as_deref(),
            file_identity(&File::open(&rotated)?)?.as_deref(),
        ) || file_identity(&File::open(&current)?)?.is_none()
        {
            return Ok(());
        }
        crate::inventory::refresh(&conn, &[dir.path().to_owned()], &options, &cancelled)?;

        let copied = import(&mut conn, std::slice::from_ref(&current), &options)?;
        assert_eq!(copied.records, 1);
        let moved = import(&mut conn, std::slice::from_ref(&rotated), &options)?;
        assert_eq!(moved.relocated_sources, 1);
        assert_eq!(moved.records, 0);
        let evidence = read_evidence(&conn, 1)?;
        assert_eq!(evidence.path, rotated.canonicalize()?.to_string_lossy());
        assert_eq!(evidence.original_status, "verified");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn successive_rotations_keep_both_existing_record_ids() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let paths = [directory.path().to_owned()];
        let current = directory.path().join("app.log");
        let first = directory.path().join("app.log.1");
        let second = directory.path().join("app.log.2");
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        let mut conn = database()?;
        crate::inventory::init(&conn)?;
        fs::write(&current, "first original\n")?;
        if file_identity(&File::open(&current)?)?.is_none() {
            return Ok(());
        }
        crate::inventory::refresh(&conn, &paths, &options, &cancelled)?;
        import(&mut conn, &paths, &options)?;
        let first_evidence = read_evidence(&conn, 1)?;
        archive_source(&conn, first_evidence.source_id)?;
        fs::rename(&current, &first)?;
        fs::write(&current, "second original\n")?;
        if file_identity(&File::open(&current)?)?.is_none() {
            return Ok(());
        }
        crate::inventory::refresh(&conn, &paths, &options, &cancelled)?;
        assert_eq!(import(&mut conn, &paths, &options)?.relocated_sources, 1);
        let second_evidence = read_evidence(&conn, 2)?;

        fs::rename(&first, &second)?;
        fs::rename(&current, &first)?;
        fs::OpenOptions::new()
            .append(true)
            .open(&first)?
            .write_all(b"second suffix\n")?;
        fs::write(&current, "third original\n")?;
        if file_identity(&File::open(&current)?)?.is_none() {
            return Ok(());
        }
        crate::inventory::refresh(&conn, &paths, &options, &cancelled)?;
        let rotated = import(&mut conn, &paths, &options)?;
        assert_eq!(
            (
                rotated.relocated_sources,
                rotated.appended_sources,
                rotated.records
            ),
            (2, 1, 2)
        );
        assert_eq!(rotated.archived_sources, [first_evidence.source_id]);
        let oldest = read_evidence(&conn, 1)?;
        let former_current = read_evidence(&conn, 2)?;
        assert_eq!(oldest.path, second.canonicalize()?.to_string_lossy());
        assert_eq!(oldest.sha256, first_evidence.sha256);
        assert_eq!(former_current.path, first.canonicalize()?.to_string_lossy());
        assert_eq!(former_current.indexed_sha256, second_evidence.sha256);
        assert_eq!(former_current.original_status, "verified");
        assert_eq!(oldest.original_status, "verified");
        assert_eq!(read_evidence(&conn, 4)?.source_id, former_current.source_id);
        let coverage = crate::inventory::coverage(&conn, None)?;
        assert_eq!(coverage["complete"], true);
        assert_eq!(coverage["indexed"], 2);
        assert_eq!(coverage["archived_excluded"], 1);
        let repeated = import(&mut conn, &paths, &options)?;
        assert_eq!(repeated.skipped_sources, 3);
        assert_eq!(repeated.records, 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_verified_relocation_keeps_older_parse_scopes_at_the_new_path() -> Result<()> {
        for (append, archived) in [(false, false), (true, false), (false, true), (true, true)] {
            let directory = tempfile::tempdir()?;
            let origin = directory.path().join("app.log");
            let destination = directory.path().join("app.log.1");
            let paths = std::slice::from_ref(&origin);
            let default = ImportOptions::default();
            let filtered = ImportOptions {
                contains: Some("keep".into()),
                ..ImportOptions::default()
            };
            let mut conn = database()?;
            fs::write(&destination, "previous destination\n")?;
            fs::write(&origin, "keep first\nomit second\n")?;
            if file_identity(&File::open(&origin)?)?.is_none()
                || file_identity(&File::open(&destination)?)?.is_none()
            {
                continue;
            }
            import(&mut conn, std::slice::from_ref(&destination), &default)?;
            import(&mut conn, paths, &default)?;
            import(
                &mut conn,
                paths,
                &ImportOptions {
                    replace_scope: true,
                    ..filtered.clone()
                },
            )?;
            archive_source(&conn, 2)?;
            if archived {
                archive_source(&conn, 3)?;
            }
            fs::rename(&origin, &destination)?;
            if append {
                fs::OpenOptions::new()
                    .append(true)
                    .open(&destination)?
                    .write_all(b"keep newest\n")?;
            }

            let moved = import(&mut conn, std::slice::from_ref(&destination), &filtered)?;
            assert_eq!(moved.relocated_sources, 1);
            assert_eq!(moved.appended_sources, i64::from(append));
            assert_eq!(
                moved.archived_sources,
                if archived { vec![3] } else { vec![] }
            );
            let ordered = conn.prepare(
                "SELECT id, active, archived, location_order FROM sources WHERE path=? ORDER BY location_order",
            )?.query_map([destination.canonicalize()?.to_str().unwrap()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?, row.get::<_, bool>(2)?, row.get::<_, i64>(3)?))
            })?.collect::<duckdb::Result<Vec<_>>>()?;
            assert_eq!(
                ordered,
                [
                    (1, false, false, 1),
                    (2, false, true, 2),
                    (3, !archived, archived, 3)
                ]
            );
            assert!(restore_source(&conn, 2).is_err());
            let evidence = read_evidence_many(&conn, &[3, 4], &AtomicBool::new(false))?;
            assert_eq!(
                (evidence[0].source_id, evidence[0].raw_message.as_str()),
                (2, "omit second")
            );
            assert_eq!(
                (evidence[1].source_id, evidence[1].raw_message.as_str()),
                (3, "keep first")
            );
            for item in &evidence {
                assert_eq!(item.path, destination.canonicalize()?.to_string_lossy());
            }
            assert_eq!(
                evidence[0].original_status,
                if append {
                    "verified_prefix"
                } else {
                    "verified"
                }
            );
            assert_eq!(evidence[1].original_status, "verified");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_incompatible_historical_digest_cannot_follow_a_current_relocation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let origin = directory.path().join("app.log");
        let destination = directory.path().join("app.log.1");
        let paths = std::slice::from_ref(&origin);
        let mut conn = database()?;
        fs::write(&origin, "old scope\n")?;
        if file_identity(&File::open(&origin)?)?.is_none() {
            return Ok(());
        }
        import(&mut conn, paths, &ImportOptions::default())?;
        fs::write(&origin, "new scope\n")?;
        let filtered = ImportOptions {
            contains: Some("new".into()),
            ..ImportOptions::default()
        };
        import(&mut conn, paths, &filtered)?;
        fs::rename(&origin, &destination)?;

        let moved = import(&mut conn, std::slice::from_ref(&destination), &filtered)?;
        assert_eq!(moved.relocated_sources, 1);
        let current = read_evidence(&conn, 2)?;
        assert_eq!(current.original_status, "verified");
        assert_eq!(current.raw_message, "new scope");
        let historical = read_evidence(&conn, 1)?;
        assert_eq!(historical.original_status, "missing");
        assert!(!historical.payload_available);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_distinct_copy_does_not_supply_old_parser_scopes_after_rename() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let origin = directory.path().join("app.log");
        let moved = directory.path().join("unselected.log");
        let copy = directory.path().join("copy.log");
        let paths = std::slice::from_ref(&origin);
        let mut conn = database()?;
        fs::write(&origin, "same event\n")?;
        import(&mut conn, paths, &ImportOptions::default())?;
        let filtered = ImportOptions {
            contains: Some("same".into()),
            ..ImportOptions::default()
        };
        import(
            &mut conn,
            paths,
            &ImportOptions {
                replace_scope: true,
                ..filtered.clone()
            },
        )?;
        fs::rename(&origin, &moved)?;
        fs::copy(&moved, &copy)?;

        let outcome = import(&mut conn, &[copy], &filtered)?;
        assert_eq!(outcome.relocated_sources, 0);
        assert_eq!(outcome.records, 1);
        for id in [1, 2] {
            let evidence = read_evidence(&conn, id)?;
            assert_eq!(evidence.original_status, "missing");
            assert!(!evidence.payload_available);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn relocated_older_id_is_current_when_reusing_a_historical_path() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let origin = directory.path().join("a.log");
        let destination = directory.path().join("b.log");
        let held = directory.path().join("unselected.log");
        let inputs = [origin.clone(), destination.clone()];
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        let mut conn = database()?;
        crate::inventory::init(&conn)?;
        fs::write(&origin, "older original\n")?;
        fs::write(&destination, "former destination\n")?;
        if file_identity(&File::open(&origin)?)?.is_none()
            || file_identity(&File::open(&destination)?)?.is_none()
        {
            return Ok(());
        }
        crate::inventory::refresh(&conn, &inputs, &options, &cancelled)?;
        import(&mut conn, &inputs, &options)?;
        // A catalog created before location ordering used source IDs as its order.
        conn.execute_batch("ALTER TABLE sources DROP COLUMN location_order")?;
        assert!(needs_migration(&conn)?);
        init(&conn)?;
        assert!(!needs_migration(&conn)?);

        archive_source(&conn, 1)?;
        fs::rename(&destination, &held)?;
        fs::rename(&origin, &destination)?;
        File::open(&destination)?
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))?;
        let moved = import(&mut conn, std::slice::from_ref(&destination), &options)?;
        assert_eq!(moved.relocated_sources, 1);
        assert_eq!(moved.records, 0);
        archive_source(&conn, 2)?;
        assert!(restore_source(&conn, 2).is_err());
        assert_eq!(
            latest_source(&conn, destination.to_str().unwrap())?
                .unwrap()
                .id,
            1
        );
        let coverage = crate::inventory::coverage(&conn, None)?;
        assert_eq!(coverage["archived_excluded"], 1);
        assert_eq!(coverage["complete"], true);
        let historical = read_evidence(&conn, 2)?;
        assert!(!historical.payload_available);
        assert_eq!(historical.original_status, "changed");
        restore_source(&conn, 1)?;
        let current = read_evidence(&conn, 1)?;
        assert_eq!(current.original_status, "verified");
        assert_eq!(current.raw_message, "older original");
        let coverage = crate::inventory::coverage(&conn, None)?;
        assert_eq!(coverage["indexed"], 1);
        assert_eq!(coverage["archived_excluded"], 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_incompatible_move_reindexes_an_identical_retired_destination() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let origin = directory.path().join("a.log");
        let destination = directory.path().join("b.jsonl");
        let options = ImportOptions::default();
        let mut conn = database()?;
        let text = "same text in different native files\n";
        fs::write(&origin, text)?;
        fs::write(&destination, text)?;
        if file_identity(&File::open(&origin)?)?.is_none()
            || file_identity(&File::open(&destination)?)?.is_none()
        {
            return Ok(());
        }
        import(&mut conn, &[origin.clone(), destination.clone()], &options)?;
        fs::rename(&origin, &destination)?;

        let outcome = import(&mut conn, std::slice::from_ref(&destination), &options)?;
        assert_eq!((outcome.relocated_sources, outcome.records), (1, 1));
        let latest = latest_source(&conn, destination.to_str().unwrap())?.unwrap();
        assert_eq!(latest.id, 3);
        assert!(latest.active);
        assert_eq!(latest.format, "jsonl");
        let historical = read_evidence(&conn, 1)?;
        assert_eq!(
            historical.path,
            destination.canonicalize()?.to_string_lossy()
        );
        assert_eq!(historical.original_status, "verified");
        Ok(())
    }

    #[test]
    fn verified_appends_preserve_ids_and_replacements_keep_history() -> Result<()> {
        use std::fs::{FileTimes, OpenOptions};
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let paths = std::slice::from_ref(&path);
        let prefix = "observed 1\nignored 2\n";
        fs::write(&path, prefix)?;
        let opts = ImportOptions {
            contains: Some("observed".into()),
            ..Default::default()
        };
        let mut conn = database()?;
        let original = import(&mut conn, paths, &opts)?;
        assert_eq!(original.records, 1);
        let old_sha = read_evidence(&conn, 1)?.sha256;
        let digest_absent: bool = conn.query_row(
            "SELECT normalized_sha256 IS NULL FROM records WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        assert!(digest_absent);

        File::open(&path)?.set_times(
            FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000)),
        )?;
        let touch = import(&mut conn, paths, &opts)?;
        assert_eq!(
            (touch.batch_id, touch.refreshed_sources, touch.records),
            (None, 1, 0)
        );

        OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(b"observed 3\n")?;
        let append = import(&mut conn, paths, &opts)?;
        assert_eq!(
            (
                append.records,
                append.appended_sources,
                append.replaced_sources
            ),
            (1, 1, 0)
        );
        let old = read_evidence(&conn, 1)?;
        let newly_added = read_evidence(&conn, 2)?;
        assert_eq!(old.indexed_sha256, old_sha);
        assert_ne!(old.sha256, old.indexed_sha256);
        assert_eq!(newly_added.sha256, newly_added.indexed_sha256);
        assert_eq!(newly_added.source_id, old.source_id);
        assert_eq!(newly_added.start_line, 3);
        assert_eq!(newly_added.byte_offset, prefix.len() as i64);
        assert_eq!(newly_added.raw_message, "observed 3");
        assert_eq!(old.original_status, "verified");

        fs::write(&path, prefix)?;
        let replacement = import(&mut conn, paths, &opts)?;
        assert_eq!(
            (
                replacement.records,
                replacement.appended_sources,
                replacement.replaced_sources
            ),
            (1, 0, 1)
        );
        let current_id: i64 =
            conn.query_row("SELECT id FROM sources WHERE active", [], |row| row.get(0))?;
        assert_ne!(current_id, old.source_id);
        let evidence = read_evidence_many(&conn, &[2, 1], &AtomicBool::new(false))?;
        assert_eq!(evidence[0].original_status, "changed");
        assert!(!evidence[0].payload_available);
        assert_eq!(evidence[1].original_status, "verified_indexed");
        assert_eq!(evidence[1].raw_message, "observed 1");
        assert_eq!(evidence[1].sha256, old.indexed_sha256);
        assert_eq!(evidence[1].current_sha256, old.sha256);
        assert_eq!(evidence[1].verified_byte_size, Some(prefix.len() as i64));
        archive_source(&conn, current_id)?;
        let archived = import(&mut conn, paths, &opts)?;
        assert_eq!(archived.archived_sources, [current_id]);
        assert_eq!(archived.batch_id, None);
        let active: i64 =
            conn.query_row("SELECT count(*) FROM sources WHERE active", [], |row| {
                row.get(0)
            })?;
        assert_eq!(active, 0);
        assert!(restore_source(&conn, old.source_id).is_err());
        restore_source(&conn, current_id)?;
        let restored: i64 =
            conn.query_row("SELECT id FROM sources WHERE active", [], |row| row.get(0))?;
        assert_eq!(restored, current_id);
        Ok(())
    }

    #[test]
    fn append_that_changes_an_unfinished_record_creates_a_revision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        let paths = std::slice::from_ref(&path);
        let mut conn = database()?;
        let opts = ImportOptions::default();
        fs::write(&path, "partial")?;
        import(&mut conn, paths, &opts)?;
        fs::write(&path, "partial entry\n")?;
        let replacement = import(&mut conn, paths, &opts)?;
        assert_eq!(
            (replacement.appended_sources, replacement.replaced_sources),
            (0, 1)
        );
        assert_eq!(read_evidence(&conn, 2)?.raw_message, "partial entry");
        Ok(())
    }

    #[test]
    fn compressed_json_uses_decompressed_byte_positions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.json.gz");
        let initial = b"[\n  {\"id\": 1, \"tags\": [\"x]y\", \"z\"]},\n";
        let final_member = b"  {\"id\": 2,\n   \"message\": \"hello\"}\n]\n";
        let mut file = File::create(&path)?;
        for member in [initial.as_slice(), final_member.as_slice()] {
            let mut writer = GzEncoder::new(&mut file, Compression::fast());
            writer.write_all(member)?;
            writer.finish()?;
        }
        drop(file);
        let options = ImportOptions::default();
        let preview = preview_import(&path, &options, &AtomicBool::new(false))?;
        assert_eq!(preview["format"], "json");
        assert_eq!(preview["offset_space"], "decompressed");
        assert_eq!(preview["sampled_records"], 2);
        assert_eq!(preview["sampled_parse_failures"], 0);
        let mut conn = database()?;
        let summary = import(&mut conn, std::slice::from_ref(&path), &options)?;
        assert_eq!(summary.records, 2);
        assert_eq!(summary.parse_failures, 0);
        let evidence = read_evidence(&conn, 2)?;
        assert_eq!(evidence.offset_space, "decompressed");
        assert_eq!(evidence.original_status, "verified");
        assert_eq!(evidence.byte_offset, (initial.len() + 2) as i64);
        assert_eq!((evidence.start_line, evidence.end_line), (3, 4));
        assert_eq!(
            evidence.raw_message,
            "{\"id\": 2,\n   \"message\": \"hello\"}"
        );
        let spans = read_evidence_many(&conn, &[2, 1], &AtomicBool::new(false))?;
        assert_eq!(spans[0].raw_message, evidence.raw_message);
        assert!(spans[1].raw_message.starts_with("{\"id\": 1,"));
        let mut altered = fs::read(&path)?;
        altered[0] = 0;
        fs::write(path, altered)?;
        let evidence = read_evidence(&conn, 2)?;
        assert_eq!(evidence.original_status, "changed");
        assert!(!evidence.payload_available);
        Ok(())
    }

    #[test]
    fn csv_quotes_span_lines_and_oversized_records_are_counted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.csv");
        let original = b"id,description\r\n1,\"first\nline \"\"quoted\"\"\"\r\n2,an oversized description that should be truncated\n";
        fs::write(&path, original)?;
        let mut conn = database()?;
        let summary = import(
            &mut conn,
            &[path],
            &ImportOptions {
                max_record_bytes: 32,
                ..Default::default()
            },
        )?;
        assert_eq!(summary.records, 2);
        assert_eq!(summary.oversized_records, 1);
        assert_eq!(summary.parse_failures, 1);
        let evidence = read_evidence(&conn, 1)?;
        assert_eq!((evidence.start_line, evidence.end_line), (2, 3));
        assert_eq!(
            replay_fields(&conn, &evidence)?["description"],
            "first\nline \"quoted\""
        );
        let oversized = read_evidence(&conn, 2)?;
        assert_eq!(oversized.start_line, 4);
        assert_eq!(oversized.end_line, 4);
        assert!(oversized.truncated);
        assert_eq!(
            (oversized.byte_offset + oversized.byte_length) as usize,
            original.len()
        );
        Ok(())
    }

    #[test]
    fn failed_import_rolls_back_the_entire_batch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("a.log");
        let malformed = dir.path().join("z.json");
        fs::write(&plain, "ready\n")?;
        fs::write(&malformed, "[{\"id\": 1},]")?;
        let mut conn = database()?;
        assert!(
            import(
                &mut conn,
                &[plain.clone(), malformed],
                &ImportOptions::default()
            )
            .is_err()
        );
        for table in ["records", "sources", "import_batches"] {
            let count: i64 =
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
            assert_eq!(count, 0);
        }
        let retry = import(&mut conn, &[plain], &ImportOptions::default())?;
        assert_eq!(retry.batch_id, Some(1));
        assert_eq!(retry.records, 1);
        Ok(())
    }

    #[test]
    fn parser_frames_multiline_text_and_stores_named_captures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("service.log");
        fs::write(
            &path,
            "WARN code=20\ntrace row 1\ntrace row 2\nINFO code=1\n",
        )?;
        let parser = serde_json::from_value(serde_json::json!({
            "type": "regex",
            "pattern": "^(?<level>[A-Z]+) code=(?<code>[0-9]+)",
            "record_start": "^[A-Z]+ code="
        }))?;
        let options = ImportOptions {
            parser: Some(parser),
            ..Default::default()
        };
        let mut conn = database()?;
        let result = import(&mut conn, &[path], &options)?;
        assert_eq!(result.records, 2);
        assert_eq!(result.parse_failures, 0);
        let first = read_evidence(&conn, 1)?;
        let second = read_evidence(&conn, 2)?;
        assert_eq!((first.start_line, first.end_line), (1, 3));
        assert_eq!((second.start_line, second.end_line), (4, 4));
        assert_eq!(second.byte_offset, first.byte_length);
        assert_eq!(replay_fields(&conn, &first)?["code"], "20");
        Ok(())
    }
}
