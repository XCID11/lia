use crate::reference::modified_unix_ns;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use duckdb::types::{TimeUnit, Value as DatabaseValue};
use duckdb::{Connection, OptionalExt, params};
use flate2::read::MultiGzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

const INPUT_BUFFER: usize = 128 * 1024;
const SAMPLE_RECORDS: usize = 5;
const INSPECTION_RECORDS: usize = 256;
const SAMPLE_BYTES: usize = 1_024;
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserDefinition {
    #[serde(flatten)]
    pub rule: ParserRule,
    pub timestamp_field: Option<String>,
    pub timestamp_format: Option<String>,
    pub record_start: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParserRule {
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
    #[serde(skip)]
    pub excluded_directory: Option<PathBuf>,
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
            excluded_directory: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SourceInspection {
    pub path: String,
    pub format: LogFormat,
    pub compressed: bool,
    pub byte_size: u64,
    pub sample_encoding: &'static str,
    pub sampled_records: usize,
    pub sampled_parse_failures: usize,
    pub sampled_unknown_timestamps: usize,
    pub sample_first_timestamp: Option<DateTime<Utc>>,
    pub sample_last_timestamp: Option<DateTime<Utc>>,
    pub samples: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ImportSummary {
    pub batch_id: Option<i64>,
    pub sources: i64,
    pub skipped_sources: i64,
    pub records: i64,
    pub reference_records: i64,
    pub filtered: i64,
    pub parse_failures: i64,
    pub unknown_timestamps: i64,
    pub oversized_records: i64,
}

#[derive(Debug, Serialize)]
pub struct Evidence {
    pub record_id: i64,
    pub source_id: i64,
    pub path: String,
    pub sha256: String,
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
            cached_records BIGINT NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS records (
            id BIGINT NOT NULL, source_id BIGINT NOT NULL, byte_offset BIGINT NOT NULL,
            byte_length BIGINT NOT NULL, start_line BIGINT NOT NULL, end_line BIGINT NOT NULL,
            original_timestamp VARCHAR, normalized_timestamp TIMESTAMP,
            raw_message VARCHAR, parsed_fields VARCHAR,
            batch_id BIGINT NOT NULL, normalized_message VARCHAR,
            truncated BOOLEAN NOT NULL, malformed BOOLEAN NOT NULL DEFAULT FALSE,
            normalized_sha256 VARCHAR
        );",
    )?;
    tx.commit()?;
    if needs_migration(conn)? {
        migrate_materialized_payloads(conn)?;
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
    let (has_records, needs_migration) = conn.query_row(
        "SELECT count(*) > 0, count(*) FILTER (WHERE column_name = 'normalized_sha256') = 0
           FROM information_schema.columns
          WHERE table_catalog = current_database() AND table_schema = 'main'
            AND table_name = 'records'",
        [],
        |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
    )?;
    ensure!(has_records, "Workspace log database has no records table");
    Ok(needs_migration)
}

pub fn inspect(paths: &[PathBuf], options: &ImportOptions) -> Result<Vec<SourceInspection>> {
    let parser = Parser::new(options)?;
    let paths = discover(paths, options, &AtomicBool::new(false))?;
    paths
        .into_iter()
        .map(|path| {
            inspect_source(&path, options, &parser)
                .with_context(|| format!("Inspecting {}", path.display()))
        })
        .collect()
}

fn inspect_source(
    path: &Path,
    options: &ImportOptions,
    parser: &Parser,
) -> Result<SourceInspection> {
    let cancelled = AtomicBool::new(false);
    let (mut frames, compressed, byte_size) = open_frames(
        File::open(path)?,
        path,
        options,
        parser.record_start.clone(),
    )?;
    let mut result = SourceInspection {
        path: path.to_string_lossy().into_owned(),
        format: frames.format,
        compressed,
        byte_size,
        sample_encoding: "utf-8",
        sampled_records: 0,
        sampled_parse_failures: 0,
        sampled_unknown_timestamps: 0,
        sample_first_timestamp: None,
        sample_last_timestamp: None,
        samples: Vec::new(),
    };
    let mut frame = Frame::default();
    let headers = read_headers(&mut frames, &mut frame, &cancelled)?;
    while result.sampled_records < INSPECTION_RECORDS && frames.next(&mut frame, &cancelled)? {
        result.sampled_records += 1;
        let bytes = message_bytes(&frame);
        let invalid_utf8 = std::str::from_utf8(bytes).is_err();
        if invalid_utf8 {
            result.sample_encoding = "non-UTF-8 bytes observed";
        }
        let message = String::from_utf8_lossy(bytes);
        let parsed = parser.parse(
            &message,
            frames.format,
            headers.as_deref(),
            frame.truncated || frame.malformed,
        );
        result.sampled_parse_failures += usize::from(parsed.failed || invalid_utf8);
        match parsed.normalized_timestamp {
            Some(timestamp) => {
                result.sample_first_timestamp = Some(
                    result
                        .sample_first_timestamp
                        .map_or(timestamp, |previous| previous.min(timestamp)),
                );
                result.sample_last_timestamp = Some(
                    result
                        .sample_last_timestamp
                        .map_or(timestamp, |previous| previous.max(timestamp)),
                );
            }
            None => result.sampled_unknown_timestamps += 1,
        }
        if result.samples.len() < SAMPLE_RECORDS {
            let mut end = message.len().min(SAMPLE_BYTES);
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            result.samples.push(message[..end].into());
        }
    }
    Ok(result)
}

#[cfg(test)]
pub fn import(
    conn: &mut Connection,
    paths: &[PathBuf],
    options: &ImportOptions,
) -> Result<ImportSummary> {
    import_with_cancel(conn, paths, options, &AtomicBool::new(false))
}

pub fn import_with_cancel(
    conn: &mut Connection,
    paths: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<ImportSummary> {
    let parser = Parser::new(options)?;
    let paths = discover(paths, options, cancelled)?;
    let option_key = serde_json::to_string(options)?;
    let tx = conn.transaction()?;
    let batch_id = tx.query_row(
        "SELECT coalesce(max(id), 0) + 1 FROM import_batches",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    let mut source_id =
        tx.query_row("SELECT coalesce(max(id), 0) + 1 FROM sources", [], |row| {
            row.get::<_, i64>(0)
        })?;
    let mut next_record_id =
        tx.query_row("SELECT coalesce(max(id), 0) + 1 FROM records", [], |row| {
            row.get::<_, i64>(0)
        })?;
    let mut summary = ImportSummary::default();

    for path in paths {
        check_cancelled(cancelled)?;
        let path_str = path.to_str().context("Source path is not UTF-8")?;
        let previous = tx
            .prepare("SELECT sha256 FROM sources WHERE path = ? AND options = ?")?
            .query_map(params![path_str, option_key], |row| row.get::<_, String>(0))?
            .collect::<duckdb::Result<Vec<_>>>()?;
        let mut file = File::open(&path).with_context(|| format!("Opening {path_str}"))?;
        let preflight = if previous.is_empty() {
            None
        } else {
            let hash = hash_file(&mut file, cancelled)?;
            if previous.contains(&hash) {
                summary.skipped_sources += 1;
                continue;
            }
            file.rewind()?;
            Some(hash)
        };
        let mut source = ParsedSource::open(file, &path, &parser, cancelled)
            .with_context(|| format!("Reading {path_str}"))?;
        let counts = {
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
                    "batch_id",
                    "truncated",
                    "malformed",
                    "normalized_sha256",
                ],
            )?;
            let counts = source
                .visit(&parser, cancelled, |frame, message, parsed| {
                    let timestamp = parsed.normalized_timestamp.map(|value| {
                        DatabaseValue::Timestamp(TimeUnit::Microsecond, value.timestamp_micros())
                    });
                    let normalized_sha256 =
                        format!("{:x}", Sha256::digest(parser.normalize(message)));
                    appender.append_row(params![
                        next_record_id,
                        source_id,
                        frame.byte_offset,
                        frame.byte_length,
                        frame.start_line,
                        frame.end_line,
                        parsed.original_timestamp,
                        timestamp,
                        batch_id,
                        frame.truncated,
                        frame.malformed,
                        normalized_sha256,
                    ])?;
                    next_record_id += 1;
                    Ok(())
                })
                .with_context(|| format!("Reading records in {path_str}"))?;
            appender.flush()?;
            counts
        };
        let format = source.frames.format;
        let headers = source
            .headers
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let (sha256, modified_ns) = source.frames.reader.finish()?;
        if let Some(preflight) = preflight {
            ensure!(
                preflight == sha256,
                "Source changed while importing {path_str}"
            );
        }
        tx.execute(
            "INSERT INTO sources (
                    id, path, sha256, format, compressed, byte_size, batch_id, options, records,
                    filtered, parse_failures, unknown_timestamps, oversized_records, materialized,
                    modified_unix_ns, headers, cached_records
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE, ?, ?, 0)",
            params![
                source_id,
                path_str,
                sha256,
                format.name(),
                source.compressed,
                i64::try_from(source.byte_size)?,
                batch_id,
                option_key,
                counts.records,
                counts.filtered,
                counts.parse_failures,
                counts.unknown_timestamps,
                counts.oversized_records,
                modified_ns,
                headers,
            ],
        )?;
        source_id += 1;
        summary.sources += 1;
        summary.records += counts.records;
        summary.filtered += counts.filtered;
        summary.parse_failures += counts.parse_failures;
        summary.unknown_timestamps += counts.unknown_timestamps;
        summary.oversized_records += counts.oversized_records;
    }
    summary.reference_records = summary.records;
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
        tx.commit()?;
    }
    Ok(summary)
}

struct ParsedSource {
    frames: Frames,
    headers: Option<Vec<String>>,
    compressed: bool,
    byte_size: u64,
}

impl ParsedSource {
    fn open(file: File, path: &Path, parser: &Parser, cancelled: &AtomicBool) -> Result<Self> {
        let (mut frames, compressed, byte_size) =
            open_frames(file, path, &parser.options, parser.record_start.clone())?;
        let headers = read_headers(&mut frames, &mut Frame::default(), cancelled)
            .context("Reading delimited header")?;
        Ok(Self {
            frames,
            headers,
            compressed,
            byte_size,
        })
    }

    fn visit(
        &mut self,
        parser: &Parser,
        cancelled: &AtomicBool,
        mut visit: impl FnMut(&Frame, &str, Parsed) -> Result<()>,
    ) -> Result<ImportSummary> {
        let mut frame = Frame::default();
        let mut counts = ImportSummary::default();
        while self.frames.next(&mut frame, cancelled)? {
            let message = decode_message(&frame.bytes, frame.truncated);
            let parsed = parser.parse(
                &message,
                self.frames.format,
                self.headers.as_deref(),
                frame.truncated || frame.malformed,
            );
            counts.parse_failures += i64::from(parsed.failed || matches!(message, Cow::Owned(_)));
            counts.unknown_timestamps += i64::from(parsed.normalized_timestamp.is_none());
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

pub(crate) fn visit_payloads(
    path: &Path,
    options_json: &str,
    expected_sha256: &str,
    cancelled: &AtomicBool,
    mut visit: impl FnMut(i64, i64, &str) -> Result<()>,
) -> Result<()> {
    ensure!(
        path.canonicalize()? == path && path.is_file(),
        "Original source has changed"
    );
    let options = serde_json::from_str(options_json).context("Reading stored import options")?;
    let parser = Parser::new(&options)?;
    let mut source = ParsedSource::open(File::open(path)?, path, &parser, cancelled)?;
    source.visit(&parser, cancelled, |frame, message, _| {
        visit(frame.byte_offset, frame.byte_length, message)
    })?;
    let (sha256, _) = source.frames.reader.finish()?;
    ensure!(
        sha256 == expected_sha256,
        "Original source hash has changed"
    );
    check_cancelled(cancelled)?;
    Ok(())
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
    ensure!(
        !cancelled.load(Ordering::Relaxed),
        "Evidence verification cancelled"
    );
    let (mut evidence, original_size, options_json) = conn
        .query_row(
            "SELECT r.id, r.source_id, s.path, s.sha256, s.compressed, r.byte_offset,
                r.byte_length, r.start_line, r.end_line, r.raw_message, r.truncated,
                s.byte_size, s.options
         FROM records r JOIN sources s ON s.id = r.source_id WHERE r.id = ?",
            [record_id],
            |row| {
                let compressed: bool = row.get(4)?;
                let raw_message: Option<String> = row.get(9)?;
                let evidence = Evidence {
                    record_id: row.get(0)?,
                    source_id: row.get(1)?,
                    path: row.get(2)?,
                    sha256: row.get(3)?,
                    offset_space: if compressed {
                        "decompressed"
                    } else {
                        "original"
                    },
                    byte_offset: row.get(5)?,
                    byte_length: row.get(6)?,
                    start_line: row.get(7)?,
                    end_line: row.get(8)?,
                    payload_available: raw_message.is_some(),
                    materialized: raw_message.is_some(),
                    raw_message: raw_message.unwrap_or_default(),
                    truncated: row.get(10)?,
                    original_status: "unavailable",
                };
                Ok((evidence, row.get::<_, i64>(11)?, row.get::<_, String>(12)?))
            },
        )
        .optional()?
        .with_context(|| format!("Unknown record {record_id}"))?;
    let (status, original) = verify_source(&evidence, original_size, &options_json, cancelled);
    evidence.original_status = status;
    if let Some(original) = original {
        evidence.raw_message = original;
        evidence.payload_available = true;
    }
    ensure!(
        !cancelled.load(Ordering::Relaxed),
        "Evidence verification cancelled"
    );
    Ok(evidence)
}

fn verify_source(
    evidence: &Evidence,
    original_size: i64,
    options_json: &str,
    cancelled: &AtomicBool,
) -> (&'static str, Option<String>) {
    let path = Path::new(&evidence.path);
    match path.canonicalize() {
        Ok(current) if current != path => return ("changed", None),
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ("missing", None),
        Err(_) => return ("unavailable", None),
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.len() != original_size as u64 => {
            return ("changed", None);
        }
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ("missing", None),
        Err(_) => return ("unavailable", None),
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ("missing", None),
        Err(_) => return ("unavailable", None),
    };
    let verified = if evidence.payload_available {
        hash_file(&mut file, cancelled).map(|hash| (hash, None))
    } else {
        read_reference_evidence(file, evidence, options_json, cancelled)
    };
    match verified {
        Ok((hash, message)) if hash == evidence.sha256 => ("verified", message),
        Ok(_) => ("changed", None),
        Err(_) => ("unavailable", None),
    }
}

fn read_reference_evidence(
    file: File,
    evidence: &Evidence,
    options_json: &str,
    cancelled: &AtomicBool,
) -> Result<(String, Option<String>)> {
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
    let mut bytes = vec![0; length.min(limit)];
    let mut buffer = vec![0; INPUT_BUFFER];
    let mut hash = HashReader::new(file)?;
    let span = if evidence.offset_space == "decompressed" {
        let mut decoded = MultiGzDecoder::new(hash);
        let span = fill_span(&mut decoded, offset, &mut bytes, &mut buffer, cancelled);
        hash = decoded.into_inner();
        span
    } else {
        fill_span(&mut hash, offset, &mut bytes, &mut buffer, cancelled)
    };
    loop {
        check_cancelled(cancelled)?;
        if hash.read(&mut buffer)? == 0 {
            break;
        }
    }
    let (digest, _) = hash.finish()?;
    if digest != evidence.sha256 {
        return Ok((digest, None));
    }
    span?;
    Ok((
        digest,
        Some(decode_message(&bytes, evidence.truncated).into_owned()),
    ))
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

fn discover(
    paths: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    let excluded = options
        .excluded_directory
        .as_deref()
        .map(|path| path.canonicalize().unwrap_or_else(|_| path.into()));
    let mut stack = paths
        .iter()
        .map(|path| {
            path.canonicalize()
                .with_context(|| format!("Opening {}", path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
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
}

impl HashReader {
    fn new(file: File) -> Result<Self> {
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "Source is not a regular file");
        Ok(Self {
            file,
            hasher: Sha256::new(),
            bytes_read: 0,
            metadata,
        })
    }

    fn finish(self) -> Result<(String, Option<i64>)> {
        verify_metadata(&self.file, &self.metadata, self.bytes_read)?;
        Ok((
            format!("{:x}", self.hasher.finalize()),
            modified_unix_ns(&self.metadata),
        ))
    }
}

impl Read for HashReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read(buffer)?;
        self.hasher.update(&buffer[..read]);
        self.bytes_read += read as u64;
        Ok(read)
    }
}

fn hash_file(file: &mut File, cancelled: &AtomicBool) -> Result<String> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Source is not a regular file");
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
    verify_metadata(file, &metadata, bytes_read)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn verify_metadata(file: &File, before: &fs::Metadata, bytes_read: u64) -> Result<()> {
    let after = file.metadata()?;
    ensure!(
        bytes_read == before.len()
            && before.len() == after.len()
            && before.modified().ok() == after.modified().ok(),
        "Source changed while reading",
    );
    Ok(())
}

enum SourceStream {
    Plain(BufReader<HashReader>),
    Gzip(BufReader<MultiGzDecoder<HashReader>>),
}

impl SourceStream {
    fn finish(self) -> Result<(String, Option<i64>)> {
        match self {
            Self::Plain(reader) => reader.into_inner().finish(),
            Self::Gzip(reader) => reader.into_inner().into_inner().finish(),
        }
    }

    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Plain(reader) => reader.fill_buf(),
            Self::Gzip(reader) => reader.fill_buf(),
        }
    }

    fn consume(&mut self, amount: usize) {
        match self {
            Self::Plain(reader) => reader.consume(amount),
            Self::Gzip(reader) => reader.consume(amount),
        }
    }
}

fn open_frames(
    mut file: File,
    path: &Path,
    options: &ImportOptions,
    record_start: Option<regex::bytes::Regex>,
) -> Result<(Frames, bool, u64)> {
    let mut magic = [0, 0];
    let read = file.read(&mut magic)?;
    file.rewind()?;
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    let gzip_extension = extension.eq_ignore_ascii_case("gz");
    let compressed = gzip_extension || (read == 2 && magic == [0x1f, 0x8b]);
    let log_extension = if gzip_extension {
        Path::new(path.file_stem().unwrap_or_default())
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
    } else {
        extension
    };
    let hash = HashReader::new(file)?;
    let byte_size = hash.metadata.len();
    let mut reader = if compressed {
        SourceStream::Gzip(BufReader::with_capacity(
            INPUT_BUFFER,
            MultiGzDecoder::new(hash),
        ))
    } else {
        SourceStream::Plain(BufReader::with_capacity(INPUT_BUFFER, hash))
    };
    let sample = reader.fill_buf()?;
    let format = options
        .format
        .or_else(|| record_start.as_ref().map(|_| LogFormat::Text))
        .or_else(|| {
            log_extension
                .parse()
                .ok()
                .filter(|hint| *hint != LogFormat::Text)
        })
        .unwrap_or_else(|| detect_format(sample));
    ensure!(
        record_start.is_none() || format == LogFormat::Text,
        "record_start is only supported for text input",
    );
    let has_bom = sample.starts_with(b"\xef\xbb\xbf");
    let mut frames = Frames {
        reader,
        format,
        offset: 0,
        line: 1,
        max_record_bytes: options.max_record_bytes,
        json_state: JsonState::Start,
        record_start,
        lookahead: Frame::default(),
        has_lookahead: false,
    };
    if has_bom && format != LogFormat::Text {
        frames.consume(3, 0);
    }
    Ok((frames, compressed, byte_size))
}

fn detect_format(sample: &[u8]) -> LogFormat {
    let sample = sample.strip_prefix(b"\xef\xbb\xbf").unwrap_or(sample);
    let line = sample
        .split(|byte| *byte == b'\n')
        .find(|line| line.iter().any(|byte| !byte.is_ascii_whitespace()))
        .unwrap_or_default();
    if line
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'{')
        && serde_json::from_slice::<Value>(line).is_ok()
    {
        LogFormat::Jsonl
    } else {
        LogFormat::Text
    }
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
}

struct Parsed {
    fields: Value,
    original_timestamp: Option<String>,
    normalized_timestamp: Option<DateTime<Utc>>,
    failed: bool,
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
            None => None,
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
                CompiledRule::Regex(regex) => regex.captures(message).map(|captures| {
                    Value::Object(
                        regex
                            .capture_names()
                            .flatten()
                            .filter_map(|name| {
                                Some((name.into(), captures.name(name)?.as_str().into()))
                            })
                            .collect(),
                    )
                }),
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
                let value = if let Some(field) = self
                    .options
                    .parser
                    .as_ref()
                    .and_then(|parser| parser.timestamp_field.as_deref())
                {
                    fields.get(field)?
                } else {
                    ["timestamp", "time", "ts", "@timestamp"]
                        .iter()
                        .find_map(|field| fields.get(field))?
                };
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
        let normalized_timestamp = original_timestamp
            .as_deref()
            .and_then(|timestamp| {
                if let Some(format) = self
                    .options
                    .parser
                    .as_ref()
                    .and_then(|parser| parser.timestamp_format.as_deref())
                {
                    DateTime::parse_from_str(timestamp, format).ok()
                } else {
                    DateTime::parse_from_rfc3339(timestamp).ok()
                }
            })
            .map(|value| value.to_utc());
        Parsed {
            failed: fields.is_none(),
            fields: fields.unwrap_or_else(|| Value::Object(Map::new())),
            original_timestamp,
            normalized_timestamp,
        }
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
        let parsed = self
            .parser
            .parse(raw, self.format, self.headers.as_deref(), unreadable);
        Ok(serde_json::to_string(&parsed.fields)?)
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
    fn migration_retains_legacy_payloads_and_initializes_cache_counts() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE sources (records BIGINT NOT NULL);
             INSERT INTO sources VALUES (1);
             CREATE TABLE records (
                 raw_message VARCHAR NOT NULL, parsed_fields VARCHAR NOT NULL,
                 normalized_message VARCHAR NOT NULL
             );
             INSERT INTO records VALUES ('event 12', '{}', 'event <n>');",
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
             FROM records CROSS JOIN sources",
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
        let inspection = inspect(std::slice::from_ref(&path), &options)?;
        assert_eq!(inspection[0].format, LogFormat::Json);
        assert_eq!(inspection[0].sampled_records, 2);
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
