use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use chrono::{SecondsFormat, Utc};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const FILE_NAME: &str = "traces.sqlite";
const VERSION: i64 = 2;
const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const MIN_GZIP_BYTES: usize = 1024;

const SCHEMA: &str = "
CREATE TABLE trace_runs (
    id INTEGER PRIMARY KEY,
    session TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_ms INTEGER,
    status TEXT NOT NULL DEFAULT 'running',
    metadata TEXT NOT NULL,
    last_sequence INTEGER NOT NULL DEFAULT 0,
    format_version INTEGER NOT NULL DEFAULT 2,
    CHECK ((status = 'running') = (finished_at IS NULL)),
    CHECK ((finished_at IS NULL) = (duration_ms IS NULL)),
    CHECK (duration_ms >= 0),
    CHECK (last_sequence >= 0)
);
CREATE TABLE trace_events (
    run_id INTEGER NOT NULL REFERENCES trace_runs(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    recorded_at TEXT NOT NULL,
    elapsed_ms INTEGER NOT NULL CHECK (elapsed_ms >= 0),
    kind TEXT NOT NULL,
    round INTEGER,
    call_id TEXT,
    data TEXT NOT NULL,
    PRIMARY KEY (run_id, sequence),
    CHECK (round >= 0)
) WITHOUT ROWID;
";

const BODY_SCHEMA: &str = "
CREATE TABLE trace_event_bodies (
    run_id INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
    encoding TEXT NOT NULL CHECK (encoding IN ('identity','gzip')),
    format TEXT NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (run_id, sequence),
    FOREIGN KEY (run_id, sequence) REFERENCES trace_events(run_id, sequence)
) WITHOUT ROWID;
";

pub struct TraceRun {
    db: Connection,
    id: i64,
    started: Instant,
}

#[derive(Serialize)]
struct RunSummary {
    id: i64,
    session: String,
    started_at: String,
    finished_at: Option<String>,
    duration_ms: Option<i64>,
    status: String,
    metadata: Value,
    event_count: i64,
}

#[derive(Serialize)]
struct ExportBody {
    #[serde(rename = "sha256", skip_serializing_if = "Option::is_none")]
    legacy_sha256: Option<String>,
    byte_count: usize,
    format: String,
    encoding: &'static str,
    content: String,
}

#[derive(Serialize)]
struct ExportEvent {
    #[serde(rename = "type")]
    entry_type: &'static str,
    run_id: i64,
    sequence: i64,
    recorded_at: String,
    elapsed_ms: i64,
    kind: String,
    round: Option<i64>,
    call_id: Option<String>,
    data: Value,
    body: Option<ExportBody>,
}

impl TraceRun {
    pub fn start(path: &Path, session: &str, metadata: &Value) -> Result<Self> {
        label(session, "Trace session", 256)?;
        let metadata = encode_data(metadata)?;
        let db = open_writer(path)?;
        let started = Instant::now();
        db.execute(
            "INSERT INTO trace_runs(session, started_at, metadata, format_version)
             VALUES (?1, ?2, ?3, ?4)",
            params![session, timestamp(), metadata, VERSION],
        )?;
        let id = db.last_insert_rowid();
        Ok(Self { db, id, started })
    }

    pub fn id(&self) -> i64 {
        self.id
    }

    pub fn record(
        &self,
        kind: &str,
        round: Option<usize>,
        call_id: Option<&str>,
        data: &Value,
    ) -> Result<()> {
        self.append(kind, round, call_id, data, None, None)
    }

    pub fn record_with_body(
        &self,
        kind: &str,
        round: Option<usize>,
        call_id: Option<&str>,
        data: &Value,
        body: &[u8],
        body_format: &str,
    ) -> Result<()> {
        label(body_format, "Trace body format", 128)?;
        ensure!(body.len() <= MAX_PAYLOAD_BYTES, "Trace body exceeds 64 MiB");
        self.append(kind, round, call_id, data, Some((body, body_format)), None)
    }

    #[cfg(test)]
    pub fn finish(&self, status: &str) -> Result<()> {
        self.finish_with_data(status, &Value::Null)
    }

    pub fn finish_with_data(&self, status: &str, data: &Value) -> Result<()> {
        label(status, "Trace terminal status", 64)?;
        ensure!(
            status != "running",
            "Trace terminal status must end the run"
        );
        self.append(
            "run.finished",
            None,
            None,
            &json!({"status": status, "details": data}),
            None,
            Some(status),
        )
    }

    fn append(
        &self,
        kind: &str,
        round: Option<usize>,
        call_id: Option<&str>,
        data: &Value,
        body: Option<(&[u8], &str)>,
        terminal: Option<&str>,
    ) -> Result<()> {
        label(kind, "Trace event kind", 128)?;
        if let Some(call_id) = call_id {
            label(call_id, "Trace call ID", 4096)?;
        }
        let round = round.map(i64::try_from).transpose()?;
        let data = encode_data(data)?;
        let at = timestamp();
        let elapsed = self.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let tx = self.db.unchecked_transaction()?;
        let sequence: i64 = tx
            .query_row(
                "UPDATE trace_runs SET last_sequence=last_sequence+1
                 WHERE id=?1 AND status='running' RETURNING last_sequence",
                [self.id],
                |row| row.get(0),
            )
            .optional()?
            .context("Trace run has already finished")?;
        tx.execute(
            "INSERT INTO trace_events(
                run_id, sequence, recorded_at, elapsed_ms, kind, round, call_id, data
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![self.id, sequence, at, elapsed, kind, round, call_id, data],
        )?;
        if let Some((raw, format)) = body {
            store_body(&tx, self.id, sequence, raw, format)?;
        }
        if let Some(status) = terminal {
            tx.execute(
                "UPDATE trace_runs SET finished_at=?2, duration_ms=?3, status=?4 WHERE id=?1",
                params![self.id, at, elapsed, status],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

pub fn list(path: &Path) -> Result<Value> {
    if !path.try_exists()? {
        return Ok(json!([]));
    }
    let db = open_reader(path)?;
    let mut statement = db.prepare(
        "SELECT id,session,started_at,finished_at,duration_ms,status,metadata,last_sequence
         FROM trace_runs ORDER BY id DESC",
    )?;
    let runs = statement
        .query_map([], read_run)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(serde_json::to_value(runs)?)
}

pub fn latest_id(path: &Path) -> Result<Option<i64>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let db = open_reader(path)?;
    Ok(db.query_row("SELECT max(id) FROM trace_runs", [], |row| row.get(0))?)
}

/// Recover the original scan scope for a legacy checkpoint that retained only
/// the redacted prompt. Resume events may carry the already altered scope.
pub(crate) fn original_inventory_objective_sha256(
    path: &Path,
    run_id: i64,
    safe_session: &str,
) -> Result<Option<String>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let db = open_reader(path)?;
    if schema_version(&db)? != VERSION {
        return Ok(None);
    }
    let tx = db.unchecked_transaction()?;
    let mut origin = run_id;
    loop {
        let version: Option<i64> = tx
            .query_row(
                "SELECT format_version FROM trace_runs WHERE id=?1 AND session=?2",
                params![origin, safe_session],
                |row| row.get(0),
            )
            .optional()?;
        if version != Some(VERSION) {
            return Ok(None);
        }
        let predecessor: Option<Option<i64>> = tx
            .query_row(
                "SELECT json_extract(data,'$.previous_trace_id') FROM trace_events
                 WHERE run_id=?1 AND kind='run.resume' ORDER BY sequence LIMIT 1",
                [origin],
                |row| row.get(0),
            )
            .optional()?;
        match predecessor {
            Some(Some(previous)) if previous > 0 && previous < origin => origin = previous,
            Some(_) => return Ok(None),
            None => break,
        }
    }

    let body = tx
        .query_row(
            "SELECT b.format,b.byte_count,b.encoding,b.bytes FROM trace_events e
             JOIN trace_event_bodies b ON b.run_id=e.run_id AND b.sequence=e.sequence
             WHERE e.run_id=?1 AND e.kind='run.context' ORDER BY e.sequence LIMIT 1",
            [origin],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((format, bytes, encoding, stored)) = body else {
        return Ok(None);
    };
    let body = export_body(format, bytes, encoding, stored, None)?;
    if body.format != "application/json" || body.encoding != "utf-8" {
        return Ok(None);
    }
    let context: Value = serde_json::from_str(&body.content)?;
    let scope = &context["context"]["inventory"]["review_scope"];
    Ok(scope["objective_sha256"]
        .as_str()
        .filter(|digest| {
            scope["session"] == safe_session
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        .map(str::to_owned))
}

/// Write a versioned trace and its events as individually parseable JSON lines.
///
/// The connection uses a read transaction so the header and events reflect the
/// same point in time even if the run is still recording.
pub fn export(path: &Path, run_id: i64, output: &mut impl Write) -> Result<()> {
    let db = open_reader(path)?;
    let tx = db.unchecked_transaction()?;
    let version_column = if schema_version(&tx)? == 1 {
        "1"
    } else {
        "format_version"
    };
    let (run, version): (_, i64) = tx
        .query_row(
            &format!(
                "SELECT id,session,started_at,finished_at,duration_ms,status,metadata,last_sequence,
                        {version_column} FROM trace_runs WHERE id=?1"
            ),
            [run_id],
            |row| Ok((read_run(row)?, row.get(8)?)),
        )
        .optional()?
        .with_context(|| format!("Unknown trace run {run_id}"))?;
    let sql = match version {
        1 => {
            "SELECT e.sequence,e.recorded_at,e.elapsed_ms,e.kind,e.round,e.call_id,e.data,
                    e.body_format,b.byte_count,b.encoding,b.bytes,e.body_sha256
             FROM trace_events e LEFT JOIN trace_blobs b ON b.sha256=e.body_sha256
             WHERE e.run_id=?1 ORDER BY e.sequence"
        }
        VERSION => {
            "SELECT e.sequence,e.recorded_at,e.elapsed_ms,e.kind,e.round,e.call_id,e.data,
                    b.format,b.byte_count,b.encoding,b.bytes,NULL
             FROM trace_events e LEFT JOIN trace_event_bodies b
               ON b.run_id=e.run_id AND b.sequence=e.sequence
             WHERE e.run_id=?1 ORDER BY e.sequence"
        }
        _ => bail!("Unsupported trace run version {version}"),
    };
    json_line(
        output,
        &json!({"type": "lia.trace", "version": version, "run": run}),
    )?;
    {
        let mut statement = tx.prepare(sql)?;
        let mut events = statement.query([run_id])?;
        while let Some(event) = events.next()? {
            let body = match event.get::<_, Option<String>>(7)? {
                Some(format) => Some(export_body(
                    format,
                    event.get(8)?,
                    event.get(9)?,
                    event.get(10)?,
                    event.get(11)?,
                )?),
                None => None,
            };
            let event = ExportEvent {
                entry_type: "event",
                run_id,
                sequence: event.get(0)?,
                recorded_at: event.get(1)?,
                elapsed_ms: event.get(2)?,
                kind: event.get(3)?,
                round: event.get(4)?,
                call_id: event.get(5)?,
                data: decode_data(event, 6)?,
                body,
            };
            json_line(output, &event)?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn store_body(db: &Connection, run_id: i64, sequence: i64, raw: &[u8], format: &str) -> Result<()> {
    let compressed = if raw.len() >= MIN_GZIP_BYTES {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(raw)?;
        Some(encoder.finish()?)
    } else {
        None
    };
    let (encoding, bytes) = compressed
        .as_deref()
        .filter(|bytes| bytes.len() < raw.len())
        .map_or(("identity", raw), |bytes| ("gzip", bytes));
    db.execute(
        "INSERT INTO trace_event_bodies(run_id,sequence,byte_count,encoding,format,bytes)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            run_id,
            sequence,
            i64::try_from(raw.len())?,
            encoding,
            format,
            bytes
        ],
    )?;
    Ok(())
}

fn export_body(
    format: String,
    byte_count: i64,
    storage_encoding: String,
    stored: Vec<u8>,
    legacy_sha256: Option<String>,
) -> Result<ExportBody> {
    let byte_count = usize::try_from(byte_count)?;
    ensure!(
        byte_count <= MAX_PAYLOAD_BYTES,
        "Stored trace body exceeds 64 MiB"
    );
    let raw = match storage_encoding.as_str() {
        "identity" => stored,
        "gzip" => {
            let mut decoded = Vec::new();
            GzDecoder::new(stored.as_slice())
                .take(byte_count as u64 + 1)
                .read_to_end(&mut decoded)
                .context("Decompress trace body")?;
            decoded
        }
        other => bail!("Unsupported trace body storage encoding {other:?}"),
    };
    ensure!(
        raw.len() == byte_count,
        "Trace body length does not match its metadata"
    );
    if let Some(digest) = &legacy_sha256 {
        ensure!(
            format!("{:x}", Sha256::digest(&raw)) == *digest,
            "Legacy trace body hash does not match its metadata"
        );
    }
    let (encoding, content) = match String::from_utf8(raw) {
        Ok(text) => ("utf-8", text),
        Err(error) => ("hex", to_hex(error.as_bytes())),
    };
    Ok(ExportBody {
        legacy_sha256,
        byte_count,
        format,
        encoding,
        content,
    })
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(char::from(DIGITS[(byte >> 4) as usize]));
        hex.push(char::from(DIGITS[(byte & 15) as usize]));
    }
    hex
}

fn open_writer(path: &Path) -> Result<Connection> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                path.symlink_metadata()?.is_file(),
                "Trace store must be a regular file"
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("Create trace store {}", path.display()));
        }
    }
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .with_context(|| format!("Open trace store {}", path.display()))?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "foreign_keys", "ON")?;
    let version = schema_version(&db)?;
    ensure!(
        matches!(version, 0 | 1 | VERSION),
        "Unsupported trace database version {version}"
    );
    if version != VERSION {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = schema_version(&tx)?;
        match version {
            0 => {
                let empty: bool = tx.query_row(
                    "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*')",
                    [],
                    |row| row.get(0),
                )?;
                ensure!(empty, "Unrecognized trace database");
                tx.execute_batch(SCHEMA)?;
            }
            1 => {
                // Existing runs retain their original body storage and export shape.
                tx.execute_batch(
                    "ALTER TABLE trace_runs ADD COLUMN format_version INTEGER NOT NULL DEFAULT 1",
                )?;
            }
            VERSION => {}
            _ => bail!("Unsupported trace database version {version}"),
        }
        if version != VERSION {
            tx.execute_batch(BODY_SCHEMA)?;
            tx.pragma_update(None, "user_version", VERSION)?;
        }
        tx.commit()?;
    }
    db.pragma_update(None, "journal_mode", "WAL")?;
    Ok(db)
}

fn open_reader(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("Open trace store {}", path.display()))?;
    db.busy_timeout(Duration::from_secs(5))?;
    let version = schema_version(&db)?;
    ensure!(
        matches!(version, 1 | VERSION),
        "Unsupported trace database version {version}"
    );
    Ok(db)
}

fn schema_version(db: &Connection) -> Result<i64> {
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn label(value: &str, description: &str, max_bytes: usize) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{description} is required");
    ensure!(
        value.len() <= max_bytes,
        "{description} exceeds {max_bytes} bytes"
    );
    Ok(())
}

fn encode_data(data: &Value) -> Result<String> {
    let encoded = serde_json::to_string(data)?;
    ensure!(
        encoded.len() <= MAX_PAYLOAD_BYTES,
        "Trace data exceeds 64 MiB"
    );
    Ok(encoded)
}

fn decode_data(row: &Row<'_>, index: usize) -> rusqlite::Result<Value> {
    let encoded: String = row.get(index)?;
    serde_json::from_str(&encoded).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn read_run(row: &Row<'_>) -> rusqlite::Result<RunSummary> {
    Ok(RunSummary {
        id: row.get(0)?,
        session: row.get(1)?,
        started_at: row.get(2)?,
        finished_at: row.get(3)?,
        duration_ms: row.get(4)?,
        status: row.get(5)?,
        metadata: decode_data(row, 6)?,
        event_count: row.get(7)?,
    })
}

fn json_line(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    output.write_all(b"\n")?;
    Ok(())
}

fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(path: &Path, id: i64) -> Result<Vec<Value>> {
        let mut output = Vec::new();
        export(path, id, &mut output)?;
        assert!(output.ends_with(b"\n"));
        Ok(std::str::from_utf8(&output)?
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?)
    }

    #[test]
    fn original_objective_proof_follows_resume_history_only_within_the_session() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("traces.sqlite");
        let original_digest = "a".repeat(64);
        let masked_digest = "b".repeat(64);
        let record_scope = |run: &TraceRun, digest: &str| {
            let body = serde_json::to_vec(&json!({
                "context": {"inventory": {"review_scope": {
                    "session": "investigation", "objective_sha256": digest,
                }}}
            }))?;
            run.record_with_body(
                "run.context",
                None,
                None,
                &Value::Null,
                &body,
                "application/json",
            )
        };

        let original = TraceRun::start(&path, "investigation", &Value::Null)?;
        record_scope(&original, &original_digest)?;
        original.finish("partial")?;
        let resumed = TraceRun::start(&path, "investigation", &Value::Null)?;
        record_scope(&resumed, &masked_digest)?;
        resumed.record(
            "run.resume",
            None,
            None,
            &json!({"previous_trace_id":original.id()}),
        )?;
        resumed.finish("partial")?;
        assert_eq!(
            original_inventory_objective_sha256(&path, resumed.id(), "investigation")?,
            Some(original_digest),
        );
        assert_eq!(
            original_inventory_objective_sha256(&path, resumed.id(), "other")?,
            None
        );
        assert_eq!(
            original_inventory_objective_sha256(&path, i64::MAX, "investigation")?,
            None
        );
        let invalid_link = TraceRun::start(&path, "other", &Value::Null)?;
        invalid_link.record(
            "run.resume",
            None,
            None,
            &json!({"previous_trace_id":original.id()}),
        )?;
        assert_eq!(
            original_inventory_objective_sha256(&path, invalid_link.id(), "other")?,
            None
        );
        Ok(())
    }

    #[test]
    fn trace_export_preserves_event_order_and_exact_compressed_or_binary_bodies() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("traces.sqlite");
        assert_eq!(list(&path)?, json!([]));
        assert!(!path.exists());

        let run = TraceRun::start(&path, "investigation", &json!({"model": "local"}))?;
        let data = json!({"stream": true});
        let text_body = "data: exact UTF-8 ↔\r\n\r\n".repeat(256);
        let binary_body = [b'A', 0, 255, 128];
        let short_body = "a".repeat(MIN_GZIP_BYTES - 1);
        run.record("context", None, None, &data)?;
        run.record_with_body(
            "model.request",
            Some(1),
            None,
            &data,
            text_body.as_bytes(),
            "application/json",
        )?;
        run.record_with_body(
            "model.response",
            Some(1),
            Some("call_1"),
            &data,
            text_body.as_bytes(),
            "text/event-stream",
        )?;
        run.record_with_body(
            "model.response",
            Some(2),
            None,
            &data,
            &binary_body,
            "application/octet-stream",
        )?;
        run.record_with_body(
            "model.response",
            Some(3),
            None,
            &data,
            short_body.as_bytes(),
            "text/plain",
        )?;
        assert_eq!(list(&path)?[0]["event_count"], 5);
        assert_eq!(list(&path)?[0]["status"], "running");

        let stored = run
            .db
            .prepare(
                "SELECT sequence,encoding FROM trace_event_bodies WHERE run_id=?1 ORDER BY sequence",
            )?
            .query_map([run.id()], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            stored,
            [
                (2, "gzip".into()),
                (3, "gzip".into()),
                (4, "identity".into()),
                (5, "identity".into())
            ]
        );
        assert!(run.db.prepare("SELECT * FROM trace_blobs").is_err());
        run.finish_with_data("failed", &json!({"error": "Test timeout"}))?;
        assert!(run.record("context", None, None, &data).is_err());
        assert!(run.finish("completed").is_err());

        let exported = lines(&path, run.id())?;
        assert_eq!(exported.len(), 7);
        assert_eq!(exported[0]["type"], "lia.trace");
        assert_eq!(exported[0]["version"], 2);
        assert_eq!(exported[0]["run"]["status"], "failed");
        assert_eq!(exported[0]["run"]["event_count"], 6);
        assert!(exported[0]["run"]["finished_at"].is_string());
        let mut previous = 0;
        for (sequence, event) in exported.iter().enumerate().skip(1) {
            assert_eq!(event["sequence"], sequence);
            assert_eq!(event["run_id"], run.id());
            let elapsed = event["elapsed_ms"].as_i64().unwrap();
            assert!(elapsed >= previous);
            previous = elapsed;
        }
        assert_eq!(exported[2]["body"]["encoding"], "utf-8");
        assert_eq!(exported[2]["body"]["byte_count"], text_body.len());
        assert_eq!(exported[2]["body"]["content"], text_body);
        assert!(exported[2]["body"].get("sha256").is_none());
        assert_eq!(exported[3]["body"]["content"], text_body);
        assert_eq!(exported[3]["body"]["format"], "text/event-stream");
        assert_eq!(exported[3]["call_id"], "call_1");
        assert_eq!(exported[4]["body"]["encoding"], "hex");
        assert_eq!(exported[4]["body"]["content"], "4100ff80");
        assert_eq!(exported[5]["body"]["content"], short_body);
        assert_eq!(exported[6]["kind"], "run.finished");
        assert_eq!(exported[6]["data"]["details"]["error"], "Test timeout");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        }
        Ok(())
    }

    #[test]
    fn trace_transactions_keep_distinct_runs_and_reject_unknown_schema_versions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("traces.sqlite");
        let first = TraceRun::start(&path, "first", &json!({}))?;
        let second = TraceRun::start(&path, "second", &json!({}))?;
        first.record("model.request", Some(1), None, &json!({}))?;
        second.record("model.request", Some(1), None, &json!({}))?;
        second.finish("completed")?;
        first.record("model.response", Some(1), None, &json!({}))?;
        assert_eq!(lines(&path, first.id())?[0]["run"]["status"], "running");
        assert_eq!(lines(&path, second.id())?[0]["run"]["status"], "completed");
        let entries = list(&path)?;
        assert_eq!(entries[0]["id"], second.id());
        assert_eq!(entries[1]["id"], first.id());
        assert_eq!(entries[1]["event_count"], 2);

        let incompatible = temp.path().join("unsupported.sqlite");
        Connection::open(&incompatible)?.pragma_update(None, "user_version", 3)?;
        assert!(
            list(&incompatible)
                .unwrap_err()
                .to_string()
                .contains("version 3")
        );
        assert!(TraceRun::start(&incompatible, "unsupported", &Value::Null).is_err());
        Ok(())
    }

    const LEGACY_SCHEMA: &str = r#"
CREATE TABLE trace_runs (
    id INTEGER PRIMARY KEY,
    session TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_ms INTEGER,
    status TEXT NOT NULL DEFAULT 'running',
    metadata TEXT NOT NULL,
    last_sequence INTEGER NOT NULL DEFAULT 0,
    CHECK ((status = 'running') = (finished_at IS NULL)),
    CHECK ((finished_at IS NULL) = (duration_ms IS NULL)),
    CHECK (duration_ms >= 0),
    CHECK (last_sequence >= 0)
);
CREATE TABLE trace_blobs (
    sha256 TEXT PRIMARY KEY,
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
    encoding TEXT NOT NULL CHECK (encoding IN ('identity','gzip')),
    bytes BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE trace_events (
    run_id INTEGER NOT NULL REFERENCES trace_runs(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    recorded_at TEXT NOT NULL,
    elapsed_ms INTEGER NOT NULL CHECK (elapsed_ms >= 0),
    kind TEXT NOT NULL,
    round INTEGER,
    call_id TEXT,
    data TEXT NOT NULL,
    body_sha256 TEXT REFERENCES trace_blobs(sha256),
    body_format TEXT,
    PRIMARY KEY (run_id, sequence),
    CHECK ((body_sha256 IS NULL) = (body_format IS NULL)),
    CHECK (round >= 0)
) WITHOUT ROWID;
"#;

    #[test]
    fn opens_v1_read_only_then_appends_v2_without_rewriting_a_legacy_payload() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join(FILE_NAME);
        let db = Connection::open(&path)?;
        db.execute_batch(LEGACY_SCHEMA)?;
        db.pragma_update(None, "user_version", 1)?;
        let at = "2026-01-01T00:00:00.000000Z";
        let old_body = "legacy SSE data\r\n\r\n".repeat(32);
        let digest = format!("{:x}", Sha256::digest(old_body.as_bytes()));
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(old_body.as_bytes())?;
        let stored = encoder.finish()?;
        db.execute(
            "INSERT INTO trace_runs(id,session,started_at,metadata,last_sequence)
             VALUES (1,'legacy',?1,'{}',1)",
            [at],
        )?;
        db.execute(
            "INSERT INTO trace_blobs(sha256,byte_count,encoding,bytes) VALUES (?1,?2,'gzip',?3)",
            params![digest, i64::try_from(old_body.len())?, stored],
        )?;
        db.execute(
            "INSERT INTO trace_events(
                run_id,sequence,recorded_at,elapsed_ms,kind,round,data,body_sha256,body_format
             ) VALUES (1,1,?1,0,'model.response',1,'{}',?2,'text/event-stream')",
            params![at, digest],
        )?;
        drop(db);

        let old_export = lines(&path, 1)?;
        assert_eq!(old_export[0]["version"], 1);
        assert_eq!(old_export[1]["body"]["sha256"], digest);
        assert_eq!(old_export[1]["body"]["content"], old_body);
        assert_eq!(list(&path)?[0]["session"], "legacy");
        assert_eq!(schema_version(&open_reader(&path)?)?, 1);

        let run = TraceRun::start(&path, "new", &json!({}))?;
        run.record_with_body(
            "model.response",
            Some(1),
            None,
            &json!({}),
            b"new",
            "text/plain",
        )?;
        run.finish("completed")?;
        let new_export = lines(&path, run.id())?;
        assert_eq!(schema_version(&run.db)?, 2);
        assert_eq!(new_export[0]["version"], 2);
        assert_eq!(new_export[1]["body"]["content"], "new");
        assert!(new_export[1]["body"].get("sha256").is_none());
        assert_eq!(lines(&path, 1)?, old_export);
        let stored_after: Vec<u8> =
            run.db
                .query_row("SELECT bytes FROM trace_blobs", [], |row| row.get(0))?;
        assert_eq!(stored_after, stored);
        Ok(())
    }
}
