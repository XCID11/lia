use crate::{
    coverage, ingest, inventory, query, reference,
    state::{Activity, ActivityActor, State},
    web, web_files, web_timeline,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use duckdb::{AccessMode, Config, Connection, OptionalExt};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) fn utc_day_window(day: NaiveDate) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let next = day.succ_opt().context("day outside supported range")?;
    Ok((
        day.and_time(NaiveTime::MIN).and_utc(),
        next.and_time(NaiveTime::MIN).and_utc(),
    ))
}

pub fn evidence_excerpt(text: &str, offset: usize, limit: usize) -> Result<(&str, Option<usize>)> {
    let start = if offset == 0 {
        0
    } else {
        let (index, character) = text
            .char_indices()
            .nth(offset - 1)
            .ok_or(EvidencePageError::InvalidOffset)?;
        index + character.len_utf8()
    };
    let remaining = &text[start..];
    Ok(match remaining.char_indices().nth(limit) {
        Some((end, _)) => (&remaining[..end], Some(offset + limit)),
        None => (remaining, None),
    })
}

const EVIDENCE_SNAPSHOT_TTL: Duration = Duration::from_secs(300);
const MAX_EVIDENCE_SNAPSHOTS: usize = 8;
const EVIDENCE_POSITION_STEP: usize = 1024;
static EVIDENCE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy)]
pub(crate) enum EvidencePageError {
    SnapshotExpired,
    InvalidOffset,
}

impl std::fmt::Display for EvidencePageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SnapshotExpired => {
                "Evidence snapshot expired. Restart at the first page to verify the original again."
            }
            Self::InvalidOffset => "Offset exceeds the available evidence text.",
        })
    }
}

impl std::error::Error for EvidencePageError {}

impl EvidencePageError {
    pub(crate) fn response(self) -> Value {
        let code = match self {
            Self::SnapshotExpired => "evidence_snapshot_expired",
            Self::InvalidOffset => "invalid_evidence_offset",
        };
        json!({"error": self.to_string(), "code": code, "restart_offset": 0})
    }
}

struct EvidenceSnapshot {
    token: String,
    evidence: ingest::Evidence,
    verified_at: DateTime<Utc>,
    expires_at: Instant,
    byte_positions: Vec<usize>,
    chars: usize,
}

impl EvidenceSnapshot {
    fn new(evidence: ingest::Evidence, verified_at: DateTime<Utc>) -> Self {
        let token = format!(
            "{:x}-{:x}-{:x}",
            std::process::id(),
            verified_at.timestamp_micros(),
            EVIDENCE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
        );
        // A small sparse index keeps later page slices from scanning the
        // complete prefix. The text itself exists only once in this receipt.
        let mut byte_positions = Vec::new();
        let mut chars = 0usize;
        for (character, _) in evidence.raw_message.char_indices() {
            if chars.is_multiple_of(EVIDENCE_POSITION_STEP) {
                byte_positions.push(character);
            }
            chars += 1;
        }
        if chars.is_multiple_of(EVIDENCE_POSITION_STEP) {
            byte_positions.push(evidence.raw_message.len());
        }
        Self {
            token,
            evidence,
            verified_at,
            expires_at: Instant::now() + EVIDENCE_SNAPSHOT_TTL,
            byte_positions,
            chars,
        }
    }

    fn page(&self, offset: usize, limit: usize) -> Result<Value> {
        if offset > self.chars {
            return Err(EvidencePageError::InvalidOffset.into());
        }
        let position = self.byte_positions[offset / EVIDENCE_POSITION_STEP];
        let relative = offset % EVIDENCE_POSITION_STEP;
        let base = offset - relative;
        let (text, next) =
            evidence_excerpt(&self.evidence.raw_message[position..], relative, limit)?;
        let mut page = render_evidence_page(
            &self.evidence,
            Some(text),
            offset,
            next.map(|next| next + base),
            Some(self.verified_at),
        );
        page["snapshot"] = json!(self.token);
        page["verification_mode"] = json!("snapshot");
        Ok(page)
    }
}

#[derive(Default)]
pub(crate) struct EvidencePager {
    snapshots: VecDeque<EvidenceSnapshot>,
}

impl EvidencePager {
    // A tool may inspect the record it just paged without verifying and
    // reading the original a second time. Earlier captures stay private.
    pub(crate) fn fresh_capture(&self, token: &str) -> Option<&ingest::Evidence> {
        self.snapshots
            .back()
            .filter(|capture| capture.token == token)
            .map(|capture| &capture.evidence)
    }

    pub(crate) fn expire(&mut self) {
        let now = Instant::now();
        self.snapshots.retain(|capture| now < capture.expires_at);
    }

    fn remember(&mut self, capture: EvidenceSnapshot) {
        // Interleaved reads share one maximum record's worth of verified text.
        // Continuing a page never extends the original verification lifetime.
        self.snapshots.push_back(capture);
        let mut bytes: usize = self
            .snapshots
            .iter()
            .map(|s| s.evidence.raw_message.len())
            .sum();
        while self.snapshots.len() > MAX_EVIDENCE_SNAPSHOTS || bytes > ingest::MAX_RECORD_BYTES {
            let oldest = self.snapshots.pop_front().expect("nonempty evidence cache");
            bytes -= oldest.evidence.raw_message.len();
        }
    }

    pub(crate) fn page(
        &mut self,
        conn: &Connection,
        id: i64,
        offset: usize,
        limit: usize,
        token: Option<&str>,
        cancelled: &AtomicBool,
    ) -> Result<Value> {
        ensure!(
            !cancelled.load(Ordering::Relaxed),
            "Evidence read cancelled"
        );
        self.expire();
        if let Some(token) = token {
            let snapshot = self
                .snapshots
                .iter()
                .find(|capture| capture.token == token && capture.evidence.record_id == id)
                .ok_or(EvidencePageError::SnapshotExpired)?;
            return snapshot.page(offset, limit);
        }
        if offset > 0 {
            let length: i64 = conn
                .query_row(
                    "SELECT byte_length FROM records WHERE id = ?",
                    [id],
                    |row| row.get(0),
                )
                .optional()?
                .with_context(|| format!("Unknown record {id}"))?;
            let max_offset = usize::try_from(length)
                .unwrap_or(0)
                .min(ingest::MAX_RECORD_BYTES);
            if offset > max_offset {
                return Err(EvidencePageError::InvalidOffset.into());
            }
        }
        // A fresh verification supersedes a previous capture of this record only.
        self.snapshots
            .retain(|capture| capture.evidence.record_id != id);
        let mut evidence = ingest::read_evidence_with_cancel(conn, id, cancelled)?;
        let verified_at = verification_time(&evidence);
        let mut page = evidence_page_at(&evidence, offset, limit, verified_at)?;
        if let Some(verified_at) = verified_at
            && (offset > 0 || page["next_offset"].is_number())
            && evidence.raw_message.len() <= ingest::MAX_RECORD_BYTES
        {
            evidence.raw_message.shrink_to_fit();
            let snapshot = EvidenceSnapshot::new(evidence, verified_at);
            page["snapshot"] = json!(snapshot.token);
            self.remember(snapshot);
        }
        Ok(page)
    }
}

pub(crate) fn verified_payload(evidence: &ingest::Evidence) -> bool {
    evidence.payload_available
        && matches!(
            evidence.original_status,
            "verified" | "verified_indexed" | "verified_prefix"
        )
}

fn verification_time(evidence: &ingest::Evidence) -> Option<DateTime<Utc>> {
    verified_payload(evidence).then(Utc::now)
}

pub(crate) fn evidence_page(
    evidence: &ingest::Evidence,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    evidence_page_at(evidence, offset, limit, verification_time(evidence))
}

fn evidence_page_at(
    evidence: &ingest::Evidence,
    offset: usize,
    limit: usize,
    verified_at: Option<DateTime<Utc>>,
) -> Result<Value> {
    let (raw, next_offset) = if evidence.payload_available {
        let (raw, next) = evidence_excerpt(&evidence.raw_message, offset, limit)?;
        (Some(raw), next)
    } else {
        (None, None)
    };
    Ok(render_evidence_page(
        evidence,
        raw,
        offset,
        next_offset,
        verified_at,
    ))
}

fn render_evidence_page(
    evidence: &ingest::Evidence,
    raw: Option<&str>,
    offset: usize,
    next_offset: Option<usize>,
    verified_at: Option<DateTime<Utc>>,
) -> Value {
    let mut result = evidence_receipt(evidence, verified_at);
    result["raw_message"] = json!(raw.unwrap_or_default());
    result["truncated"] = json!(evidence.truncated || next_offset.is_some());
    result["offset"] = json!(offset);
    result["next_offset"] = json!(next_offset);
    result["snapshot"] = Value::Null;
    result
}

pub(crate) fn evidence_metadata(evidence: &ingest::Evidence) -> Value {
    evidence_receipt(evidence, verification_time(evidence))
}

fn evidence_receipt(evidence: &ingest::Evidence, verified_at: Option<DateTime<Utc>>) -> Value {
    json!({
        "record_id": evidence.record_id,
        "source_id": evidence.source_id,
        "path": evidence.path,
        "sha256": evidence.sha256,
        "current_sha256": evidence.current_sha256,
        "indexed_sha256": evidence.indexed_sha256,
        "indexed_byte_size": evidence.indexed_byte_size,
        "verified_byte_size": evidence.verified_byte_size,
        "offset_space": evidence.offset_space,
        "byte_offset": evidence.byte_offset,
        "byte_length": evidence.byte_length,
        "start_line": evidence.start_line,
        "end_line": evidence.end_line,
        "payload_available": evidence.payload_available,
        "materialized": evidence.materialized,
        "original_record_truncated": evidence.truncated,
        "original_status": evidence.original_status,
        "verified_at": verified_at,
        "verification_mode": if verified_at.is_some() { "fresh" } else { "unverified" },
    })
}

pub struct Workspace {
    pub root: PathBuf,
    _lock: File,
}

impl Workspace {
    pub fn acquire(path: &Path, create: bool) -> Result<Option<Self>> {
        if create {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .with_context(|| format!("Create workspace {}", path.display()))?;
        }
        let root = Self::existing_root(path)?;
        #[cfg(unix)]
        if create {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&root)?.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "Warning: this workspace allows group or other access. Use a private directory for case data and traces."
                );
            }
        }
        for artifact in [
            ".lia.lock",
            "logs.duckdb",
            "logs.duckdb.wal",
            "investigation.sqlite",
            "investigation.sqlite-wal",
            "investigation.sqlite-shm",
            crate::trace::FILE_NAME,
            "traces.sqlite-wal",
            "traces.sqlite-shm",
            ".lia-case-id",
        ] {
            ensure_case_file(&root.join(artifact))?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(root.join(".lia.lock"))?;
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => Ok(Some(Self { root, _lock: lock })),
            Err(error) if error.kind() == fs2::lock_contended_error().kind() => Ok(None),
            Err(error) => Err(error).context("Lock workspace"),
        }
    }

    fn existing_root(path: &Path) -> Result<PathBuf> {
        let root = path
            .canonicalize()
            .with_context(|| format!("Open workspace {}", path.display()))?;
        ensure!(root.is_dir(), "workspace must be a directory");
        Ok(root)
    }

    pub fn connect(&self, read_only: bool, memory: &str, threads: i64) -> Result<Connection> {
        ensure!((1..=64).contains(&threads), "threads must be 1–64");
        let access = if read_only {
            AccessMode::ReadOnly
        } else {
            AccessMode::ReadWrite
        };
        let db = self.root.join("logs.duckdb");
        let open = |access| {
            let config = Config::default()
                .access_mode(access)?
                .enable_autoload_extension(false)?
                .enable_external_access(false)?
                .threads(threads)?
                .max_memory(memory)?;
            Connection::open_with_flags(&db, config)
                .with_context(|| format!("Open {}", db.display()))
        };
        let connection = open(access)?;
        if read_only {
            ingest::validate_schema(&connection)?;
        } else {
            ingest::init(&connection)?;
        }
        reference::register(&connection)?;
        Ok(connection)
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("investigation.sqlite")
    }

    pub fn case_id(&self) -> Result<String> {
        let path = self.root.join(".lia-case-id");
        match File::open(&path) {
            Ok(file) => {
                let mut id = String::new();
                file.take(65).read_to_string(&mut id)?;
                ensure!(
                    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "Invalid case identifier in {}",
                    path.display()
                );
                Ok(id)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let id = crate::core::secret()?;
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let mut file = options.open(&path)?;
                if let Err(error) = file.write_all(id.as_bytes()).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(error).context("Save case identifier");
                }
                Ok(id)
            }
            Err(error) => Err(error).context("Read case identifier"),
        }
    }
}

fn ensure_case_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "Expected a regular case file at {}",
                path.display()
            );
            #[cfg(unix)]
            ensure!(
                std::os::unix::fs::MetadataExt::nlink(&metadata) == 1,
                "Case files cannot use hard links: {}",
                path.display()
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => {
            return Err(error).with_context(|| format!("Check case file {}", path.display()));
        }
    }
    Ok(())
}

pub fn audited(
    state: &State,
    tool: &str,
    arguments: &Value,
    run: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    audited_as(state, tool, arguments, ActivityActor::Analyst, run)
}

pub fn audited_as(
    state: &State,
    tool: &str,
    arguments: &Value,
    actor: ActivityActor,
    run: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    let started_at = Utc::now().to_rfc3339();
    let start = Instant::now();
    let result = run();
    let value = result.as_ref().ok();
    let rows = value.and_then(|v| v["items"].as_array());
    let references: Vec<i64> = rows
        .into_iter()
        .flatten()
        .filter_map(|row| match tool {
            "query" => row["id"].as_i64(),
            "read" => row["record_id"].as_i64(),
            _ => row["representative_id"].as_i64(),
        })
        .take(100)
        .chain(value.and_then(|v| v["record_id"].as_i64()))
        .collect();
    let count = rows
        .map(|r| r.len() as i64)
        .or_else(|| value.and_then(|v| v["records"].as_i64().or_else(|| v["seen"].as_i64())));
    let error = result.as_ref().err().map(|e| format!("{e:#}"));
    state.record_activity(Activity {
        tool,
        actor,
        arguments,
        started_at: &started_at,
        duration_ms: start.elapsed().as_millis().min(i64::MAX as u128) as i64,
        result_count: count,
        references: &references,
        truncated: value.is_some_and(|v| v["truncated"] == true),
        error: error.as_deref(),
    })?;
    result
}

pub fn finding_scope(
    conn: &Connection,
    state: &State,
    source: Option<i64>,
) -> Result<Option<Vec<i64>>> {
    let Some(source) = source else {
        return Ok(None);
    };
    ensure!(source > 0, "source ID must be positive");
    let found: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sources WHERE id=?)",
        [source],
        |row| row.get(0),
    )?;
    ensure!(found, "Unknown source {source}");
    let evidence = state.finding_evidence_ids()?;
    let mut matched = Vec::new();
    for ids in evidence.chunks(512) {
        let values = vec!["?"; ids.len()].join(",");
        let mut statement = conn.prepare(&format!(
            "SELECT id FROM records WHERE source_id=? AND id IN ({values})"
        ))?;
        let params = duckdb::params_from_iter(std::iter::once(source).chain(ids.iter().copied()));
        matched.extend(
            statement
                .query_map(params, |row| row.get::<_, i64>(0))?
                .collect::<duckdb::Result<Vec<_>>>()?,
        );
    }
    Ok(Some(matched))
}

pub fn with_inventory_coverage(
    conn: &Connection,
    search: &query::Search,
    mut result: Value,
) -> Result<Value> {
    if search.id.is_none() {
        let scope = inventory::coverage(conn, search.source)?;
        result["unindexed_inventory_files"] = json!(
            scope["unindexed"].as_i64().unwrap_or_default()
                + scope["stale"].as_i64().unwrap_or_default()
        );
        if scope["complete"] == false {
            result["complete"] = json!(false);
        }
        result["inventory_scope"] = scope;
    }
    Ok(result)
}

fn dashboard_search(input: &web::WebQuery) -> Result<query::Search> {
    let local = input.time_basis.is_local();
    if local {
        ensure!(
            input.source.is_some(),
            "Choose one indexed source for source-local time."
        );
        ensure!(
            input.day.is_none() && input.from.is_none() && input.to.is_none(),
            "Use local_from and local_to for source-local time."
        );
    } else {
        ensure!(
            input.local_from.is_none() && input.local_to.is_none(),
            "Choose source_local time_basis for local_from or local_to."
        );
    }
    let predicate = input
        .predicate
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;
    let day = input.day.map(utc_day_window).transpose()?;
    let (from, to) = if let Some((from, to)) = day {
        (Some(from), Some(to))
    } else {
        (
            web_time(input.from.as_deref())?,
            web_time(input.to.as_deref())?,
        )
    };
    let text = input.q.clone().filter(|text| !text.is_empty());
    let mut search = if let Some(bucket) = &input.within {
        ensure!(input.group.is_none(), "Choose one group selector.");
        let bucket: query::BucketSelection = serde_json::from_str(bucket)?;
        let mut search = bucket.selector(predicate)?;
        ensure!(
            input.source.is_none() || search.source.is_none() || input.source == search.source,
            "The selected source is outside this group."
        );
        ensure!(
            input.id.is_none() || search.id.is_none() || input.id == search.id,
            "The selected record is outside this group."
        );
        search.source = input.source.or(search.source);
        search.id = input.id.or(search.id);
        search.from = from
            .max(web_time(search.from.as_deref())?)
            .map(|date| date.to_rfc3339());
        let inherited_to = web_time(search.to.as_deref())?;
        search.to = match (to, inherited_to) {
            (Some(requested), Some(inherited)) => Some(requested.min(inherited)),
            _ => to.or(inherited_to),
        }
        .map(|date| date.to_rfc3339());
        search.add_predicate(text.map(|text| query::Predicate::Text { text }));
        search
    } else {
        query::Search {
            from: from.map(|date| date.to_rfc3339()),
            to: to.map(|date| date.to_rfc3339()),
            text,
            predicate,
            source: input.source,
            id: input.id,
            group: input.group.clone().map(|key_sha256| query::GroupScope {
                mode: query::GroupMode::Normalized,
                key_sha256,
            }),
            ..Default::default()
        }
    };
    if local {
        let bounds = |value: Option<&str>| value.map(query::parse_local_bound).transpose();
        search.local_from = bounds(search.local_from.as_deref())?
            .max(bounds(input.local_from.as_deref())?)
            .map(|date| date.format("%Y-%m-%dT%H:%M:%S%.f").to_string());
        search.local_to = bounds(search.local_to.as_deref())?
            .into_iter()
            .chain(bounds(input.local_to.as_deref())?)
            .min()
            .map(|date| date.format("%Y-%m-%dT%H:%M:%S%.f").to_string());
    }
    search.local_bounds(local, !local)?;
    if let (Some(from), Some(to)) = (
        web_time(search.from.as_deref())?,
        web_time(search.to.as_deref())?,
    ) {
        ensure!(from < to, "The start time must precede the end time.");
    }
    if let (Some(field), Some(value)) = (&input.field, &input.value_json) {
        if field.starts_with('/') {
            let key_sha256 = reference::field_path_key(field, &serde_json::from_str(value)?)?;
            search = search.within_bucket(query::GroupScope {
                mode: query::GroupMode::FieldPaths {
                    paths: vec![field.clone()],
                },
                key_sha256,
            })?;
        } else {
            let field_match = serde_json::from_value(json!({
                "op":"field", "field":field, "value_json":value,
            }))?;
            search.add_predicate(Some(field_match));
        }
    }
    if let Some(states) = input.classification.as_deref() {
        let states = states
            .split(',')
            .map(|name| match name {
                "benign" => Ok(query::RecordStatus::Benign),
                "suspicious" => Ok(query::RecordStatus::Suspicious),
                "undetermined" => Ok(query::RecordStatus::Undetermined),
                "unreviewed" => Ok(query::RecordStatus::Unreviewed),
                _ => bail!("Unknown classification state."),
            })
            .collect::<Result<Vec<_>>>()?;
        search.restrict_classification(Some(states))?;
    }
    Ok(search)
}

fn dashboard_record_order(input: &web::WebQuery) -> Result<query::RecordOrder> {
    use query::RecordOrder;
    ensure!(
        input.sort.is_none() || input.timeline.is_none(),
        "Choose sort or timeline for record order."
    );
    let time_order = input.time_basis.order();
    if let Some(sort) = input.sort {
        ensure!(
            sort == RecordOrder::Id || sort == time_order,
            "Choose a record sort matching the selected time basis."
        );
        return Ok(sort);
    }
    Ok(if input.timeline.unwrap_or(input.time_basis.is_local()) {
        time_order
    } else {
        RecordOrder::Id
    })
}

fn web_time(value: Option<&str>) -> Result<Option<DateTime<Utc>>> {
    value
        .map(|value| {
            DateTime::parse_from_rfc3339(value)
                .map(|date| date.to_utc())
                .context("Use RFC3339 timestamps with a UTC offset.")
        })
        .transpose()
}

pub fn web_reader(
    connection: Connection,
    evidence_connection: Connection,
    pager: Arc<Mutex<EvidencePager>>,
    state_path: PathBuf,
    cancelled: Arc<AtomicBool>,
) -> web::LogReader {
    let connection = Mutex::new(connection);
    let evidence = Mutex::new(evidence_connection);
    Arc::new(move |resource, input| {
        ensure!(!cancelled.load(Ordering::Relaxed), "dashboard is stopping");
        if resource == "evidence" {
            let id = input.id.context("evidence requires a record ID")?;
            let conn = evidence
                .lock()
                .map_err(|_| anyhow!("evidence reader lock poisoned"))?;
            let mut data = pager
                .lock()
                .map_err(|_| anyhow!("evidence pager lock poisoned"))?
                .page(
                    &conn,
                    id,
                    input.offset,
                    16_384,
                    input.snapshot.as_deref(),
                    &cancelled,
                )?;
            let fields = data.as_object_mut().expect("evidence page is an object");
            for (from, to) in [
                ("record_id", "id"),
                ("raw_message", "raw"),
                ("original_status", "status"),
            ] {
                let value = fields.remove(from).unwrap_or(Value::Null);
                fields.insert(to.into(), value);
            }
            if data["payload_available"] == false {
                data["raw"] = Value::Null;
            }
            // The recorded clock remains useful when a case is viewed away
            // from its originals. Keep it separate from payload verification.
            if let Some(mut times) = query::citation_times(&conn, &[id])?.remove(&id) {
                if times["original_timestamp"]
                    .as_str()
                    .is_some_and(|text| text.len() > 256)
                {
                    times["original_timestamp"] = Value::Null;
                    times["original_timestamp_omitted"] = json!(true);
                }
                data["indexed_time"] = times;
            }
            return Ok(data);
        }
        let conn = connection
            .lock()
            .map_err(|_| anyhow!("log reader lock poisoned"))?;
        let limit = input.limit.clamp(1, 100);
        match resource {
            "assets" => {
                let graph = State::open_read_only(&state_path)?.dashboard_graph()?;
                crate::web_assets::sample(&conn, &graph, &cancelled)
            }
            "overview" => {
                if let Ok(mut pager) = pager.try_lock() {
                    pager.expire();
                }
                web_timeline::overview(&conn)
            }
            "coverage" => coverage::summary(&conn, &State::open_read_only(&state_path)?),
            "sources" => query::sources(&conn, limit, input.offset),
            "files" => web_files::list(&conn, limit, input.offset, input.q.as_deref()),
            "file" => web_files::detail(
                &conn,
                input.id,
                input.source,
                limit,
                input.offset,
                input.scope_offset,
            ),
            "records" | "groups" | "timeline" => {
                let search = dashboard_search(input).map_err(web::InvalidLogFilters::from)?;
                if input.time_basis.is_local() {
                    let source = input.source.expect("local source validated");
                    let indexed: bool = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sources WHERE id = ?)",
                        [source],
                        |row| row.get(0),
                    )?;
                    if !indexed {
                        return Err(web::InvalidLogFilters(format!(
                            "Unknown indexed source {source}."
                        ))
                        .into());
                    }
                }
                let state = State::open_read_only(&state_path)?;
                if resource == "timeline" {
                    let interval = input
                        .interval
                        .as_deref()
                        .unwrap_or("auto")
                        .parse::<web_timeline::HistogramInterval>()
                        .map_err(|err| web::InvalidLogFilters(format!("{err}")))?;
                    return web_timeline::histogram(
                        &conn,
                        &state,
                        &search,
                        interval,
                        input.time_basis,
                    );
                }
                if resource == "groups" {
                    let mode = match input.fields.as_deref() {
                        Some(encoded) => query::GroupMode::FieldPaths {
                            paths: serde_json::from_str(encoded)
                                .context("Invalid group field paths.")
                                .map_err(web::InvalidLogFilters::from)?,
                        },
                        None => query::GroupMode::Normalized,
                    };
                    return with_inventory_coverage(
                        &conn,
                        &search,
                        web_timeline::groups_page(
                            &conn,
                            &state,
                            &search,
                            &mode,
                            limit,
                            input.offset,
                        )?,
                    );
                }
                let order = dashboard_record_order(input).map_err(web::InvalidLogFilters::from)?;
                let mut records = web_timeline::records_page(
                    &conn,
                    &state,
                    &search,
                    limit,
                    input.offset,
                    order,
                    input.after_id,
                )?;
                if input.time_basis.is_local() {
                    records["time_basis"] = json!(input.time_basis);
                }
                with_inventory_coverage(&conn, &search, records)
            }
            _ => bail!("unknown resource"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_tokens_survive_interleaved_reads_and_expire_individually() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("records.log");
        fs::write(&source, "ab€first\ncd€second\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        ingest::import(
            &mut conn,
            std::slice::from_ref(&source),
            &Default::default(),
        )?;
        let mut pager = EvidencePager::default();
        let first = pager.page(&conn, 1, 0, 3, None, &cancelled)?;
        let second = pager.page(&conn, 2, 0, 3, None, &cancelled)?;
        let a = first["snapshot"].as_str().context("first token")?;
        let b = second["snapshot"].as_str().context("second token")?;
        assert_ne!(a, b);
        let expired = |error: anyhow::Error| {
            assert!(matches!(
                error.downcast_ref::<EvidencePageError>(),
                Some(EvidencePageError::SnapshotExpired)
            ));
        };
        expired(pager.page(&conn, 1, 3, 8, Some(b), &cancelled).unwrap_err());
        let continuation = pager.page(&conn, 1, 3, 8, Some(a), &cancelled)?;
        assert_eq!(continuation["raw_message"], "first");
        assert_eq!(continuation["verified_at"], first["verified_at"]);
        pager.snapshots.front_mut().unwrap().expires_at = Instant::now();
        expired(pager.page(&conn, 1, 3, 8, Some(a), &cancelled).unwrap_err());
        assert_eq!(
            pager.page(&conn, 2, 3, 8, Some(b), &cancelled)?["raw_message"],
            "second"
        );
        fs::remove_file(&source)?;
        let fresh = pager.page(&conn, 2, 0, 3, None, &cancelled)?;
        assert_eq!(fresh["original_status"], "missing");
        expired(pager.page(&conn, 2, 3, 8, Some(b), &cancelled).unwrap_err());
        Ok(())
    }

    #[test]
    fn evidence_cache_evicts_oldest_by_count_and_total_bytes() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("records.log");
        fs::write(&source, "abc\n".repeat(MAX_EVIDENCE_SNAPSHOTS + 1))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[source], &Default::default())?;
        let mut pager = EvidencePager::default();
        for id in 1..=MAX_EVIDENCE_SNAPSHOTS + 1 {
            pager.page(&conn, id as i64, 0, 1, None, &AtomicBool::new(false))?;
        }
        assert_eq!(pager.snapshots.len(), MAX_EVIDENCE_SNAPSHOTS);
        assert_eq!(pager.snapshots.front().unwrap().evidence.record_id, 2);
        let mut large = ingest::read_evidence_with_cancel(&conn, 1, &AtomicBool::new(false))?;
        large.raw_message = "€".repeat(ingest::MAX_RECORD_BYTES / 3);
        pager.remember(EvidenceSnapshot::new(large, Utc::now()));
        assert_eq!(pager.snapshots.len(), 1);
        assert_eq!(pager.snapshots[0].evidence.record_id, 1);
        Ok(())
    }

    #[test]
    fn evidence_pages_keep_one_verified_capture_and_expire_its_token() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("evidence.log");
        let text = format!("{}\u{1F6AA}tail", "€".repeat(EVIDENCE_POSITION_STEP));
        fs::write(&source, format!("{text}\n"))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&source),
            &ingest::ImportOptions::default(),
            &cancelled,
        )?;

        let mut pager = EvidencePager::default();
        let first = pager.page(&conn, 1, 0, EVIDENCE_POSITION_STEP, None, &cancelled)?;
        let token = first["snapshot"]
            .as_str()
            .context("snapshot token missing")?;
        assert_eq!(first["verification_mode"], "fresh");
        assert_eq!(first["next_offset"], EVIDENCE_POSITION_STEP);

        let moved = source.with_extension("moved");
        fs::rename(&source, &moved)?;
        let next = pager.page(
            &conn,
            1,
            EVIDENCE_POSITION_STEP,
            EVIDENCE_POSITION_STEP,
            Some(token),
            &cancelled,
        )?;
        assert_eq!(next["raw_message"], "\u{1F6AA}tail");
        assert_eq!(next["verification_mode"], "snapshot");
        assert_eq!(next["verified_at"], first["verified_at"]);
        assert_eq!(next["sha256"], first["sha256"]);
        assert_eq!(
            pager.page(&conn, 1, 0, EVIDENCE_POSITION_STEP, Some(token), &cancelled)?["raw_message"],
            first["raw_message"]
        );

        let invalid = pager
            .page(&conn, 1, text.len() + 2, 16, None, &cancelled)
            .unwrap_err();
        assert!(matches!(
            invalid.downcast_ref::<EvidencePageError>(),
            Some(EvidencePageError::InvalidOffset)
        ));
        pager.snapshots.front_mut().unwrap().expires_at = Instant::now();
        let expired = pager
            .page(&conn, 1, 0, 16, Some(token), &cancelled)
            .unwrap_err();
        assert!(matches!(
            expired.downcast_ref::<EvidencePageError>(),
            Some(EvidencePageError::SnapshotExpired)
        ));
        let fresh = pager.page(&conn, 1, 0, 16, None, &cancelled)?;
        assert_eq!(fresh["original_status"], "missing");
        assert_eq!(fresh["snapshot"], Value::Null);
        Ok(())
    }
}
