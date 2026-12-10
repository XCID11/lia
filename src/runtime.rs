use crate::{
    coverage, ingest, inventory, query, reference,
    state::{Activity, State},
    web,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use duckdb::{AccessMode, Config, Connection};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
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
            .context("Offset exceeds the available evidence text")?;
        index + character.len_utf8()
    };
    let remaining = &text[start..];
    Ok(match remaining.char_indices().nth(limit) {
        Some((end, _)) => (&remaining[..end], Some(offset + limit)),
        None => (remaining, None),
    })
}

pub struct Workspace {
    pub root: PathBuf,
    lock: Option<File>,
}

impl Workspace {
    pub fn acquire(path: &Path, create: bool) -> Result<Option<Self>> {
        if create {
            fs::create_dir_all(path)
                .with_context(|| format!("Create workspace {}", path.display()))?;
        }
        let root = Self::existing_root(path)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(root.join(".lia.lock"))?;
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => Ok(Some(Self {
                root,
                lock: Some(lock),
            })),
            Err(error) if error.kind() == fs2::lock_contended_error().kind() => Ok(None),
            Err(error) => Err(error).context("Lock workspace"),
        }
    }

    pub fn state_reader(path: &Path) -> Result<Self> {
        Ok(Self {
            root: Self::existing_root(path)?,
            lock: None,
        })
    }

    fn existing_root(path: &Path) -> Result<PathBuf> {
        let root = path
            .canonicalize()
            .with_context(|| format!("Open workspace {}", path.display()))?;
        ensure!(root.is_dir(), "workspace must be a directory");
        Ok(root)
    }

    pub fn connect(&self, read_only: bool, memory: &str, threads: i64) -> Result<Connection> {
        ensure!(
            read_only || self.lock.is_some(),
            "Log writes require the workspace lock"
        );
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
        let mut connection = open(access)?;
        if read_only && ingest::needs_migration(&connection)? {
            ensure!(
                self.lock.is_some(),
                "Close the dashboard before migrating the log store"
            );
            drop(connection);
            ingest::init(&open(AccessMode::ReadWrite)?)?;
            connection = open(AccessMode::ReadOnly)?;
        } else if !read_only {
            ingest::init(&connection)?;
            inventory::init(&connection)?;
        }
        reference::register(&connection)?;
        Ok(connection)
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("investigation.sqlite")
    }
}

pub fn audited(
    state: &State,
    tool: &str,
    arguments: &Value,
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

pub fn web_reader(
    connection: Connection,
    state_path: PathBuf,
    cancelled: Arc<AtomicBool>,
    review: Option<(String, String)>,
) -> web::LogReader {
    let connection = Mutex::new(connection);
    Arc::new(move |resource, input| {
        let conn = connection
            .lock()
            .map_err(|_| anyhow!("log reader lock poisoned"))?;
        ensure!(!cancelled.load(Ordering::Relaxed), "dashboard is stopping");
        let window = input.day.map(utc_day_window).transpose()?;
        let search = query::Search {
            from: window.map(|(from, _)| from.to_rfc3339()),
            to: window.map(|(_, to)| to.to_rfc3339()),
            text: input.q.clone().filter(|text| !text.is_empty()),
            source: input.source,
            id: input.id,
            group: input.group.clone().map(|key_sha256| query::GroupScope {
                mode: query::GroupMode::Normalized,
                key_sha256,
            }),
        };
        let limit = input.limit.clamp(1, 100);
        let scope = review
            .as_ref()
            .map(|(session, objective_sha256)| inventory::ReviewScope {
                session,
                objective_sha256,
            });
        match resource {
            "overview" => {
                let mut data = query::overview(&conn)?;
                data["inventory"] = match &scope {
                    Some(scope) => inventory::scoped_stats(&conn, scope)?,
                    None => inventory::stats(&conn)?,
                };
                Ok(data)
            }
            "inventory" => inventory::search(
                &conn,
                limit,
                input.offset,
                input.q.as_deref(),
                scope.as_ref(),
            ),
            "coverage" => coverage::summary(&conn, &State::open_read_only(&state_path)?),
            "sources" => query::sources(&conn, limit, input.offset),
            "records" => with_inventory_coverage(
                &conn,
                &search,
                query::records_page(
                    &conn,
                    &search,
                    limit,
                    input.offset,
                    input.timeline.unwrap_or(false),
                    input.after_id,
                )?,
            ),
            "groups" => with_inventory_coverage(
                &conn,
                &search,
                query::groups(
                    &conn,
                    &search,
                    &query::GroupMode::Normalized,
                    limit,
                    input.offset,
                )?,
            ),
            "evidence" => {
                let id = input.id.context("evidence requires a record ID")?;
                let record = ingest::read_evidence_with_cancel(&conn, id, &cancelled)?;
                let (raw, next_offset) = if record.payload_available {
                    let (raw, next) = evidence_excerpt(&record.raw_message, input.offset, 16_384)?;
                    (Some(raw), next)
                } else {
                    (None, None)
                };
                Ok(json!({
                    "id": record.record_id, "source_id": record.source_id, "path": record.path,
                    "sha256": record.sha256, "indexed_sha256": record.indexed_sha256,
                    "current_sha256": record.current_sha256, "verified_byte_size": record.verified_byte_size,
                    "offset_space": record.offset_space,
                    "byte_offset": record.byte_offset, "byte_length": record.byte_length,
                    "start_line": record.start_line, "end_line": record.end_line,
                    "raw": raw, "offset": input.offset, "next_offset": next_offset,
                    "original_record_truncated": record.truncated,
                    "payload_available": record.payload_available,
                    "status": record.original_status, "truncated": record.truncated || next_offset.is_some(),
                }))
            }
            _ => bail!("unknown resource"),
        }
    })
}
