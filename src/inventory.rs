use crate::{
    ingest::{self, ImportOptions},
    reference::{file_identity, metadata_identity, modified_unix_ns},
};
use anyhow::{Context, Result, ensure};
use duckdb::{Connection, OptionalExt, params};
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, Metadata},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const SMALL_SOURCE_BYTES: usize = 2 * 1024;

pub struct ReviewScope<'a> {
    pub session: &'a str,
    pub objective_sha256: &'a str,
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE SEQUENCE IF NOT EXISTS inventory_ids;
         CREATE TABLE IF NOT EXISTS inventory_files (
            id BIGINT PRIMARY KEY DEFAULT nextval('inventory_ids'),
            path VARCHAR NOT NULL UNIQUE,
            byte_size BIGINT NOT NULL,
            modified_ns BIGINT,
            options VARCHAR NOT NULL,
            present BOOLEAN NOT NULL DEFAULT TRUE,
            inspected_sha256 VARCHAR,
            inspected_complete BOOLEAN NOT NULL DEFAULT FALSE,
            file_identity VARCHAR
         );
         CREATE TABLE IF NOT EXISTS inventory_scoped_reviews (
            inventory_id BIGINT NOT NULL,
            sha256 VARCHAR NOT NULL,
            session VARCHAR NOT NULL,
            objective_sha256 VARCHAR NOT NULL,
            review_note VARCHAR,
            PRIMARY KEY(inventory_id, sha256, session, objective_sha256)
         );",
    )?;
    if !has_inventory_identity(conn)? {
        conn.execute(
            "ALTER TABLE inventory_files ADD COLUMN IF NOT EXISTS file_identity VARCHAR",
            [],
        )?;
    }
    Ok(())
}

fn exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*) > 0 FROM information_schema.tables
         WHERE table_catalog = current_database() AND table_schema = 'main'
           AND table_name = ?",
        [table],
        |row| row.get(0),
    )?)
}

pub(crate) fn inventory_present(conn: &Connection) -> Result<bool> {
    exists(conn, "inventory_files")
}

fn has_inventory_identity(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*) > 0 FROM information_schema.columns
         WHERE table_catalog = current_database() AND table_schema = 'main'
           AND table_name = 'inventory_files' AND column_name = 'file_identity'",
        [],
        |row| row.get(0),
    )?)
}

fn original_metadata(path: &Path) -> std::io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file().then_some(metadata)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn refresh(
    conn: &Connection,
    inputs: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let files = ingest::discover(inputs, options, cancelled)?;
    let roots = inputs
        .iter()
        .map(|path| path.canonicalize())
        .collect::<std::io::Result<Vec<_>>>()?;
    let observed: HashSet<&Path> = files.iter().map(PathBuf::as_path).collect();
    let options_json = serde_json::to_string(options)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TEMP TABLE inventory_observed (
             path VARCHAR, byte_size BIGINT, modified_ns BIGINT, file_identity VARCHAR
         );",
    )?;
    {
        let mut observed_rows =
            tx.appender_to_catalog_and_db("inventory_observed", "temp", "main")?;
        for path in &files {
            ensure!(!cancelled.load(Ordering::Relaxed), "Inventory cancelled");
            let metadata = fs::symlink_metadata(path)?;
            ensure!(metadata.is_file(), "Source is no longer a regular file");
            let path = path.to_str().context("Source path is not UTF-8")?;
            observed_rows.append_row(params![
                path,
                i64::try_from(metadata.len())?,
                modified_unix_ns(&metadata),
                metadata_identity(&metadata)
            ])?;
        }
        observed_rows.flush()?;
    }
    let previous = {
        let mut statement = tx.prepare("SELECT id, path FROM inventory_files WHERE present")?;
        statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<duckdb::Result<Vec<_>>>()?
    };
    let mut missing = 0;
    {
        let mut remove = tx.prepare("UPDATE inventory_files SET present = FALSE WHERE id = ?")?;
        for (id, path) in previous {
            let path = Path::new(&path);
            if !observed.contains(path)
                && roots.iter().any(|root| path.starts_with(root))
                && original_metadata(path).is_ok_and(|metadata| metadata.is_none())
            {
                remove.execute([id])?;
                missing += 1;
            }
        }
    }
    tx.execute(
        "UPDATE inventory_files i SET
            inspected_sha256 = CASE WHEN i.byte_size = o.byte_size
                                    AND i.modified_ns IS NOT DISTINCT FROM o.modified_ns
                                    AND (i.file_identity IS NULL OR o.file_identity IS NULL
                                         OR i.file_identity = o.file_identity)
                                    THEN i.inspected_sha256 END,
            inspected_complete = i.inspected_complete AND i.byte_size = o.byte_size
                                 AND i.modified_ns IS NOT DISTINCT FROM o.modified_ns
                                 AND (i.file_identity IS NULL OR o.file_identity IS NULL
                                      OR i.file_identity = o.file_identity),
            byte_size = o.byte_size, modified_ns = o.modified_ns, file_identity = o.file_identity,
            options = ?, present = TRUE
         FROM inventory_observed o WHERE i.path = o.path",
        [&options_json],
    )?;
    tx.execute(
        "INSERT INTO inventory_files(path, byte_size, modified_ns, file_identity, options)
         SELECT o.path, o.byte_size, o.modified_ns, o.file_identity, ? FROM inventory_observed o
         WHERE NOT EXISTS (SELECT 1 FROM inventory_files i WHERE i.path = o.path)
         ORDER BY o.path",
        [&options_json],
    )?;
    tx.execute_batch("DROP TABLE inventory_observed")?;
    ensure!(!cancelled.load(Ordering::Relaxed), "Inventory cancelled");
    tx.commit()?;
    let mut result = stats(conn)?;
    result["seen"] = json!(files.len());
    result["newly_missing"] = json!(missing);
    Ok(result)
}

pub fn stats(conn: &Connection) -> Result<Value> {
    inventory_stats(conn, None)
}

pub fn scoped_stats(conn: &Connection, scope: &ReviewScope<'_>) -> Result<Value> {
    inventory_stats(conn, Some(scope))
}

fn inventory_stats(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<Value> {
    let (mut files, mut present, mut fully_read, mut reviewed) = (0, 0, 0, 0);
    let mut tally = FileCounts::default();
    if let Some(rows) = inventory_rows(conn, scope)? {
        let mut statement = conn.prepare(&format!(
            "{rows}
             SELECT count(*), count(*) FILTER (WHERE present AND fully_read),
                    count(*) FILTER (WHERE present AND review_note IS NOT NULL),
                    present, requested_options, indexed_options, matches_revision, archived
             FROM inventory GROUP BY present, requested_options, indexed_options, matches_revision, archived",
        ))?;
        let mut counts = statement.query(params![
            scope.map(|scope| scope.session),
            scope.map(|scope| scope.objective_sha256),
        ])?;
        while let Some(row) = counts.next()? {
            let count: i64 = row.get(0)?;
            let is_present: bool = row.get(3)?;
            files += count;
            present += if is_present { count } else { 0 };
            fully_read += row.get::<_, i64>(1)?;
            reviewed += row.get::<_, i64>(2)?;
            tally.add(
                recorded_status(
                    is_present,
                    &row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?.as_deref(),
                    row.get(6)?,
                    row.get(7)?,
                )?,
                count,
            );
        }
    }
    Ok(json!({
        "files": files, "present": present, "indexed": tally.indexed,
        "unindexed": tally.unindexed + tally.stale, "missing": tally.missing,
        "stale": tally.stale, "archived_excluded": tally.archived,
        "fully_read": fully_read, "reviewed_no_finding": reviewed, "review_scope": scope_json(scope),
    }))
}

pub fn list(conn: &Connection, limit: usize, offset: usize) -> Result<Value> {
    inventory_page(conn, limit, offset, None)
}

pub fn scoped_list(
    conn: &Connection,
    limit: usize,
    offset: usize,
    scope: &ReviewScope<'_>,
) -> Result<Value> {
    inventory_page(conn, limit, offset, Some(scope))
}

fn inventory_page(
    conn: &Connection,
    limit: usize,
    offset: usize,
    scope: Option<&ReviewScope<'_>>,
) -> Result<Value> {
    ensure!((1..=200).contains(&limit), "limit must be 1–200");
    ensure!(offset < 1_000_000, "offset must be below 1000000");
    let mut entries = Vec::new();
    if let Some(rows) = inventory_rows(conn, scope)? {
        let mut statement = conn.prepare(&format!(
            "{rows} SELECT id, path, byte_size, present, source_id, sha256, fully_read,
                            review_note, requested_options, indexed_options, matches_revision, archived
             FROM inventory ORDER BY id LIMIT ? OFFSET ?",
        ))?;
        let mut rows = statement.query(params![
            scope.map(|scope| scope.session),
            scope.map(|scope| scope.objective_sha256),
            i64::try_from(limit + 1)?,
            i64::try_from(offset)?,
        ])?;
        while let Some(row) = rows.next()? {
            let present = row.get(3)?;
            let status = recorded_status(
                present,
                &row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?.as_deref(),
                row.get(10)?,
                row.get(11)?,
            )?;
            entries.push(InventoryEntry {
                inventory_id: row.get(0)?,
                path: row.get(1)?,
                byte_size: row.get(2)?,
                present,
                source_id: if status == FileStatus::Indexed {
                    row.get(4)?
                } else {
                    None
                },
                status,
                sha256: row.get(5)?,
                fully_read: row.get(6)?,
                review_note: row.get(7)?,
            });
        }
    }
    let truncated = entries.len() > limit;
    entries.truncate(limit);
    Ok(json!({
        "items": entries, "truncated": truncated, "next_offset": truncated.then_some(offset + limit),
        "review_scope": scope_json(scope),
    }))
}

fn scope_json(scope: Option<&ReviewScope<'_>>) -> Value {
    scope.map_or(
        Value::Null,
        |scope| json!({"session": scope.session, "objective_sha256": scope.objective_sha256}),
    )
}

#[derive(serde::Serialize)]
struct InventoryEntry {
    inventory_id: i64,
    path: String,
    byte_size: i64,
    present: bool,
    source_id: Option<i64>,
    status: FileStatus,
    sha256: Option<String>,
    fully_read: bool,
    review_note: Option<String>,
}

fn matching_options(stored: &str, requested: &str) -> Result<bool> {
    Ok(stored == requested
        || ingest::source_options_match(stored, &serde_json::from_str(requested)?)?)
}

#[derive(Clone, Copy, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum FileStatus {
    Indexed,
    Archived,
    Stale,
    Unindexed,
    Missing,
    Unavailable,
}

#[derive(Default)]
struct FileCounts {
    indexed: i64,
    archived: i64,
    stale: i64,
    unindexed: i64,
    missing: i64,
    unavailable: i64,
}

impl FileCounts {
    fn add(&mut self, status: FileStatus, count: i64) {
        let field = match status {
            FileStatus::Indexed => &mut self.indexed,
            FileStatus::Archived => &mut self.archived,
            FileStatus::Stale => &mut self.stale,
            FileStatus::Unindexed => &mut self.unindexed,
            FileStatus::Missing => &mut self.missing,
            FileStatus::Unavailable => &mut self.unavailable,
        };
        *field += count;
    }
}

fn recorded_status(
    present: bool,
    requested: &str,
    indexed: Option<&str>,
    matches_revision: bool,
    archived: bool,
) -> Result<FileStatus> {
    Ok(match indexed {
        Some(stored) if !present && archived && matching_options(stored, requested)? => {
            FileStatus::Archived
        }
        _ if !present => FileStatus::Missing,
        None => FileStatus::Unindexed,
        Some(stored) if matches_revision && matching_options(stored, requested)? => {
            if archived {
                FileStatus::Archived
            } else {
                FileStatus::Indexed
            }
        }
        Some(_) => FileStatus::Stale,
    })
}

const LATEST_INDEXED_BY_PATH: &str = "
SELECT * FROM sources WHERE active OR archived
QUALIFY row_number() OVER (PARTITION BY path ORDER BY id DESC) = 1
";

/// File-level coverage for active originals, or one explicitly selected index.
/// This checks live metadata without reading the contents of the originals.
pub fn coverage(conn: &Connection, source_id: Option<i64>) -> Result<Value> {
    let explicit = source_id.is_some();
    let (selection, join) = if explicit {
        ("SELECT * FROM sources WHERE id = ?", "LEFT JOIN")
    } else {
        (LATEST_INDEXED_BY_PATH, "FULL OUTER JOIN")
    };
    let registered = if inventory_present(conn)? {
        let identity = if has_inventory_identity(conn)? {
            "file_identity"
        } else {
            "NULL::VARCHAR"
        };
        format!(
            "SELECT path, options, inspected_sha256, byte_size, modified_ns, present,
                    {identity} AS file_identity FROM inventory_files"
        )
    } else {
        "SELECT NULL::VARCHAR AS path, NULL::VARCHAR AS options,
                NULL::VARCHAR AS inspected_sha256, NULL::BIGINT AS byte_size,
                NULL::BIGINT AS modified_ns, FALSE AS present,
                NULL::VARCHAR AS file_identity WHERE FALSE"
            .to_owned()
    };
    let mut statement = conn.prepare(&format!(
        "WITH selected AS ({selection}), registered AS ({registered})
         SELECT coalesce(s.path,i.path), s.id, s.byte_size, s.modified_unix_ns,
                s.file_identity, s.sha256, s.options, coalesce(s.active,FALSE),
                coalesce(s.archived,FALSE), i.options, i.inspected_sha256, i.byte_size,
                i.modified_ns, i.file_identity, coalesce(i.present,FALSE)
         FROM selected s {join} registered i ON i.path=s.path",
    ))?;
    let mut rows = statement.query(duckdb::params_from_iter(source_id))?;
    let mut files = 0;
    let mut tally = FileCounts::default();
    let mut historical = false;
    let mut archived = false;
    let mut original_status = None;
    while let Some(row) = rows.next()? {
        files += 1;
        let source_active: bool = row.get(7)?;
        let source_archived: bool = row.get(8)?;
        historical |= explicit && !source_active;
        archived |= explicit && source_archived;
        let path: String = row.get(0)?;
        let indexed: Option<i64> = row.get(1)?;
        let status = if indexed.is_none() {
            if row.get::<_, bool>(14)? {
                FileStatus::Unindexed
            } else {
                FileStatus::Missing
            }
        } else {
            let requested: Option<String> = row.get(9)?;
            let matches_options = explicit
                || match requested {
                    Some(requested) => matching_options(&row.get::<_, String>(6)?, &requested)?,
                    None => true,
                };
            let intentionally_archived = !explicit && source_archived && matches_options;
            match original_metadata(Path::new(&path)) {
                Ok(Some(meta)) => {
                    let identity = metadata_identity(&meta);
                    let observed_sha: Option<String> = row.get(10)?;
                    let known_hash_mismatch = observed_sha.is_some()
                        && metadata_matches(
                            &meta,
                            &identity,
                            row.get(11)?,
                            row.get(12)?,
                            row.get(13)?,
                        )
                        && observed_sha != row.get::<_, Option<String>>(5)?;
                    if !matches_options
                        || known_hash_mismatch
                        || !metadata_matches(
                            &meta,
                            &identity,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        )
                    {
                        FileStatus::Stale
                    } else if intentionally_archived {
                        FileStatus::Archived
                    } else {
                        FileStatus::Indexed
                    }
                }
                Ok(None) | Err(_) if intentionally_archived => FileStatus::Archived,
                Ok(None) => FileStatus::Missing,
                Err(_) => FileStatus::Unavailable,
            }
        };
        if explicit {
            original_status = Some(status);
        }
        tally.add(status, 1);
    }
    if let Some(source_id) = source_id {
        ensure!(files == 1, "Unknown source {source_id}");
    }
    let complete =
        historical || tally.missing + tally.stale + tally.unindexed + tally.unavailable == 0;
    Ok(json!({
        "scope": if explicit { "source" } else { "inventory" },
        "source_id": source_id, "files": files, "indexed": tally.indexed,
        "missing": tally.missing, "unavailable": tally.unavailable,
        "stale": tally.stale, "unindexed": tally.unindexed, "archived_excluded": tally.archived,
        "historical": historical, "archived": archived, "original_status": original_status,
        "complete": complete,
    }))
}

fn metadata_matches(
    metadata: &Metadata,
    identity: &Option<String>,
    bytes: Option<i64>,
    mtime: Option<i64>,
    stored_identity: Option<String>,
) -> bool {
    i64::try_from(metadata.len()).ok() == bytes
        && modified_unix_ns(metadata) == mtime
        && (identity.is_none() || stored_identity.is_none() || *identity == stored_identity)
}

fn inventory_rows(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<Option<String>> {
    if !inventory_present(conn)? {
        return Ok(None);
    }
    let identity_match = if has_inventory_identity(conn)? {
        "AND (i.file_identity IS NULL OR s.file_identity IS NULL OR i.file_identity=s.file_identity)"
    } else {
        ""
    };
    let matches_revision = format!(
        "i.present AND s.id IS NOT NULL AND s.byte_size=i.byte_size
         AND s.modified_unix_ns IS NOT DISTINCT FROM i.modified_ns
         AND (i.inspected_sha256 IS NULL OR i.inspected_sha256=s.sha256)
         {identity_match}"
    );
    let sha256 =
        format!("coalesce(i.inspected_sha256, CASE WHEN {matches_revision} THEN s.sha256 END)");
    let (join_review, fully_read, note) = match scope {
        Some(_) if exists(conn, "inventory_scoped_reviews")? => (
            format!(
                "LEFT JOIN inventory_scoped_reviews r
                 ON i.present AND r.inventory_id=i.id AND r.sha256={sha256}
                    AND r.session=k.session AND r.objective_sha256=k.objective"
            ),
            "r.inventory_id IS NOT NULL",
            "r.review_note",
        ),
        Some(_) => (String::new(), "FALSE", "NULL::VARCHAR"),
        None => (
            String::new(),
            "i.present AND i.inspected_complete",
            "NULL::VARCHAR",
        ),
    };
    Ok(Some(format!(
        "WITH review_key AS (SELECT CAST(? AS VARCHAR) AS session, CAST(? AS VARCHAR) AS objective),
         latest_indexed AS ({LATEST_INDEXED_BY_PATH}),
         inventory AS (
             SELECT i.id, i.path, i.byte_size, i.present, s.id AS source_id,
                    {sha256} AS sha256, {fully_read} AS fully_read, {note} AS review_note,
                    i.options AS requested_options, s.options AS indexed_options,
                    ({matches_revision}) AS matches_revision, coalesce(s.archived,FALSE) AS archived
             FROM inventory_files i LEFT JOIN latest_indexed s ON i.path=s.path
             CROSS JOIN review_key k
             {join_review}
         )",
    )))
}

fn file_entry(conn: &Connection, id: i64) -> Result<(PathBuf, String)> {
    ensure!(id > 0, "inventory ID must be positive");
    let (path, options): (String, String) = conn
        .query_row(
            "SELECT path, options FROM inventory_files WHERE id = ?",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .context("Unknown inventory source")?;
    let path = PathBuf::from(path);
    ensure!(
        path.canonicalize()? == path && fs::symlink_metadata(&path)?.is_file(),
        "Registered source no longer resolves to the original regular path"
    );
    Ok((path, options))
}

pub fn index(conn: &Connection, id: i64, cancelled: &AtomicBool) -> Result<Value> {
    let (path, options) = file_entry(conn, id)?;
    let options: ImportOptions = serde_json::from_str(&options)?;
    let result = ingest::import_with_cancel(
        &mut conn.try_clone()?,
        std::slice::from_ref(&path),
        &options,
        cancelled,
    )?;
    let archived = result.archived_sources.first().copied();
    let (source_id, indexed_options, active) = conn.query_row(
        "SELECT id, options, active
         FROM sources WHERE path=? AND ((? IS NULL AND active) OR id=?)",
        params![
            path.to_str().context("Source path is not UTF-8")?,
            archived,
            archived
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
            ))
        },
    )?;
    ensure!(
        ingest::source_options_match(&indexed_options, &options)?,
        "Indexed source options do not match the requested inventory scope"
    );
    let mut result = serde_json::to_value(result)?;
    result["inventory_id"] = json!(id);
    result["source_id"] = json!(source_id);
    result["active"] = json!(active);
    Ok(result)
}

/// Record exactly the revision the index transaction verified. Existing inventory
/// import options belong to discovery and are not changed by a direct import.
pub(crate) fn observe_indexed_revision(
    conn: &Connection,
    path: &str,
    bytes: i64,
    mtime: Option<i64>,
    sha256: &str,
    file_identity: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE inventory_files SET
           inspected_complete=inspected_complete AND coalesce(inspected_sha256=?4,FALSE),
           inspected_sha256=?4, byte_size=?2, modified_ns=?3, file_identity=?5,
           present=TRUE WHERE path=?1",
        params![path, bytes, mtime, sha256, file_identity],
    )?;
    Ok(())
}

fn observe(
    conn: &Connection,
    id: i64,
    revision: &SmallInspection,
    complete: Option<bool>,
) -> Result<()> {
    conn.execute(
        "UPDATE inventory_files SET
           inspected_complete=coalesce(?5, inspected_complete AND coalesce(inspected_sha256=?4,FALSE)),
           inspected_sha256=?4, byte_size=?2, modified_ns=?3, file_identity=?6,
           present=TRUE WHERE id=?1",
        params![id, revision.bytes, revision.mtime, revision.sha256, complete, revision.file_identity],
    )?;
    Ok(())
}

struct SmallInspection {
    path: PathBuf,
    bytes: i64,
    mtime: Option<i64>,
    file_identity: Option<String>,
    sha256: Option<String>,
    body: Option<String>,
    reason: Option<&'static str>,
}

fn read_small(conn: &Connection, id: i64) -> Result<SmallInspection> {
    let (path, _) = file_entry(conn, id)?;
    let file = File::open(&path)?;
    let before = file.metadata()?;
    ensure!(before.is_file(), "Source is no longer a regular file");
    let bytes = i64::try_from(before.len())?;
    let mtime = modified_unix_ns(&before);
    let observed_identity = file_identity(&file)?;
    if before.len() > SMALL_SOURCE_BYTES as u64 {
        return Ok(SmallInspection {
            path,
            bytes,
            mtime,
            file_identity: observed_identity,
            sha256: None,
            body: None,
            reason: Some("Source exceeds the inline inspection limit; select it for indexing."),
        });
    }
    let mut raw = Vec::new();
    (&file)
        .take((SMALL_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    let after = file.metadata()?;
    ensure!(
        raw.len() == before.len() as usize
            && before.len() == after.len()
            && modified_unix_ns(&after) == mtime
            && file_identity(&file)? == observed_identity,
        "Source changed during inspection"
    );
    let sha256 = format!("{:x}", Sha256::digest(&raw));
    let text = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut expanded = Vec::new();
        MultiGzDecoder::new(raw.as_slice())
            .take((SMALL_SOURCE_BYTES + 1) as u64)
            .read_to_end(&mut expanded)?;
        expanded
    } else {
        raw
    };
    let body = (text.len() <= SMALL_SOURCE_BYTES && !text.contains(&0))
        .then(|| String::from_utf8(text).ok())
        .flatten();
    let reason = body.is_none().then_some(
        "Binary text or expanded content exceeds the inline limit; inspect or index separately.",
    );
    Ok(SmallInspection {
        path,
        bytes,
        mtime,
        file_identity: observed_identity,
        sha256: Some(sha256),
        body,
        reason,
    })
}

pub fn inspect_small(conn: &Connection, id: i64) -> Result<Value> {
    inspect_registered(conn, id, None)
}

pub fn inspect_scoped(conn: &Connection, id: i64, scope: &ReviewScope<'_>) -> Result<Value> {
    inspect_registered(conn, id, Some(scope))
}

fn inspect_registered(
    conn: &Connection,
    id: i64,
    scope: Option<&ReviewScope<'_>>,
) -> Result<Value> {
    let observed = read_small(conn, id)?;
    let complete = observed.body.is_some();
    let tx = conn.unchecked_transaction()?;
    observe(&tx, id, &observed, Some(complete))?;
    if let (true, Some(scope), Some(sha256)) = (complete, scope, &observed.sha256) {
        tx.execute(
            "INSERT INTO inventory_scoped_reviews(inventory_id,sha256,session,objective_sha256)
             VALUES (?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![id, sha256, scope.session, scope.objective_sha256],
        )?;
    }
    tx.commit()?;
    Ok(json!({
        "inventory_id":id, "path":observed.path, "byte_size":observed.bytes,
        "sha256":observed.sha256, "complete":complete, "text":observed.body,
        "reason":observed.reason, "review_scope":scope_json(scope),
    }))
}

pub fn no_finding(
    conn: &Connection,
    id: i64,
    scope: &ReviewScope<'_>,
    expected_sha256: &str,
    note: &str,
) -> Result<Value> {
    ensure!(id > 0, "inventory ID must be positive");
    ensure!(
        !note.trim().is_empty() && note.len() <= 1024,
        "Review note must contain 1–1024 bytes"
    );
    ensure!(
        expected_sha256.len() == 64 && expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Expected the SHA-256 from the complete inspection"
    );
    let sha256 = expected_sha256.to_ascii_lowercase();
    let objective = scope.objective_sha256;
    let inspected = conn.query_row(
        "SELECT EXISTS(
           SELECT 1 FROM inventory_scoped_reviews
           WHERE inventory_id=?1 AND sha256=?2 AND session=?3 AND objective_sha256=?4
         )",
        params![id, sha256, scope.session, objective],
        |row| row.get::<_, bool>(0),
    )?;
    ensure!(
        inspected,
        "Inspect this exact source revision in the current session and objective before recording this outcome"
    );

    let current = read_small(conn, id)?;
    if current.body.is_none() || current.sha256.as_deref() != Some(sha256.as_str()) {
        observe(conn, id, &current, None)?;
        anyhow::bail!(
            "Source changed since it was read; review the new content before recording this outcome"
        );
    }
    let tx = conn.unchecked_transaction()?;
    observe(&tx, id, &current, None)?;
    let updated = tx.execute(
        "UPDATE inventory_scoped_reviews SET review_note=?5
         WHERE inventory_id=?1 AND sha256=?2 AND session=?3 AND objective_sha256=?4",
        params![id, sha256, scope.session, objective, note],
    )?;
    ensure!(updated == 1, "Complete inspection is no longer recorded");
    tx.commit()?;
    Ok(json!({
        "inventory_id":id, "sha256":sha256, "outcome":"reviewed_no_finding", "note":note,
        "review_scope":scope_json(Some(scope)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        init(&conn)?;
        Ok(conn)
    }

    #[test]
    fn reviews_require_their_own_scope_and_exact_observed_content() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("tiny.log");
        fs::write(&source, "first content\n")?;
        let conn = database()?;
        refresh(
            &conn,
            std::slice::from_ref(&source),
            &ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        let first = ReviewScope {
            session: "case one",
            objective_sha256: &crate::agent::objective_sha256("Review sign-ins"),
        };
        let second = ReviewScope {
            session: first.session,
            objective_sha256: &crate::agent::objective_sha256("Review file changes"),
        };
        let other_session = ReviewScope {
            session: "case two",
            objective_sha256: first.objective_sha256,
        };

        let unchecked = inspect_small(&conn, 1)?;
        let old_sha = unchecked["sha256"].as_str().unwrap();
        assert!(no_finding(&conn, 1, &first, old_sha, "Unscoped inspection").is_err());
        assert_eq!(inspect_scoped(&conn, 1, &first)?["sha256"], old_sha);
        no_finding(&conn, 1, &first, old_sha, "No relevant sign-ins")?;
        assert_eq!(scoped_stats(&conn, &first)?["reviewed_no_finding"], 1);
        assert_eq!(scoped_stats(&conn, &second)?["reviewed_no_finding"], 0);
        assert_eq!(scoped_stats(&conn, &other_session)?["fully_read"], 0);
        assert_eq!(stats(&conn)?["reviewed_no_finding"], 0);

        let mtime = source.metadata()?.modified()?;
        fs::write(&source, "other content\n")?;
        File::options()
            .write(true)
            .open(&source)?
            .set_times(fs::FileTimes::new().set_modified(mtime))?;
        let inspected = inspect_scoped(&conn, 1, &second)?;
        let new_sha = inspected["sha256"].as_str().unwrap();
        assert_ne!(old_sha, new_sha);
        assert!(no_finding(&conn, 1, &first, old_sha, "Changed source").is_err());
        assert!(no_finding(&conn, 1, &first, new_sha, "Other scope read this").is_err());
        assert_eq!(scoped_stats(&conn, &first)?["reviewed_no_finding"], 0);
        no_finding(&conn, 1, &second, new_sha, "No relevant file changes")?;
        assert_eq!(
            scoped_list(&conn, 10, 0, &second)?["items"][0]["review_note"],
            "No relevant file changes"
        );
        assert_eq!(list(&conn, 10, 0)?["items"][0]["review_note"], Value::Null);
        Ok(())
    }

    #[test]
    fn inventory_distinguishes_filtered_indexes_and_ignores_discovery_and_grouping_options()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "keep this\nignore this\n")?;
        let conn = database()?;
        let input = std::slice::from_ref(&source);
        let cancelled = AtomicBool::new(false);
        let mut options = ImportOptions::default();
        refresh(&conn, input, &options, &cancelled)?;
        options.contains = Some("keep".into());
        ingest::import_with_cancel(&mut conn.try_clone()?, input, &options, &cancelled)?;
        assert_eq!(list(&conn, 10, 0)?["items"][0]["source_id"], Value::Null);
        assert_eq!(stats(&conn)?["unindexed"], 1);

        options.group_index = true;
        options.filename_contains = Some("events".into());
        refresh(&conn, input, &options, &cancelled)?;
        assert_eq!(list(&conn, 10, 0)?["items"][0]["source_id"], 1);
        assert_eq!(stats(&conn)?["indexed"], 1);
        let indexed = index(&conn, 1, &cancelled)?;
        assert_eq!(indexed["source_id"], 1);
        assert_eq!(indexed["active"], true);
        ingest::archive_source(&conn, 1)?;
        let archived = index(&conn, 1, &cancelled)?;
        assert_eq!(archived["source_id"], 1);
        assert_eq!(archived["active"], false);
        let archived_stats = stats(&conn)?;
        assert_eq!(archived_stats["unindexed"], 0);
        assert_eq!(archived_stats["archived_excluded"], 1);
        assert_eq!(list(&conn, 10, 0)?["items"][0]["status"], "archived");
        Ok(())
    }

    #[test]
    fn coverage_distinguishes_unindexed_archived_stale_and_nonregular_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let names = ["a.log", "b.log", "c.log", "d.log", "e.log"];
        let paths: Vec<_> = names.iter().map(|name| dir.path().join(name)).collect();
        for path in &paths {
            fs::write(path, "original log\n")?;
        }
        let conn = database()?;
        let options = ImportOptions::default();
        let input = &[dir.path().to_owned()];
        let cancelled = AtomicBool::new(false);
        refresh(&conn, input, &options, &cancelled)?;
        ingest::import_with_cancel(
            &mut conn.try_clone()?,
            &[
                paths[0].clone(),
                paths[1].clone(),
                paths[2].clone(),
                paths[4].clone(),
            ],
            &options,
            &cancelled,
        )?;
        let source = |path: &Path| -> Result<i64> {
            Ok(conn.query_row(
                "SELECT id FROM sources WHERE path=?",
                [path.canonicalize()?.to_string_lossy().as_ref()],
                |row| row.get(0),
            )?)
        };
        let archived_id = source(&paths[1])?;
        let missing_id = source(&paths[2])?;
        ingest::archive_source(&conn, archived_id)?;
        fs::remove_file(&paths[1])?;
        fs::remove_file(&paths[2])?;
        fs::create_dir(&paths[2])?;
        fs::write(&paths[4], "longer updated log\n")?;
        let all = coverage(&conn, None)?;
        for status in [
            "indexed",
            "archived_excluded",
            "missing",
            "unindexed",
            "stale",
        ] {
            assert_eq!(all[status], 1, "{status}: {all}");
        }
        assert_eq!(all["complete"], false);
        let missing = coverage(&conn, Some(missing_id))?;
        assert_eq!(missing["complete"], false);
        assert_eq!(missing["missing"], 1);
        let archive = coverage(&conn, Some(archived_id))?;
        assert_eq!(archive["complete"], true);
        assert_eq!(archive["archived"], true);
        assert_eq!(archive["archived_excluded"], 0);
        assert_eq!(archive["missing"], 1);
        refresh(&conn, input, &options, &cancelled)?;
        assert_eq!(stats(&conn)?["missing"], 1);
        assert_eq!(list(&conn, 10, 0)?["items"][2]["status"], "missing");
        Ok(())
    }

    #[test]
    fn direct_import_updates_inventory_and_invalidates_only_the_old_review() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.log");
        fs::write(&path, "first revision\n")?;
        let conn = database()?;
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions::default();
        let input = std::slice::from_ref(&path);
        refresh(&conn, input, &options, &cancelled)?;
        let scope = ReviewScope {
            session: "case",
            objective_sha256: &crate::agent::objective_sha256("Review events"),
        };
        let old = inspect_scoped(&conn, 1, &scope)?;
        let sha256 = old["sha256"].as_str().unwrap();
        no_finding(&conn, 1, &scope, sha256, "No finding in first revision")?;
        ingest::import_with_cancel(&mut conn.try_clone()?, input, &options, &cancelled)?;
        assert_eq!(scoped_stats(&conn, &scope)?["reviewed_no_finding"], 1);
        fs::write(&path, "replacement revision\n")?;
        ingest::import_with_cancel(&mut conn.try_clone()?, input, &options, &cancelled)?;
        let listing = scoped_list(&conn, 10, 0, &scope)?;
        assert_eq!(listing["items"][0]["status"], "indexed");
        assert_ne!(listing["items"][0]["sha256"], sha256);
        assert_eq!(listing["items"][0]["review_note"], Value::Null);
        assert_eq!(stats(&conn)?["unindexed"], 0);
        Ok(())
    }

    #[test]
    fn legacy_review_note_is_not_counted_or_displayed_in_any_new_scope() -> Result<()> {
        let conn = database()?;
        conn.execute_batch(
            "DROP TABLE inventory_scoped_reviews;
             ALTER TABLE inventory_files ADD COLUMN review_note VARCHAR;
             INSERT INTO inventory_files(path,byte_size,options,inspected_sha256,inspected_complete,review_note)
             VALUES ('/old.log',12,'{}','old-sha',true,'Old unscoped review');",
        )?;
        let scope = ReviewScope {
            session: "case one",
            objective_sha256: &crate::agent::objective_sha256("Review files"),
        };
        assert_eq!(stats(&conn)?["fully_read"], 1);
        assert_eq!(scoped_stats(&conn, &scope)?["fully_read"], 0);
        assert_eq!(
            scoped_list(&conn, 20, 0, &scope)?["items"][0]["review_note"],
            Value::Null
        );
        init(&conn)?;
        assert_eq!(scoped_stats(&conn, &scope)?["reviewed_no_finding"], 0);
        assert_eq!(list(&conn, 20, 0)?["items"][0]["review_note"], Value::Null);
        Ok(())
    }
}
