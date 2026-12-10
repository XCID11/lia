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
    path::{Component, MAIN_SEPARATOR, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const SMALL_SOURCE_BYTES: usize = 2 * 1024;

pub(crate) fn objective_sha256(prompt: &str) -> String {
    format!("{:x}", Sha256::digest(prompt.as_bytes()))
}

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
            file_identity VARCHAR,
            relocated_to BIGINT,
            options_overridden BOOLEAN NOT NULL DEFAULT FALSE
         );
         CREATE TABLE IF NOT EXISTS inventory_scoped_reviews (
            inventory_id BIGINT NOT NULL,
            sha256 VARCHAR NOT NULL,
            session VARCHAR NOT NULL,
            objective_sha256 VARCHAR NOT NULL,
            review_note VARCHAR,
            PRIMARY KEY(inventory_id, sha256, session, objective_sha256)
         );
         CREATE TABLE IF NOT EXISTS inventory_roots (
             path VARCHAR PRIMARY KEY, directory BOOLEAN NOT NULL
         );",
    )?;
    if !has_inventory_column(conn, "file_identity")? {
        conn.execute(
            "ALTER TABLE inventory_files ADD COLUMN IF NOT EXISTS file_identity VARCHAR",
            [],
        )?;
    }
    if !has_inventory_column(conn, "relocated_to")? {
        conn.execute(
            "ALTER TABLE inventory_files ADD COLUMN IF NOT EXISTS relocated_to BIGINT",
            [],
        )?;
    }
    if !has_inventory_column(conn, "options_overridden")? {
        conn.execute(
            "ALTER TABLE inventory_files ADD COLUMN IF NOT EXISTS options_overridden BOOLEAN DEFAULT FALSE",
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

pub(crate) fn roots_present(conn: &Connection) -> Result<bool> {
    exists(conn, "inventory_roots")
}

fn has_inventory_column(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*) > 0 FROM information_schema.columns
         WHERE table_catalog = current_database() AND table_schema = 'main'
           AND table_name = 'inventory_files' AND column_name = ?",
        [name],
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

fn missing_input_path(input: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(input).ok()?;
    for ancestor in absolute.ancestors().skip(1) {
        match ancestor.canonicalize() {
            Ok(parent) => {
                let suffix = absolute.strip_prefix(ancestor).ok()?;
                // Require an exact spelling below the existing canonical
                // ancestor. Do not guess how an unavailable ".." resolves.
                if suffix
                    .components()
                    .all(|component| matches!(component, Component::Normal(_)))
                {
                    return Some(parent.join(suffix));
                }
                return None;
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(_) => return None,
        }
    }
    None
}

fn known_workspace_input(conn: &Connection, path: &Path) -> Result<bool> {
    let Some(path) = path.to_str() else {
        return Ok(false);
    };
    let mut descendants = path.to_owned();
    if !descendants.ends_with(MAIN_SEPARATOR) {
        descendants.push(MAIN_SEPARATOR);
    }
    Ok(conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM inventory_files WHERE path = ?1 OR starts_with(path, ?2)
            UNION ALL
            SELECT 1 FROM sources WHERE path = ?1 OR starts_with(path, ?2)
        )",
        params![path, descendants],
        |row| row.get(0),
    )?)
}

pub fn refresh(
    conn: &Connection,
    inputs: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Value> {
    refresh_for_scan(conn, inputs, options, cancelled).map(|result| result.summary)
}

pub(crate) struct InventoryRefresh {
    pub(crate) summary: Value,
    pub(crate) files: Vec<PathBuf>,
    pub(crate) skipped_inputs: Vec<PathBuf>,
}

pub(crate) fn refresh_for_scan(
    conn: &Connection,
    inputs: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<InventoryRefresh> {
    let mut roots = Vec::new();
    let mut skipped = Vec::new();
    let mut skipped_inputs = Vec::new();
    for input in inputs {
        ensure!(!cancelled.load(Ordering::Relaxed), "Inventory cancelled");
        match input.canonicalize() {
            Ok(path) => roots.push(path),
            Err(error) => {
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                    && let Some(path) = missing_input_path(input)
                    && known_workspace_input(conn, &path)?
                {
                    if !skipped.contains(&path) {
                        skipped.push(path);
                        skipped_inputs.push(input.clone());
                    }
                    continue;
                }
                return Err(error).with_context(|| format!("Opening {}", input.display()));
            }
        }
    }
    let files = ingest::discover_canonical_paths(&roots, options, cancelled)?;
    let observed: HashSet<&Path> = files.iter().map(PathBuf::as_path).collect();
    let options_json = serde_json::to_string(options)?;
    let tx = conn.unchecked_transaction()?;
    for root in &roots {
        tx.execute(
            "INSERT INTO inventory_roots(path, directory) VALUES (?, ?)
             ON CONFLICT(path) DO UPDATE SET directory = inventory_roots.directory OR EXCLUDED.directory",
            params![root.to_str().context("Input path is not UTF-8")?, root.is_dir()],
        )?;
    }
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
                && roots
                    .iter()
                    .chain(&skipped)
                    .any(|root| path.starts_with(root))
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
            options = CASE WHEN i.options_overridden THEN i.options ELSE ? END,
            present = TRUE, relocated_to = NULL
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
    result["skipped_inputs"] = json!(
        skipped
            .iter()
            .map(|path| { json!({"path": path, "reason": "known_missing_input"}) })
            .collect::<Vec<_>>()
    );
    Ok(InventoryRefresh {
        summary: result,
        files,
        skipped_inputs,
    })
}

pub fn stats(conn: &Connection) -> Result<Value> {
    inventory_stats(conn, None)
}

pub fn scoped_stats(conn: &Connection, scope: &ReviewScope<'_>) -> Result<Value> {
    inventory_stats(conn, Some(scope))
}

/// Refresh report counts against current index and review evidence without
/// indexing or walking the contents of registered, uninspected files.
pub fn live_stats(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<Value> {
    let current = coverage(conn, None)?;
    let reviews = live_reviews(conn, scope)?;
    Ok(json!({
        "files": current["files"], "present": current["present"], "indexed": current["indexed"],
        "unindexed": current["unindexed"].as_i64().unwrap_or_default()
            + current["stale"].as_i64().unwrap_or_default(),
        "missing": current["missing"], "stale": current["stale"],
        "unavailable": current["unavailable"], "archived_excluded": current["archived_excluded"],
        "relocated_excluded": current["relocated_excluded"],
        "complete": current["complete"], "fully_read": reviews.fully_read,
        "reviewed_no_finding": reviews.reviewed, "stale_reviews": reviews.stale,
        "review_scope": scope_json(scope),
    }))
}

#[derive(Default)]
struct ReviewCounts {
    fully_read: i64,
    reviewed: i64,
    stale: i64,
}

fn live_reviews(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<ReviewCounts> {
    let mut counts = ReviewCounts::default();
    if !inventory_present(conn)? || (scope.is_some() && !exists(conn, "inventory_scoped_reviews")?)
    {
        return Ok(counts);
    }
    let identity = if has_inventory_column(conn, "file_identity")? {
        "i.file_identity"
    } else {
        "NULL::VARCHAR"
    };
    let relocated = if has_inventory_column(conn, "relocated_to")? {
        "i.relocated_to"
    } else {
        "NULL::BIGINT"
    };
    let (receipts, source, group, keys) = if let Some(scope) = scope {
        (
            "to_json(list(r.sha256))::VARCHAR,
             coalesce(to_json(list(r.sha256) FILTER (WHERE r.review_note IS NOT NULL))::VARCHAR,'[]')",
            "FROM inventory_files i JOIN inventory_scoped_reviews r ON r.inventory_id=i.id
             WHERE r.session=? AND r.objective_sha256=?",
            "GROUP BY ALL",
            vec![scope.session, scope.objective_sha256],
        )
    } else {
        (
            "json_array(i.inspected_sha256)::VARCHAR, '[]'",
            "FROM inventory_files i WHERE i.inspected_complete AND i.inspected_sha256 IS NOT NULL",
            "",
            Vec::new(),
        )
    };
    let mut statement = conn.prepare(&format!(
        "SELECT i.path, i.byte_size, i.modified_ns, {identity}, i.inspected_sha256, {receipts}
         {source} AND {relocated} IS NULL {group}",
    ))?;
    let mut rows = statement.query(duckdb::params_from_iter(keys))?;
    while let Some(row) = rows.next()? {
        let path = PathBuf::from(row.get::<_, String>(0)?);
        let inspected: Vec<String> = serde_json::from_str(&row.get::<_, String>(5)?)?;
        let reviewed: Vec<String> = serde_json::from_str(&row.get::<_, String>(6)?)?;
        let digest =
            current_inspection_digest(&path, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?);
        let currently_reviewed = digest
            .as_ref()
            .is_some_and(|digest| reviewed.contains(digest));
        counts.fully_read += i64::from(digest.is_some_and(|digest| inspected.contains(&digest)));
        counts.reviewed += i64::from(currently_reviewed);
        counts.stale += i64::from(!currently_reviewed && !reviewed.is_empty());
    }
    Ok(counts)
}

fn current_inspection_digest(
    path: &Path,
    bytes: i64,
    mtime: Option<i64>,
    stored_identity: Option<String>,
    observed_sha256: Option<String>,
) -> Option<String> {
    let metadata = original_metadata(path).ok()??;
    if metadata.len() > SMALL_SOURCE_BYTES as u64 || path.canonicalize().ok()?.as_path() != path {
        return None;
    }
    let identity = metadata_identity(&metadata);
    if let Some(sha256) = observed_sha256
        && identity.is_some()
        && identity == stored_identity
        && metadata_matches(&metadata, &identity, Some(bytes), mtime, stored_identity)
    {
        return Some(sha256);
    }
    let inspection = read_inline_file(path.to_owned()).ok()?;
    inspection.body.and(inspection.sha256)
}

fn inventory_stats(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<Value> {
    let (mut files, mut present, mut fully_read, mut reviewed) = (0, 0, 0, 0);
    let mut tally = FileCounts::default();
    if let Some(rows) = inventory_rows(conn, scope)? {
        let mut statement = conn.prepare(&format!(
            "{rows}
             SELECT count(*), count(*) FILTER (WHERE present AND fully_read),
                    count(*) FILTER (WHERE present AND review_note IS NOT NULL),
                    present, requested_options, indexed_options, matches_revision, archived,
                    relocated_to IS NOT NULL, selection_covered
             FROM inventory GROUP BY present, requested_options, indexed_options, matches_revision,
                                     archived, (relocated_to IS NOT NULL), selection_covered",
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
                    row.get(8)?,
                    row.get(9)?,
                )?,
                count,
            );
        }
    }
    Ok(json!({
        "files": files - tally.relocated, "present": present, "indexed": tally.indexed,
        "unindexed": tally.unindexed + tally.stale, "missing": tally.missing,
        "stale": tally.stale, "archived_excluded": tally.archived,
        "relocated_excluded": tally.relocated,
        "fully_read": fully_read, "reviewed_no_finding": reviewed, "review_scope": scope_json(scope),
    }))
}

pub fn search(
    conn: &Connection,
    limit: usize,
    offset: usize,
    text: Option<&str>,
    scope: Option<&ReviewScope<'_>>,
) -> Result<Value> {
    ensure!((1..=200).contains(&limit), "limit must be 1–200");
    ensure!(offset < 1_000_000, "offset must be below 1000000");
    let text = text.filter(|value| !value.is_empty());
    ensure!(
        text.is_none_or(|value| value.len() <= 1024),
        "Inventory search text must not exceed 1024 bytes"
    );
    let mut entries = Vec::new();
    if let Some(rows) = inventory_rows(conn, scope)? {
        let mut statement = conn.prepare(&format!(
            "{rows} SELECT id, path, byte_size, present, source_id, sha256, fully_read,
                            review_note, requested_options, indexed_options, matches_revision, archived,
                            relocated_to, relocated_to_path, historical_review_note, selection_covered
             FROM inventory WHERE CAST(? AS VARCHAR) IS NULL OR contains(lower(path),lower(?))
             ORDER BY id LIMIT ? OFFSET ?",
        ))?;
        let mut rows = statement.query(params![
            scope.map(|scope| scope.session),
            scope.map(|scope| scope.objective_sha256),
            text,
            text,
            i64::try_from(limit + 1)?,
            i64::try_from(offset)?,
        ])?;
        while let Some(row) = rows.next()? {
            let present = row.get(3)?;
            let relocated_to: Option<i64> = row.get(12)?;
            let status = recorded_status(
                present,
                &row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?.as_deref(),
                row.get(10)?,
                row.get(11)?,
                relocated_to.is_some(),
                row.get(15)?,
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
                relocated_to,
                relocated_to_path: row.get(13)?,
                historical_review_note: row.get(14)?,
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
    relocated_to: Option<i64>,
    relocated_to_path: Option<String>,
    historical_review_note: Option<String>,
}

fn matching_options(stored: &str, requested: &str, selection_covered: bool) -> Result<bool> {
    if stored == requested {
        return Ok(true);
    }
    let options = serde_json::from_str(requested)?;
    Ok(ingest::source_options_match(stored, &options)?
        || (selection_covered && ingest::source_parsing_matches(stored, &options)?))
}

#[derive(Clone, Copy, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileStatus {
    Indexed,
    Archived,
    Relocated,
    Stale,
    Unindexed,
    Missing,
    Unavailable,
}

#[derive(Default)]
struct FileCounts {
    indexed: i64,
    archived: i64,
    relocated: i64,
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
            FileStatus::Relocated => &mut self.relocated,
            FileStatus::Stale => &mut self.stale,
            FileStatus::Unindexed => &mut self.unindexed,
            FileStatus::Missing => &mut self.missing,
            FileStatus::Unavailable => &mut self.unavailable,
        };
        *field += count;
    }
}

pub(crate) fn recorded_status(
    present: bool,
    requested: &str,
    indexed: Option<&str>,
    matches_revision: bool,
    archived: bool,
    relocated: bool,
    selection_covered: bool,
) -> Result<FileStatus> {
    Ok(match indexed {
        _ if relocated => FileStatus::Relocated,
        Some(stored)
            if !present && archived && matching_options(stored, requested, selection_covered)? =>
        {
            FileStatus::Archived
        }
        _ if !present => FileStatus::Missing,
        None => FileStatus::Unindexed,
        Some(stored)
            if matches_revision && matching_options(stored, requested, selection_covered)? =>
        {
            if archived {
                FileStatus::Archived
            } else {
                FileStatus::Indexed
            }
        }
        Some(_) => FileStatus::Stale,
    })
}

pub(crate) const LATEST_SOURCE_BY_PATH: &str = "
SELECT * FROM sources
QUALIFY row_number() OVER (PARTITION BY path ORDER BY coalesce(location_order, id) DESC) = 1
";

fn latest_indexed_by_path() -> String {
    format!("SELECT * FROM ({LATEST_SOURCE_BY_PATH}) WHERE active OR archived")
}

fn selection_covered_sql(conn: &Connection) -> Result<&'static str> {
    if !exists(conn, "source_import_scopes")? {
        return Ok("coalesce(s.filtered=0,FALSE)");
    }
    Ok("(coalesce(s.filtered=0,FALSE) OR EXISTS (
        SELECT 1 FROM source_import_scopes scope JOIN source_revisions rev
            ON rev.source_id=scope.source_id AND rev.batch_id=scope.revision_batch
        WHERE scope.source_id=s.id AND rev.sha256=s.sha256 AND rev.byte_size=s.byte_size
          AND json_extract_string(scope.selector,'$.contains') IS NOT DISTINCT FROM json_extract_string(i.options,'$.contains')
          AND json_extract_string(scope.selector,'$.regex') IS NOT DISTINCT FROM json_extract_string(i.options,'$.regex')
          AND json_extract_string(scope.selector,'$.since') IS NOT DISTINCT FROM json_extract_string(i.options,'$.since')
          AND json_extract_string(scope.selector,'$.until') IS NOT DISTINCT FROM json_extract_string(i.options,'$.until')
    ))")
}

/// File-level coverage for active originals, or one explicitly selected index.
/// Identical-size metadata drift on a known file can be authenticated through
/// the same reference reader used by text queries.
pub fn coverage(conn: &Connection, source_id: Option<i64>) -> Result<Value> {
    let explicit = source_id.is_some();
    let (selection, join) = if explicit {
        ("SELECT * FROM sources WHERE id = ?".to_owned(), "LEFT JOIN")
    } else {
        (latest_indexed_by_path(), "FULL OUTER JOIN")
    };
    let registered = if inventory_present(conn)? {
        let identity = if has_inventory_column(conn, "file_identity")? {
            "file_identity"
        } else {
            "NULL::VARCHAR"
        };
        let relocated = if has_inventory_column(conn, "relocated_to")? {
            "relocated_to"
        } else {
            "NULL::BIGINT"
        };
        format!(
            "SELECT path, options, inspected_sha256, byte_size, modified_ns, present,
                    {identity} AS file_identity, {relocated} AS relocated_to FROM inventory_files"
        )
    } else {
        "SELECT NULL::VARCHAR AS path, NULL::VARCHAR AS options,
                NULL::VARCHAR AS inspected_sha256, NULL::BIGINT AS byte_size,
                NULL::BIGINT AS modified_ns, FALSE AS present,
                NULL::VARCHAR AS file_identity, NULL::BIGINT AS relocated_to WHERE FALSE"
            .to_owned()
    };
    let selection_covered = selection_covered_sql(conn)?;
    let mut statement = conn.prepare(&format!(
        "WITH selected AS ({selection}), registered AS ({registered})
         SELECT coalesce(s.path,i.path), s.id, s.byte_size, s.modified_unix_ns,
                s.file_identity, s.sha256, s.options, coalesce(s.active,FALSE),
                coalesce(s.archived,FALSE), i.options, i.inspected_sha256, i.byte_size,
                i.modified_ns, i.file_identity, coalesce(i.present,FALSE), i.relocated_to,
                coalesce(s.compressed,FALSE), {selection_covered}
         FROM selected s {join} registered i ON i.path=s.path",
    ))?;
    let mut rows = statement.query(duckdb::params_from_iter(source_id))?;
    let mut files = 0;
    let mut present = 0;
    let mut tally = FileCounts::default();
    let mut historical = false;
    let mut archived = false;
    let mut original_status = None;
    let mut stale_or_unavailable_current_indexes = 0;
    while let Some(row) = rows.next()? {
        let source_active: bool = row.get(7)?;
        if !explicit && !source_active && row.get::<_, Option<i64>>(15)?.is_some() {
            tally.add(FileStatus::Relocated, 1);
            continue;
        }
        files += 1;
        let source_archived: bool = row.get(8)?;
        historical |= explicit && !source_active;
        archived |= explicit && source_archived;
        let path: String = row.get(0)?;
        let indexed: Option<i64> = row.get(1)?;
        let (status, is_present) = if indexed.is_none() {
            if row.get::<_, bool>(14)? {
                (FileStatus::Unindexed, true)
            } else {
                (FileStatus::Missing, false)
            }
        } else {
            let requested: Option<String> = row.get(9)?;
            let matches_options = explicit
                || match requested {
                    Some(requested) => {
                        matching_options(&row.get::<_, String>(6)?, &requested, row.get(17)?)?
                    }
                    None => true,
                };
            let intentionally_archived = !explicit && source_archived && matches_options;
            match original_metadata(Path::new(&path)) {
                Ok(Some(meta)) => {
                    let identity = metadata_identity(&meta);
                    let stored_size: Option<i64> = row.get(2)?;
                    let stored_mtime: Option<i64> = row.get(3)?;
                    let stored_identity: Option<String> = row.get(4)?;
                    let stored_sha: Option<String> = row.get(5)?;
                    let observed_sha: Option<String> = row.get(10)?;
                    let known_hash_mismatch = observed_sha.is_some()
                        && metadata_matches(
                            &meta,
                            &identity,
                            row.get(11)?,
                            row.get(12)?,
                            row.get(13)?,
                        )
                        && observed_sha != stored_sha;
                    let original_matches = if !matches_options || known_hash_mismatch {
                        false
                    } else if metadata_matches(
                        &meta,
                        &identity,
                        stored_size,
                        stored_mtime,
                        stored_identity.clone(),
                    ) {
                        true
                    } else if let (Some(size), Some(expected_id), Some(sha256)) = (
                        stored_size,
                        stored_identity.as_deref(),
                        stored_sha.as_deref(),
                    ) && source_active
                        && !source_archived
                        && i64::try_from(meta.len()).ok() == Some(size)
                        && ingest::same_native_file(
                            identity
                                .or_else(|| {
                                    File::open(&path)
                                        .ok()
                                        .and_then(|file| file_identity(&file).ok().flatten())
                                })
                                .as_deref(),
                            Some(expected_id),
                        )
                    {
                        verify_drifted_original(
                            conn,
                            &path,
                            size,
                            stored_mtime,
                            row.get(16)?,
                            sha256,
                            expected_id,
                        )?
                    } else {
                        false
                    };
                    let status = if !original_matches {
                        FileStatus::Stale
                    } else if intentionally_archived {
                        FileStatus::Archived
                    } else {
                        FileStatus::Indexed
                    };
                    (status, true)
                }
                Ok(None) | Err(_) if intentionally_archived => (FileStatus::Archived, false),
                Ok(None) => (FileStatus::Missing, false),
                Err(_) => (FileStatus::Unavailable, false),
            }
        };
        if indexed.is_some()
            && source_active
            && !source_archived
            && matches!(
                status,
                FileStatus::Stale | FileStatus::Missing | FileStatus::Unavailable
            )
        {
            stale_or_unavailable_current_indexes += 1;
        }
        if explicit {
            original_status = Some(status);
        }
        present += i64::from(is_present);
        tally.add(status, 1);
    }
    if let Some(source_id) = source_id {
        ensure!(files == 1, "Unknown source {source_id}");
    }
    let complete =
        historical || tally.missing + tally.stale + tally.unindexed + tally.unavailable == 0;
    Ok(json!({
        "scope": if explicit { "source" } else { "inventory" },
        "source_id": source_id, "files": files, "present": present, "indexed": tally.indexed,
        "missing": tally.missing, "unavailable": tally.unavailable,
        "stale": tally.stale, "unindexed": tally.unindexed, "archived_excluded": tally.archived,
        "relocated_excluded": tally.relocated,
        "historical": historical, "archived": archived, "original_status": original_status,
        "stale_or_unavailable_current_indexes": stale_or_unavailable_current_indexes,
        "complete": complete,
    }))
}

fn verify_drifted_original(
    conn: &Connection,
    path: &str,
    size: i64,
    mtime: Option<i64>,
    compressed: bool,
    sha256: &str,
    identity: &str,
) -> Result<bool> {
    // No payload is needed for coverage. The reference reader still checks
    // the source SHA on metadata drift, or reuses its checked descriptor.
    Ok(conn.query_row(
        "SELECT lia_reference_preview(
            ?, ?, ?, ?, 0::BIGINT, 0::BIGINT, 1::BIGINT, ?, ?, 1::BIGINT
        ) IS NOT NULL",
        params![path, size, compressed, mtime.unwrap_or(0), sha256, identity],
        |row| row.get(0),
    )?)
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

pub(crate) fn inventory_rows(
    conn: &Connection,
    scope: Option<&ReviewScope<'_>>,
) -> Result<Option<String>> {
    if !inventory_present(conn)? {
        return Ok(None);
    }
    let identity_match = if has_inventory_column(conn, "file_identity")? {
        "AND (i.file_identity IS NULL OR s.file_identity IS NULL OR i.file_identity=s.file_identity)"
    } else {
        ""
    };
    let (relocated, destination, join_destination) = if has_inventory_column(conn, "relocated_to")?
    {
        (
            "i.relocated_to",
            "destination.path",
            "LEFT JOIN inventory_files destination ON destination.id=i.relocated_to",
        )
    } else {
        ("NULL::BIGINT", "NULL::VARCHAR", "")
    };
    let matches_revision = format!(
        "i.present AND s.id IS NOT NULL AND s.byte_size=i.byte_size
         AND s.modified_unix_ns IS NOT DISTINCT FROM i.modified_ns
         AND (i.inspected_sha256 IS NULL OR i.inspected_sha256=s.sha256)
         {identity_match}"
    );
    let sha256 =
        format!("coalesce(i.inspected_sha256, CASE WHEN {matches_revision} THEN s.sha256 END)");
    let (join_review, fully_read, note, historical_note) = match scope {
        Some(_) if exists(conn, "inventory_scoped_reviews")? => (
            format!(
                "LEFT JOIN inventory_scoped_reviews r
                 ON (i.present OR {relocated} IS NOT NULL) AND r.inventory_id=i.id AND r.sha256={sha256}
                    AND r.session=k.session AND r.objective_sha256=k.objective"
            ),
            "i.present AND r.inventory_id IS NOT NULL",
            "CASE WHEN i.present THEN r.review_note END",
            "CASE WHEN NOT i.present THEN r.review_note END",
        ),
        Some(_) => (String::new(), "FALSE", "NULL::VARCHAR", "NULL::VARCHAR"),
        None => (
            String::new(),
            "i.present AND i.inspected_complete",
            "NULL::VARCHAR",
            "NULL::VARCHAR",
        ),
    };
    let selection_covered = selection_covered_sql(conn)?;
    let latest_indexed = latest_indexed_by_path();
    Ok(Some(format!(
        "WITH review_key AS (SELECT CAST(? AS VARCHAR) AS session, CAST(? AS VARCHAR) AS objective),
         latest_indexed AS ({latest_indexed}),
         inventory AS (
             SELECT i.id, i.path, i.byte_size, i.present, s.id AS source_id,
                    {sha256} AS sha256, {fully_read} AS fully_read, {note} AS review_note,
                    i.options AS requested_options, s.options AS indexed_options,
                    ({matches_revision}) AS matches_revision, coalesce(s.archived,FALSE) AS archived,
                    {relocated} AS relocated_to, {destination} AS relocated_to_path,
                    {historical_note} AS historical_review_note, {selection_covered} AS selection_covered,
                    i.inspected_sha256 IS NOT NULL AS inspected_digest
             FROM inventory_files i LEFT JOIN latest_indexed s ON i.path=s.path
             {join_destination}
             CROSS JOIN review_key k
             {join_review}
         )",
    )))
}

pub(crate) fn file_entry(conn: &Connection, id: i64) -> Result<(PathBuf, String)> {
    ensure!(id > 0, "inventory ID must be positive");
    let relocation = if has_inventory_column(conn, "relocated_to")? {
        "relocated_to"
    } else {
        "NULL::BIGINT"
    };
    let (path, options, relocated): (String, String, Option<i64>) = conn
        .query_row(
            &format!("SELECT path, options, {relocation} FROM inventory_files WHERE id = ?"),
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .context("Unknown inventory source")?;
    if let Some(destination) = relocated {
        anyhow::bail!("Inventory source {id} was relocated; use inventory source {destination}");
    }
    let path = PathBuf::from(path);
    ensure!(
        path.canonicalize()? == path && fs::symlink_metadata(&path)?.is_file(),
        "Registered source no longer resolves to the original regular path"
    );
    Ok((path, options))
}

#[cfg(test)]
pub fn index(conn: &Connection, id: i64, cancelled: &AtomicBool) -> Result<Value> {
    index_with_options(conn, id, None, false, cancelled)
}

pub(crate) fn index_with_options(
    conn: &Connection,
    id: i64,
    requested: Option<ImportOptions>,
    replace_scope: bool,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let (path, stored) = file_entry(conn, id)?;
    let change_scope = requested.is_some();
    let mut options = if let Some(requested) = requested {
        requested
    } else {
        serde_json::from_str(&stored)?
    };
    // This command selects the registered path explicitly, even if the file
    // was renamed after discovery. Only record options apply to indexing.
    options.filename_contains = None;
    options.replace_scope = replace_scope;
    let (summary, indexed) = ingest::import_inventory_entry(
        &mut conn.try_clone()?,
        id,
        &path,
        &options,
        change_scope,
        cancelled,
    )?;
    let mut result = serde_json::to_value(summary)?;
    result["inventory_id"] = json!(id);
    result["source_id"] = json!(indexed.source_id);
    result["active"] = json!(indexed.active);
    result["source_records"] = json!(indexed.records);
    result["unindexed_records"] = json!(indexed.filtered);
    result["options"] = serde_json::to_value(options)?;
    Ok(result)
}

/// Paths are already resolved by the file sink. Input directories additionally protect
/// external report destinations while case-local writes still use exact originals.
pub(crate) fn protected_path(
    conn: &Connection,
    absolute: &Path,
    include_roots: bool,
) -> Result<bool> {
    let path = absolute.to_str().context("Destination path is not UTF-8")?;
    let original: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM inventory_files WHERE path=?1 UNION ALL
                       SELECT 1 FROM sources WHERE path=?1)",
        [path],
        |row| row.get(0),
    )?;
    if original || !include_roots || !exists(conn, "inventory_roots")? {
        return Ok(original);
    }
    let separator = MAIN_SEPARATOR.to_string();
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM inventory_roots WHERE path=?1 OR
            (directory AND starts_with(?1, CASE WHEN ends_with(path,?2) THEN path ELSE path || ?2 END)))",
        params![path, separator], |row| row.get(0),
    )?)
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
           present=TRUE, relocated_to=NULL WHERE path=?1",
        params![path, bytes, mtime, sha256, file_identity],
    )?;
    Ok(())
}

/// Transfer a definitively relocated path without attaching its reviews to a
/// different, already registered destination.
pub(crate) fn move_observed_path(conn: &Connection, old_path: &str, new_path: &str) -> Result<()> {
    if old_path == new_path {
        return Ok(());
    }
    conn.execute(
        "UPDATE inventory_files SET path=?2, relocated_to=NULL WHERE path=?1
         AND NOT EXISTS (SELECT 1 FROM inventory_files WHERE path=?2)",
        params![old_path, new_path],
    )?;
    conn.execute(
        "UPDATE inventory_files SET present=FALSE,
            relocated_to=(SELECT id FROM inventory_files WHERE path=?2)
         WHERE path=?1",
        params![old_path, new_path],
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
    read_inline_file(path)
}

fn read_inline_file(path: PathBuf) -> Result<SmallInspection> {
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
        crate::reference::register(&conn)?;
        init(&conn)?;
        Ok(conn)
    }

    #[test]
    fn refresh_skips_known_missing_inputs_and_continues_with_available_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let gone = dir.path().join("rotated.log");
        let missing_dir = dir.path().join("previous");
        let descendant = missing_dir.join("events.log");
        let available = dir.path().join("available.log");
        fs::create_dir(&missing_dir)?;
        fs::write(&gone, "old single file\n")?;
        fs::write(&descendant, "old nested file\n")?;
        fs::write(&available, "current file\n")?;
        let canonical_gone = gone.canonicalize()?;
        let canonical_dir = missing_dir.canonicalize()?;
        let conn = database()?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        refresh(
            &conn,
            &[gone.clone(), missing_dir.clone()],
            &options,
            &cancelled,
        )?;

        fs::remove_file(&gone)?;
        fs::remove_file(&descendant)?;
        fs::remove_dir(&missing_dir)?;
        let result = refresh(
            &conn,
            &[gone.clone(), available, missing_dir, gone.clone()],
            &options,
            &cancelled,
        )?;
        assert_eq!(result["seen"], 1);
        assert_eq!(result["newly_missing"], 2);
        assert_eq!(result["present"], 1);
        assert_eq!(result["missing"], 2);
        assert_eq!(
            result["skipped_inputs"],
            json!([
                {"path": canonical_gone, "reason": "known_missing_input"},
                {"path": canonical_dir, "reason": "known_missing_input"}
            ])
        );
        let again = refresh(&conn, std::slice::from_ref(&gone), &options, &cancelled)?;
        assert_eq!(again["seen"], 0);
        assert_eq!(again["newly_missing"], 0);
        assert_eq!(again["skipped_inputs"].as_array().unwrap().len(), 1);
        assert!(
            ingest::import_with_cancel(&mut conn.try_clone()?, &[gone], &options, &cancelled)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn refresh_rejects_unknown_missing_path_before_inventory_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let old_folder = dir.path().join("known-folder");
        let old_file = old_folder.join("old.log");
        let available = dir.path().join("available.log");
        fs::create_dir(&old_folder)?;
        fs::write(&old_file, "prior source\n")?;
        fs::write(&available, "new source\n")?;
        let conn = database()?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        refresh(&conn, &[old_file], &options, &cancelled)?;
        // A filename prefix alone does not identify a registered subtree.
        let unknown = dir.path().join("known");
        let error =
            refresh(&conn, &[available, unknown.clone()], &options, &cancelled).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(unknown.to_string_lossy().as_ref())
        );
        assert_eq!(stats(&conn)?["files"], 1);
        Ok(())
    }

    #[test]
    fn refresh_recognizes_an_original_previously_registered_by_import() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("imported.log");
        fs::write(&path, "previous event\n")?;
        let conn = database()?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        ingest::import_with_cancel(
            &mut conn.try_clone()?,
            std::slice::from_ref(&path),
            &options,
            &cancelled,
        )?;
        fs::remove_file(&path)?;
        let result = refresh(&conn, &[path], &options, &cancelled)?;
        assert_eq!(result["seen"], 0);
        assert_eq!(result["skipped_inputs"].as_array().unwrap().len(), 1);
        assert_eq!(coverage(&conn, None)?["missing"], 1);
        assert_eq!(
            coverage(&conn, None)?["stale_or_unavailable_current_indexes"],
            1
        );
        Ok(())
    }

    #[test]
    fn searches_literal_paths_before_paginating_large_inventories() -> Result<()> {
        let conn = database()?;
        conn.execute_batch(
            "INSERT INTO inventory_files(path,byte_size,options)
             SELECT '/logs/ordinary-' || i || '.log', 0, '{}' FROM range(20000) t(i);
             INSERT INTO inventory_files(path,byte_size,options) VALUES
               ('/logs/Example_%_Marker.log',0,'{}'),
               ('/logs/other/example_%_marker.LOG',0,'{}'),
               ('/logs/other/example_abc_marker.LOG',0,'{}');",
        )?;
        let first = search(&conn, 1, 0, Some("ExAmPlE_%_MaRkEr"), None)?;
        assert_eq!(first["items"][0]["inventory_id"], 20001);
        assert_eq!(first["next_offset"], 1);
        let second = search(&conn, 1, 1, Some("ExAmPlE_%_MaRkEr"), None)?;
        assert_eq!(second["items"][0]["inventory_id"], 20002);
        assert_eq!(second["truncated"], false);
        assert_eq!(search(&conn, 10, 0, Some("'%_"), None)?["items"], json!([]));
        Ok(())
    }

    #[test]
    fn relocated_inventory_retains_id_without_overwriting_a_registered_destination() -> Result<()> {
        let conn = database()?;
        conn.execute_batch(
            "INSERT INTO inventory_files(path,byte_size,options) VALUES
               ('/old.log',0,'{}'), ('/existing.log',0,'{}');",
        )?;
        move_observed_path(&conn, "/old.log", "/new.log")?;
        assert_eq!(
            search(&conn, 1, 0, Some("/new.log"), None)?["items"][0]["inventory_id"],
            1
        );
        move_observed_path(&conn, "/new.log", "/existing.log")?;
        let entries = search(&conn, 10, 0, None, None)?;
        assert_eq!(entries["items"][0]["path"], "/new.log");
        assert_eq!(entries["items"][0]["present"], false);
        assert_eq!(entries["items"][0]["status"], "relocated");
        assert_eq!(entries["items"][0]["relocated_to"], 2);
        assert_eq!(entries["items"][0]["relocated_to_path"], "/existing.log");
        assert_eq!(entries["items"][1]["path"], "/existing.log");
        assert_eq!(entries["items"][1]["present"], true);
        assert_eq!(entries["items"][1]["inventory_id"], 2);
        Ok(())
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn observed_destination_keeps_old_relocation_history_out_of_live_coverage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let old = dir.path().join("old.log");
        let new = dir.path().join("new.log");
        fs::write(&old, "original fixture event\n")?;
        let conn = database()?;
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions::default();
        let directory = [dir.path().to_owned()];
        refresh(&conn, &directory, &options, &cancelled)?;
        let scope = ReviewScope {
            session: "relocation",
            objective_sha256: &objective_sha256("Review fixture events"),
        };
        let inspection = inspect_scoped(&conn, 1, &scope)?;
        let sha256 = inspection["sha256"].as_str().unwrap();
        no_finding(&conn, 1, &scope, sha256, "No finding in original")?;
        ingest::import_with_cancel(
            &mut conn.try_clone()?,
            std::slice::from_ref(&old),
            &options,
            &cancelled,
        )?;
        fs::rename(&old, &new)?;
        refresh(&conn, &directory, &options, &cancelled)?;
        assert_eq!(stats(&conn)?["missing"], 1);
        let import = ingest::import_with_cancel(
            &mut conn.try_clone()?,
            std::slice::from_ref(&new),
            &options,
            &cancelled,
        )?;
        assert_eq!(import.relocated_sources, 1);
        assert_eq!(import.records, 0);

        let current = coverage(&conn, None)?;
        assert_eq!(current["complete"], true);
        assert_eq!(current["files"], 1);
        assert_eq!(current["indexed"], 1);
        assert_eq!(current["missing"], 0);
        assert_eq!(current["relocated_excluded"], 1);
        let historic = search(&conn, 10, 0, Some("old.log"), Some(&scope))?;
        assert_eq!(historic["items"][0]["inventory_id"], 1);
        assert_eq!(historic["items"][0]["status"], "relocated");
        assert_eq!(historic["items"][0]["relocated_to"], 2);
        assert_eq!(historic["items"][0]["review_note"], Value::Null);
        assert_eq!(
            historic["items"][0]["historical_review_note"],
            "No finding in original"
        );
        assert_eq!(live_stats(&conn, Some(&scope))?["stale_reviews"], 0);
        assert!(
            file_entry(&conn, 1)
                .unwrap_err()
                .to_string()
                .contains("use inventory source 2")
        );

        fs::write(&old, "different fixture event\n")?;
        refresh(&conn, &directory, &options, &cancelled)?;
        let revived = coverage(&conn, None)?;
        assert_eq!(revived["complete"], false);
        assert_eq!(revived["unindexed"], 1);
        assert_eq!(revived["relocated_excluded"], 0);
        let old_path = search(&conn, 10, 0, Some("old.log"), Some(&scope))?;
        assert_eq!(old_path["items"][0]["inventory_id"], 1);
        assert_eq!(old_path["items"][0]["status"], "unindexed");
        let history: i64 = conn.query_row(
            "SELECT count(*) FROM inventory_scoped_reviews WHERE inventory_id=1 AND sha256=?",
            [sha256],
            |row| row.get(0),
        )?;
        assert_eq!(history, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rotation_preserves_evidence_and_keeps_the_recreated_name_current() -> Result<()> {
        use std::io::Write;

        for (replacement_first, archived, appended) in [
            (false, false, false),
            (true, false, false),
            (true, false, true),
            (true, true, true),
        ] {
            let dir = tempfile::tempdir()?;
            let old = dir.path().join("app.log");
            let rotated = dir.path().join("app.log.1");
            fs::write(&old, "cached event\nuncached event\n")?;
            let original_identity = file_identity(&File::open(&old)?)?;
            let conn = database()?;
            let cancelled = AtomicBool::new(false);
            let options = ImportOptions::default();
            let directory = [dir.path().to_owned()];
            refresh(&conn, &directory, &options, &cancelled)?;
            index(&conn, 1, &cancelled)?;
            conn.execute_batch(
                "UPDATE records SET raw_message='cached event' WHERE id=1;
                 UPDATE sources SET cached_records=1 WHERE id=1;",
            )?;
            if archived {
                ingest::archive_source(&conn, 1)?;
            }
            fs::rename(&old, &rotated)?;
            if appended {
                fs::OpenOptions::new()
                    .append(true)
                    .open(&rotated)?
                    .write_all(b"last rotated event\n")?;
            }
            fs::write(&old, "replacement event\n")?;
            let replaced_identity = file_identity(&File::open(&old)?)?;
            let moved_identity = file_identity(&File::open(&rotated)?)?;
            if replaced_identity.is_none()
                || !ingest::same_native_file(
                    original_identity.as_deref(),
                    moved_identity.as_deref(),
                )
            {
                continue;
            }
            assert!(!ingest::same_native_file(
                original_identity.as_deref(),
                replaced_identity.as_deref(),
            ));

            refresh(&conn, &directory, &options, &cancelled)?;
            let replacement_options = ImportOptions {
                contains: Some("replacement".to_owned()),
                ..ImportOptions::default()
            };
            refresh(
                &conn,
                std::slice::from_ref(&old),
                &replacement_options,
                &cancelled,
            )?;
            let (moved, fresh) = if replacement_first {
                let fresh = index(&conn, 1, &cancelled)?;
                (index(&conn, 2, &cancelled)?, fresh)
            } else {
                (index(&conn, 2, &cancelled)?, index(&conn, 1, &cancelled)?)
            };
            assert_eq!(moved["relocated_sources"], 1);
            assert_eq!(moved["source_id"], 1);
            assert_eq!(moved["records"], i64::from(appended));
            assert_eq!(moved["appended_sources"], i64::from(appended));
            assert_eq!(moved["active"], !archived);
            assert_eq!(fresh["source_id"], 2);
            assert_eq!(fresh["records"], 1);
            assert_eq!(fresh["active"], true);

            let evidence = ingest::read_evidence_many(&conn, &[1, 2], &cancelled)?;
            assert_eq!(evidence[0].raw_message, "cached event");
            assert_eq!(evidence[1].raw_message, "uncached event");
            assert!(evidence[0].materialized && !evidence[1].materialized);
            for item in evidence {
                assert_eq!(item.source_id, 1);
                assert_eq!(item.path, rotated.canonicalize()?.to_string_lossy());
                assert_eq!(item.original_status, "verified");
            }

            let (registered_old, registered_scope) = file_entry(&conn, 1)?;
            let (registered_rotated, rotated_scope) = file_entry(&conn, 2)?;
            assert_eq!(registered_old, old.canonicalize()?);
            assert_eq!(registered_rotated, rotated.canonicalize()?);
            assert!(ingest::source_options_match(
                &registered_scope,
                &replacement_options
            )?);
            assert!(ingest::source_options_match(&rotated_scope, &options)?);
            let current = coverage(&conn, None)?;
            assert_eq!(current["complete"], true);
            assert_eq!(current["indexed"], if archived { 1 } else { 2 });
            assert_eq!(current["archived_excluded"], i64::from(archived));
        }
        Ok(())
    }

    #[test]
    fn reads_inventory_without_a_relocation_column_in_a_read_only_catalog() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("old.duckdb");
        let older = Connection::open(&db_path)?;
        ingest::init(&older)?;
        init(&older)?;
        older.execute_batch(
            "ALTER TABLE inventory_files DROP COLUMN relocated_to;
             INSERT INTO inventory_files(path,byte_size,options) VALUES ('/legacy.log',0,'{}');",
        )?;
        drop(older);

        let config = duckdb::Config::default().access_mode(duckdb::AccessMode::ReadOnly)?;
        let read = Connection::open_with_flags(&db_path, config)?;
        let rows = search(&read, 10, 0, None, None)?;
        assert_eq!(rows["items"][0]["status"], "unindexed");
        assert_eq!(rows["items"][0]["relocated_to"], Value::Null);
        assert_eq!(stats(&read)?["relocated_excluded"], 0);
        assert_eq!(live_stats(&read, None)?["unindexed"], 1);
        assert!(!has_inventory_column(&read, "relocated_to")?);
        drop(read);

        let writer = Connection::open(&db_path)?;
        init(&writer)?;
        assert!(has_inventory_column(&writer, "relocated_to")?);
        assert_eq!(
            search(&writer, 10, 0, None, None)?["items"][0]["inventory_id"],
            1
        );
        Ok(())
    }

    #[test]
    fn live_report_excludes_stale_no_finding_notes_without_reindexing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("a-indexed.log");
        let second = dir.path().join("b-unindexed.log");
        fs::write(&first, "first report event\n")?;
        fs::write(&second, "second report event\n")?;
        let conn = database()?;
        let cancelled = AtomicBool::new(false);
        let options = ImportOptions::default();
        refresh(&conn, &[dir.path().to_owned()], &options, &cancelled)?;
        ingest::import_with_cancel(
            &mut conn.try_clone()?,
            std::slice::from_ref(&first),
            &options,
            &cancelled,
        )?;
        let scope = ReviewScope {
            session: "review",
            objective_sha256: &objective_sha256("Review log events"),
        };
        for id in 1..=2 {
            let observed = inspect_scoped(&conn, id, &scope)?;
            no_finding(
                &conn,
                id,
                &scope,
                observed["sha256"].as_str().unwrap(),
                "No findings",
            )?;
        }
        fs::write(&first, "new longer indexed event\n")?;
        let counts = live_stats(&conn, Some(&scope))?;
        assert_eq!(counts["indexed"], 0);
        assert_eq!(counts["unindexed"], 2);
        assert_eq!(counts["stale"], 1);
        assert_eq!(counts["reviewed_no_finding"], 1);
        assert_eq!(counts["stale_reviews"], 1);
        assert_eq!(counts["fully_read"], 1);
        assert_eq!(scoped_stats(&conn, &scope)?["reviewed_no_finding"], 2);

        fs::write(&first, "first report event\n")?;
        let restored = live_stats(&conn, Some(&scope))?;
        assert_eq!(restored["reviewed_no_finding"], 2);
        assert_eq!(restored["stale_reviews"], 0);
        assert_eq!(live_stats(&conn, None)?["reviewed_no_finding"], 0);
        Ok(())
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
            objective_sha256: &objective_sha256("Review sign-ins"),
        };
        let second = ReviewScope {
            session: first.session,
            objective_sha256: &objective_sha256("Review file changes"),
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
            search(&conn, 10, 0, None, Some(&second))?["items"][0]["review_note"],
            "No relevant file changes"
        );
        assert_eq!(
            search(&conn, 10, 0, None, None)?["items"][0]["review_note"],
            Value::Null
        );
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
        assert_eq!(
            search(&conn, 10, 0, None, None)?["items"][0]["source_id"],
            Value::Null
        );
        assert_eq!(stats(&conn)?["unindexed"], 1);

        options.group_index = true;
        options.filename_contains = Some("events".into());
        refresh(&conn, input, &options, &cancelled)?;
        assert_eq!(
            search(&conn, 10, 0, None, None)?["items"][0]["source_id"],
            1
        );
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
        assert_eq!(
            search(&conn, 10, 0, None, None)?["items"][0]["status"],
            "archived"
        );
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
        assert_eq!(all["stale_or_unavailable_current_indexes"], 2);
        let missing = coverage(&conn, Some(missing_id))?;
        assert_eq!(missing["complete"], false);
        assert_eq!(missing["missing"], 1);
        assert_eq!(missing["stale_or_unavailable_current_indexes"], 1);
        let archive = coverage(&conn, Some(archived_id))?;
        assert_eq!(archive["complete"], true);
        assert_eq!(archive["archived"], true);
        assert_eq!(archive["archived_excluded"], 0);
        assert_eq!(archive["missing"], 1);
        assert_eq!(archive["stale_or_unavailable_current_indexes"], 0);
        refresh(&conn, input, &options, &cancelled)?;
        assert_eq!(stats(&conn)?["missing"], 1);
        assert_eq!(
            search(&conn, 10, 0, None, None)?["items"][2]["status"],
            "missing"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn coverage_authenticates_a_touch_but_rejects_a_same_size_rewrite() -> Result<()> {
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir()?;
        let touched = dir.path().join("a.log");
        let rewritten = dir.path().join("b.log");
        fs::write(&touched, "known text\n")?;
        fs::write(&rewritten, "known text\n")?;
        let conn = database()?;
        let options = ImportOptions::default();
        let cancelled = AtomicBool::new(false);
        refresh(&conn, &[dir.path().to_owned()], &options, &cancelled)?;
        ingest::import_with_cancel(
            &mut conn.try_clone()?,
            &[touched.clone(), rewritten.clone()],
            &options,
            &cancelled,
        )?;
        let prior_identity: Option<String> =
            conn.query_row("SELECT file_identity FROM sources WHERE id=1", [], |row| {
                row.get(0)
            })?;
        let file = File::open(&touched)?;
        file.set_times(
            fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1234567)),
        )?;
        if !ingest::same_native_file(prior_identity.as_deref(), file_identity(&file)?.as_deref()) {
            return Ok(());
        }
        fs::write(&rewritten, "other text\n")?;

        let covered = coverage(&conn, None)?;
        assert_eq!(covered["indexed"], 1);
        assert_eq!(covered["stale"], 1);
        assert_eq!(covered["stale_or_unavailable_current_indexes"], 1);
        assert_eq!(coverage(&conn, Some(1))?["complete"], true);
        assert_eq!(coverage(&conn, Some(2))?["complete"], false);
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
            objective_sha256: &objective_sha256("Review events"),
        };
        let old = inspect_scoped(&conn, 1, &scope)?;
        let sha256 = old["sha256"].as_str().unwrap();
        no_finding(&conn, 1, &scope, sha256, "No finding in first revision")?;
        ingest::import_with_cancel(&mut conn.try_clone()?, input, &options, &cancelled)?;
        assert_eq!(scoped_stats(&conn, &scope)?["reviewed_no_finding"], 1);
        fs::write(&path, "replacement revision\n")?;
        ingest::import_with_cancel(&mut conn.try_clone()?, input, &options, &cancelled)?;
        let listing = search(&conn, 10, 0, None, Some(&scope))?;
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
            objective_sha256: &objective_sha256("Review files"),
        };
        assert_eq!(stats(&conn)?["fully_read"], 1);
        assert_eq!(scoped_stats(&conn, &scope)?["fully_read"], 0);
        assert_eq!(
            search(&conn, 20, 0, None, Some(&scope))?["items"][0]["review_note"],
            Value::Null
        );
        init(&conn)?;
        assert_eq!(scoped_stats(&conn, &scope)?["reviewed_no_finding"], 0);
        assert_eq!(
            search(&conn, 20, 0, None, None)?["items"][0]["review_note"],
            Value::Null
        );
        Ok(())
    }
}
