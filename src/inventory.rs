use crate::{
    ingest::{self, ImportOptions},
    reference::modified_unix_ns,
};
use anyhow::{Context, Result, ensure};
use duckdb::{Connection, OptionalExt, params};
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const SMALL_SOURCE_BYTES: usize = 2 * 1024;

pub struct ReviewScope<'a> {
    pub session: &'a str,
    pub objective: &'a str,
}

impl ReviewScope<'_> {
    fn objective_sha256(&self) -> String {
        format!("{:x}", Sha256::digest(self.objective.as_bytes()))
    }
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
            inspected_complete BOOLEAN NOT NULL DEFAULT FALSE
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
        "CREATE TEMP TABLE inventory_observed (path VARCHAR, byte_size BIGINT, modified_ns BIGINT);",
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
                modified_unix_ns(&metadata)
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
                && fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == ErrorKind::NotFound)
            {
                remove.execute([id])?;
                missing += 1;
            }
        }
    }
    tx.execute(
        "UPDATE inventory_files i SET
            inspected_sha256 = CASE WHEN i.byte_size = o.byte_size AND i.modified_ns IS NOT DISTINCT FROM o.modified_ns
                                    THEN i.inspected_sha256 END,
            inspected_complete = i.inspected_complete AND i.byte_size = o.byte_size
                                 AND i.modified_ns IS NOT DISTINCT FROM o.modified_ns,
            byte_size = o.byte_size, modified_ns = o.modified_ns, options = ?, present = TRUE
         FROM inventory_observed o WHERE i.path = o.path",
        [&options_json],
    )?;
    tx.execute(
        "INSERT INTO inventory_files(path, byte_size, modified_ns, options)
         SELECT o.path, o.byte_size, o.modified_ns, ? FROM inventory_observed o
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
    let (mut files, mut present, mut indexed, mut fully_read, mut reviewed) = (0, 0, 0, 0, 0);
    if let Some(rows) = inventory_rows(conn, scope)? {
        let mut statement = conn.prepare(&format!(
            "{rows}
             SELECT count(*), count(*) FILTER (WHERE present),
                    count(*) FILTER (WHERE present AND fully_read),
                    count(*) FILTER (WHERE present AND review_note IS NOT NULL),
                    requested_options, indexed_options
             FROM inventory GROUP BY requested_options, indexed_options",
        ))?;
        let mut counts = statement.query(params![
            scope.map(|scope| scope.session),
            scope.map(ReviewScope::objective_sha256),
        ])?;
        while let Some(row) = counts.next()? {
            files += row.get::<_, i64>(0)?;
            let present_for_options: i64 = row.get(1)?;
            present += present_for_options;
            fully_read += row.get::<_, i64>(2)?;
            reviewed += row.get::<_, i64>(3)?;
            if let Some(stored) = row.get::<_, Option<String>>(5)? {
                let requested: String = row.get(4)?;
                if matching_options(&stored, &requested)? {
                    indexed += present_for_options;
                }
            }
        }
    }
    Ok(json!({
        "files": files, "present": present, "indexed": indexed, "unindexed": present - indexed,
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
                            review_note, requested_options, indexed_options
             FROM inventory ORDER BY id LIMIT ? OFFSET ?",
        ))?;
        let mut rows = statement.query(params![
            scope.map(|scope| scope.session),
            scope.map(ReviewScope::objective_sha256),
            i64::try_from(limit + 1)?,
            i64::try_from(offset)?,
        ])?;
        while let Some(row) = rows.next()? {
            let mut source_id = row.get(4)?;
            if let Some(stored) = row.get::<_, Option<String>>(9)? {
                let requested: String = row.get(8)?;
                if !matching_options(&stored, &requested)? {
                    source_id = None;
                }
            }
            entries.push(InventoryEntry {
                inventory_id: row.get(0)?,
                path: row.get(1)?,
                byte_size: row.get(2)?,
                present: row.get(3)?,
                source_id,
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
        |scope| json!({"session": scope.session, "objective_sha256": scope.objective_sha256()}),
    )
}

#[derive(serde::Serialize)]
struct InventoryEntry {
    inventory_id: i64,
    path: String,
    byte_size: i64,
    present: bool,
    source_id: Option<i64>,
    sha256: Option<String>,
    fully_read: bool,
    review_note: Option<String>,
}

fn matching_options(stored: &str, requested: &str) -> Result<bool> {
    Ok(stored == requested
        || ingest::source_options_match(stored, &serde_json::from_str(requested)?)?)
}

fn inventory_rows(conn: &Connection, scope: Option<&ReviewScope<'_>>) -> Result<Option<String>> {
    if !exists(conn, "inventory_files")? {
        return Ok(None);
    }
    let (join_review, fully_read, note) = match scope {
        Some(_) if exists(conn, "inventory_scoped_reviews")? => (
            "LEFT JOIN inventory_scoped_reviews r
               ON i.present AND r.inventory_id=i.id AND r.sha256=coalesce(i.inspected_sha256,s.sha256)
                  AND r.session=k.session AND r.objective_sha256=k.objective",
            "r.inventory_id IS NOT NULL",
            "r.review_note",
        ),
        Some(_) => ("", "FALSE", "NULL::VARCHAR"),
        None => ("", "i.present AND i.inspected_complete", "NULL::VARCHAR"),
    };
    Ok(Some(format!(
        "WITH review_key AS (SELECT CAST(? AS VARCHAR) AS session, CAST(? AS VARCHAR) AS objective),
         inventory AS (
             SELECT i.id, i.path, i.byte_size, i.present, s.id AS source_id,
                    coalesce(i.inspected_sha256,s.sha256) AS sha256, {fully_read} AS fully_read,
                    {note} AS review_note, i.options AS requested_options, s.options AS indexed_options
             FROM inventory_files i LEFT JOIN sources s
               ON i.present AND s.path=i.path AND s.active AND s.byte_size=i.byte_size
                  AND s.modified_unix_ns IS NOT DISTINCT FROM i.modified_ns
                  AND (i.inspected_sha256 IS NULL OR i.inspected_sha256=s.sha256)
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
    let meta = fs::symlink_metadata(&path)?;
    let (source_id, bytes, mtime, sha256, indexed_options, active) = conn.query_row(
        "SELECT id, byte_size, modified_unix_ns, sha256, options, active
         FROM sources WHERE path=? AND ((? IS NULL AND active) OR id=?)",
        params![
            path.to_str().context("Source path is not UTF-8")?,
            archived,
            archived
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, bool>(5)?,
            ))
        },
    )?;
    ensure!(
        ingest::source_options_match(&indexed_options, &options)?,
        "Indexed source options do not match the requested inventory scope"
    );
    if i64::try_from(meta.len())? == bytes && modified_unix_ns(&meta) == mtime {
        observe(conn, id, bytes, mtime, Some(&sha256), None)?;
    }
    let mut result = serde_json::to_value(result)?;
    result["inventory_id"] = json!(id);
    result["source_id"] = json!(source_id);
    result["active"] = json!(active);
    Ok(result)
}

fn observe(
    conn: &Connection,
    id: i64,
    bytes: i64,
    mtime: Option<i64>,
    sha256: Option<&str>,
    complete: Option<bool>,
) -> Result<()> {
    conn.execute(
        "UPDATE inventory_files SET
           inspected_complete=coalesce(?5, inspected_complete AND coalesce(inspected_sha256=?4,FALSE)),
           inspected_sha256=?4, byte_size=?2, modified_ns=?3, present=TRUE WHERE id=?1",
        params![id, bytes, mtime, sha256, complete],
    )?;
    Ok(())
}

struct SmallInspection {
    path: PathBuf,
    bytes: i64,
    mtime: Option<i64>,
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
    if before.len() > SMALL_SOURCE_BYTES as u64 {
        return Ok(SmallInspection {
            path,
            bytes,
            mtime,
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
            && modified_unix_ns(&after) == mtime,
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
    observe(
        &tx,
        id,
        observed.bytes,
        observed.mtime,
        observed.sha256.as_deref(),
        Some(complete),
    )?;
    if let (true, Some(scope), Some(sha256)) = (complete, scope, &observed.sha256) {
        tx.execute(
            "INSERT INTO inventory_scoped_reviews(inventory_id,sha256,session,objective_sha256)
             VALUES (?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![id, sha256, scope.session, scope.objective_sha256()],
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
    let objective = scope.objective_sha256();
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
        observe(
            conn,
            id,
            current.bytes,
            current.mtime,
            current.sha256.as_deref(),
            None,
        )?;
        anyhow::bail!(
            "Source changed since it was read; review the new content before recording this outcome"
        );
    }
    let tx = conn.unchecked_transaction()?;
    observe(&tx, id, current.bytes, current.mtime, Some(&sha256), None)?;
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
            objective: "Review sign-ins",
        };
        let second = ReviewScope {
            session: first.session,
            objective: "Review file changes",
        };
        let other_session = ReviewScope {
            session: "case two",
            objective: first.objective,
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
        assert_eq!(stats(&conn)?["unindexed"], 1);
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
            objective: "Review files",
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
