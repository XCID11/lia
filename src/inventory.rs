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
            review_note VARCHAR
         );",
    )?;
    Ok(())
}

fn exists(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*) > 0 FROM information_schema.tables
         WHERE table_catalog = current_database() AND table_schema = 'main'
           AND table_name = 'inventory_files'",
        [],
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
            review_note = CASE WHEN i.byte_size = o.byte_size AND i.modified_ns IS NOT DISTINCT FROM o.modified_ns
                               THEN i.review_note END,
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
    let empty = json!({"files":0,"present":0,"indexed":0,"unindexed":0,"fully_read":0,"reviewed_no_finding":0});
    if !exists(conn)? {
        return Ok(empty);
    }
    Ok(conn.query_row(
        "SELECT count(*), count(*) FILTER (WHERE i.present),
                count(*) FILTER (WHERE i.present AND s.id IS NOT NULL),
                count(*) FILTER (WHERE i.present AND s.id IS NULL),
                count(*) FILTER (WHERE i.present AND i.inspected_complete),
                count(*) FILTER (WHERE i.present AND i.review_note IS NOT NULL)
         FROM inventory_files i LEFT JOIN sources s
           ON s.path=i.path AND s.active AND s.byte_size=i.byte_size
              AND s.modified_unix_ns IS NOT DISTINCT FROM i.modified_ns",
        [],
        |row| {
            Ok(
                json!({"files":row.get::<_,i64>(0)?,"present":row.get::<_,i64>(1)?,
            "indexed":row.get::<_,i64>(2)?,"unindexed":row.get::<_,i64>(3)?,
            "fully_read":row.get::<_,i64>(4)?,"reviewed_no_finding":row.get::<_,i64>(5)?}),
            )
        },
    )?)
}

pub fn list(conn: &Connection, limit: usize, offset: usize) -> Result<Value> {
    ensure!((1..=200).contains(&limit), "limit must be 1–200");
    ensure!(offset < 1_000_000, "offset must be below 1000000");
    let mut rows = Vec::new();
    if exists(conn)? {
        let mut statement = conn.prepare(
            "SELECT i.id, i.path, i.byte_size, i.present, s.id, coalesce(s.sha256, i.inspected_sha256), i.review_note
             FROM inventory_files i LEFT JOIN sources s
               ON i.present AND s.path=i.path AND s.active AND s.byte_size=i.byte_size
                  AND s.modified_unix_ns IS NOT DISTINCT FROM i.modified_ns
             ORDER BY i.id LIMIT ? OFFSET ?",
        )?;
        rows = statement
            .query_map(
                params![i64::try_from(limit + 1)?, i64::try_from(offset)?],
                |row| {
                    Ok(
                        json!({"inventory_id":row.get::<_,i64>(0)?,"path":row.get::<_,String>(1)?,
                "byte_size":row.get::<_,i64>(2)?,"present":row.get::<_,bool>(3)?,
                "source_id":row.get::<_,Option<i64>>(4)?,"sha256":row.get::<_,Option<String>>(5)?,
                "review_note":row.get::<_,Option<String>>(6)?}),
                    )
                },
            )?
            .collect::<duckdb::Result<Vec<_>>>()?;
    }
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    Ok(json!({"items":rows,"truncated":truncated,"next_offset":truncated.then_some(offset+limit)}))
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
    let meta = fs::symlink_metadata(&path)?;
    let (source_id, bytes, mtime): (i64, i64, Option<i64>) = conn.query_row(
        "SELECT id, byte_size, modified_unix_ns FROM sources WHERE path=? AND active",
        [path.to_str().context("Source path is not UTF-8")?],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if i64::try_from(meta.len())? == bytes && modified_unix_ns(&meta) == mtime {
        observe(conn, id, bytes, mtime)?;
    }
    let mut result = serde_json::to_value(result)?;
    result["inventory_id"] = json!(id);
    result["source_id"] = json!(source_id);
    Ok(result)
}

fn observe(conn: &Connection, id: i64, bytes: i64, mtime: Option<i64>) -> Result<()> {
    conn.execute(
        "UPDATE inventory_files SET
           review_note=CASE WHEN byte_size=?2 AND modified_ns IS NOT DISTINCT FROM ?3 THEN review_note END,
           inspected_sha256=CASE WHEN byte_size=?2 AND modified_ns IS NOT DISTINCT FROM ?3 THEN inspected_sha256 END,
           inspected_complete=inspected_complete AND byte_size=?2 AND modified_ns IS NOT DISTINCT FROM ?3,
           byte_size=?2,modified_ns=?3,present=TRUE WHERE id=?1",
        params![id, bytes, mtime],
    )?;
    Ok(())
}

pub fn inspect_small(conn: &Connection, id: i64) -> Result<Value> {
    let (path, _) = file_entry(conn, id)?;
    let file = File::open(&path)?;
    let before = file.metadata()?;
    ensure!(before.is_file(), "Source is no longer a regular file");
    if before.len() > SMALL_SOURCE_BYTES as u64 {
        return Ok(
            json!({"inventory_id":id,"path":path,"byte_size":before.len(),"complete":false,
            "reason":"Source exceeds the inline inspection limit; select it for indexing."}),
        );
    }
    let mut raw = Vec::new();
    (&file)
        .take((SMALL_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    let after = file.metadata()?;
    let mtime = modified_unix_ns(&after);
    ensure!(
        raw.len() == before.len() as usize
            && before.len() == after.len()
            && modified_unix_ns(&before) == mtime,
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
    observe(conn, id, i64::try_from(before.len())?, mtime)?;
    conn.execute(
        "UPDATE inventory_files SET
           review_note=CASE WHEN inspected_sha256=?1 AND ?2 THEN review_note END,
           inspected_sha256=?1, inspected_complete=?2 WHERE id=?3",
        params![sha256, body.is_some(), id],
    )?;
    Ok(
        json!({"inventory_id":id,"path":path,"byte_size":before.len(),"sha256":sha256,
        "complete":body.is_some(),"text":body,
        "reason":body.is_none().then_some("Binary text or expanded content exceeds the inline limit; inspect or index separately.")}),
    )
}

pub fn no_finding(conn: &Connection, id: i64, note: &str) -> Result<Value> {
    ensure!(
        !note.trim().is_empty() && note.len() <= 1024,
        "Review note must contain 1–1024 bytes"
    );
    let prior: String = conn
        .query_row(
            "SELECT inspected_sha256 FROM inventory_files WHERE id=? AND inspected_complete",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .context("Inspect the complete small source before recording this outcome")?;
    let current = inspect_small(conn, id)?;
    ensure!(
        current["complete"] == true && current["sha256"].as_str() == Some(&prior),
        "Source changed since it was read; review the new content before recording this outcome"
    );
    conn.execute(
        "UPDATE inventory_files SET review_note=?2 WHERE id=?1",
        params![id, note],
    )?;
    Ok(json!({"inventory_id":id,"sha256":prior,"outcome":"reviewed_no_finding","note":note}))
}
