use std::{fmt, path::Path};

use anyhow::{Context, Result, ensure};
use duckdb::{Connection, OptionalExt, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    ingest,
    inventory::{self, LATEST_SOURCE_BY_PATH, ReviewScope},
};

const EMPTY_INVENTORY: &str = "WITH review_key AS (
    SELECT CAST(? AS VARCHAR) AS session, CAST(? AS VARCHAR) AS objective
), inventory AS (
    SELECT NULL::BIGINT AS id, NULL::VARCHAR AS path, NULL::BIGINT AS byte_size,
        NULL::BOOLEAN AS present, NULL::VARCHAR AS sha256,
        NULL::VARCHAR AS requested_options, NULL::VARCHAR AS indexed_options,
        FALSE AS matches_revision, FALSE AS archived, NULL::BIGINT AS relocated_to,
        NULL::VARCHAR AS relocated_to_path, NULL::VARCHAR AS review_note,
        NULL::VARCHAR AS historical_review_note, FALSE AS selection_covered, FALSE AS inspected_digest
    FROM review_key WHERE FALSE
)";
const IMPORT_SCOPE_PAGE_SIZE: usize = 20;

#[derive(Debug)]
pub(crate) enum FileNotFound {
    Inventory(i64),
    Source(i64),
}

impl fmt::Display for FileNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(id) => write!(f, "No file for inventory ID {id}."),
            Self::Source(id) => write!(f, "No file for source ID {id}."),
        }
    }
}

impl std::error::Error for FileNotFound {}

pub(crate) fn list(
    conn: &Connection,
    limit: usize,
    offset: usize,
    text: Option<&str>,
) -> Result<Value> {
    check_page(limit, offset)?;
    let text = text.filter(|text| !text.is_empty());
    ensure!(
        text.is_none_or(|text| text.len() <= 512),
        "File search text must not exceed 512 bytes"
    );
    let roots = inventory::roots_present(conn)?;
    let multiple_roots = roots
        && conn.query_row(
            "SELECT count(*) > 1 FROM (SELECT path FROM inventory_roots LIMIT 2)",
            [],
            |row| row.get(0),
        )?;
    let files = file_rows(
        conn,
        &Selection {
            text,
            ..Default::default()
        },
        roots,
        None,
        limit,
        offset,
    )?;
    let mut result = page(
        files.into_iter().map(|file| file.summary).collect(),
        limit,
        offset,
    );
    result["multiple_roots"] = json!(multiple_roots);
    Ok(result)
}

pub(crate) fn detail(
    conn: &Connection,
    inventory_id: Option<i64>,
    source_id: Option<i64>,
    limit: usize,
    offset: usize,
    scope_offset: usize,
    review: Option<&ReviewScope<'_>>,
) -> Result<Value> {
    check_page(limit, offset)?;
    let (path, absent) = match (inventory_id, source_id) {
        (Some(id), None) if id > 0 => (None, FileNotFound::Inventory(id)),
        (None, Some(id)) if id > 0 => {
            let path: String = conn
                .query_row("SELECT path FROM sources WHERE id=?", [id], |row| {
                    row.get(0)
                })
                .optional()?
                .ok_or(FileNotFound::Source(id))?;
            (Some(path), FileNotFound::Source(id))
        }
        _ => anyhow::bail!("Choose one positive inventory or source ID"),
    };
    let selection = Selection {
        inventory_id,
        path: path.as_deref(),
        ..Default::default()
    };
    let file = file_rows(
        conn,
        &selection,
        inventory::roots_present(conn)?,
        review,
        1,
        0,
    )?
    .into_iter()
    .next()
    .ok_or(absent)?;
    let scope_source = source_id.or(file.summary.source_id);
    let scopes = scope_source
        .map(|id| {
            ingest::source_import_scope_details(conn, id, IMPORT_SCOPE_PAGE_SIZE, scope_offset)
        })
        .transpose()?;
    let revisions = revisions(conn, &file.path, limit, offset)?;
    let options = file
        .requested_options
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
        .context("Reading stored file import options")?;
    let mut summary = serde_json::to_value(file.summary)?;
    summary["path"] = json!(file.path);
    summary["root_path"] = json!(file.root_path);
    summary["observed_present"] = json!(file.present);
    summary["relocated_to_path"] = json!(file.relocated_to_path);
    summary["review_note"] = json!(file.review_note);
    summary["historical_review_note"] = json!(file.historical_review_note);
    summary["requested_options"] = json!(options);
    Ok(json!({"file": summary, "revisions": revisions, "import_scopes": scopes}))
}

#[derive(Default)]
struct Selection<'a> {
    text: Option<&'a str>,
    inventory_id: Option<i64>,
    path: Option<&'a str>,
}

#[derive(Serialize)]
struct FileSummary {
    inventory_id: Option<i64>,
    source_id: Option<i64>,
    relative_path: String,
    root_label: Option<String>,
    byte_size: i64,
    status: Value,
    records: Option<i64>,
    sha256: Option<String>,
    sha256_basis: Option<&'static str>,
}

struct FileRow {
    summary: FileSummary,
    path: String,
    root_path: Option<String>,
    present: Option<bool>,
    relocated_to_path: Option<String>,
    review_note: Option<String>,
    historical_review_note: Option<String>,
    requested_options: Option<String>,
}

fn file_rows(
    conn: &Connection,
    selection: &Selection<'_>,
    roots: bool,
    review: Option<&ReviewScope<'_>>,
    limit: usize,
    offset: usize,
) -> Result<Vec<FileRow>> {
    let inventory = inventory::inventory_rows(conn, review)?;
    let inventory = inventory.as_deref().unwrap_or(EMPTY_INVENTORY);
    let separator = std::path::MAIN_SEPARATOR as u32;
    let roots = if roots {
        format!(
            "SELECT path, directory, count(*) OVER (PARTITION BY
               lower(list_last(string_split(rtrim(path, chr({separator})), chr({separator}))))) > 1
               AS shared_label FROM inventory_roots"
        )
    } else {
        "SELECT NULL::VARCHAR AS path, FALSE AS directory, FALSE AS shared_label WHERE FALSE"
            .to_owned()
    };
    let mut statement = conn.prepare(&format!(
        "{inventory}, last_source AS ({LATEST_SOURCE_BY_PATH}), roots AS ({roots}),
         selection AS (
             SELECT CAST(? AS VARCHAR) AS text, CAST(? AS BIGINT) AS inventory_id,
                    CAST(? AS VARCHAR) AS path
         ),
         file_page AS (
             SELECT coalesce(i.path,s.path) AS full_path, i.id AS inventory_id,
                    coalesce(i.byte_size,s.byte_size) AS bytes, i.present, i.sha256 AS observed_sha256,
                    i.requested_options, i.indexed_options, i.matches_revision, i.archived AS inventory_archived,
                    i.relocated_to, i.relocated_to_path, i.review_note, i.historical_review_note,
                    i.selection_covered, s.id AS source_id, s.sha256 AS indexed_sha256, s.records, s.active, s.archived,
                    i.inspected_digest
             FROM inventory i FULL OUTER JOIN last_source s ON i.path=s.path
             CROSS JOIN selection k
             WHERE (k.text IS NULL OR contains(lower(coalesce(i.path,s.path)),lower(k.text)))
               AND (k.inventory_id IS NULL OR i.id=k.inventory_id)
               AND (k.path IS NULL OR coalesce(i.path,s.path)=k.path)
             ORDER BY lower(full_path), full_path LIMIT ? OFFSET ?
         )
         SELECT file_page.*, root.path, root.directory, root.shared_label
         FROM file_page LEFT JOIN LATERAL (
             SELECT path, directory, shared_label FROM roots
             WHERE roots.path=file_page.full_path OR (
                 directory AND starts_with(file_page.full_path,
                 CASE WHEN ends_with(roots.path,chr({separator})) THEN roots.path
                      ELSE roots.path||chr({separator}) END)
             )
             ORDER BY length(roots.path) DESC, roots.path LIMIT 1
         ) root ON TRUE
         ORDER BY lower(full_path), full_path",
    ))?;
    let mut rows = statement.query(params![
        review.map(|scope| scope.session),
        review.map(|scope| scope.objective_sha256),
        selection.text,
        selection.inventory_id,
        selection.path,
        limit + 1,
        offset,
    ])?;
    let mut files = Vec::new();
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let present: Option<bool> = row.get(3)?;
        let requested_options: Option<String> = row.get(5)?;
        let status = if let Some(present) = present {
            json!(inventory::recorded_status(
                present,
                requested_options
                    .as_deref()
                    .context("Inventory row missing options")?,
                row.get::<_, Option<String>>(6)?.as_deref(),
                row.get(7)?,
                row.get(8)?,
                row.get::<_, Option<i64>>(9)?.is_some(),
                row.get(13)?,
            )?)
        } else if row.get::<_, bool>(18)? {
            json!("archived")
        } else if row.get::<_, bool>(17)? {
            json!("indexed")
        } else {
            json!("historical")
        };
        let (sha256, sha256_basis) = match row.get::<_, Option<String>>(4)? {
            Some(hash) => {
                let basis = if row.get::<_, bool>(19)? {
                    "observed"
                } else {
                    "indexed_revision"
                };
                (Some(hash), Some(basis))
            }
            None => {
                let indexed = row.get::<_, Option<String>>(15)?;
                let hash = if present.is_none() || status == "archived" {
                    indexed
                } else {
                    None
                };
                let basis = hash.as_ref().map(|_| "indexed_revision");
                (hash, basis)
            }
        };
        let root_path: Option<String> = row.get(20)?;
        let (relative_path, root_label) = relative_name(
            &path,
            root_path.as_deref(),
            row.get::<_, Option<bool>>(21)?.unwrap_or(false),
            row.get::<_, Option<bool>>(22)?.unwrap_or(false),
        );
        let indexed_records: Option<i64> = row.get(16)?;
        let records = if status == "indexed" || status == "archived" {
            indexed_records
        } else {
            None
        };
        files.push(FileRow {
            summary: FileSummary {
                inventory_id: row.get(1)?,
                source_id: row.get(14)?,
                relative_path,
                root_label,
                byte_size: row.get(2)?,
                status,
                records,
                sha256,
                sha256_basis,
            },
            path,
            root_path,
            present,
            relocated_to_path: row.get(10)?,
            review_note: row.get(11)?,
            historical_review_note: row.get(12)?,
            requested_options,
        });
    }
    Ok(files)
}

fn relative_name(
    path: &str,
    root: Option<&str>,
    is_directory: bool,
    shared_label: bool,
) -> (String, Option<String>) {
    let file = Path::new(path);
    let root_label = root.map(|root| {
        let name = if shared_label {
            root
        } else {
            Path::new(root)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(root)
        };
        name.to_owned()
    });
    let relative_path = root
        .filter(|_| is_directory)
        .and_then(|root| file.strip_prefix(root).ok())
        .filter(|relative| !relative.as_os_str().is_empty())
        .or_else(|| file.file_name().map(Path::new))
        .unwrap_or(file)
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/");
    (relative_path, root_label)
}

fn revisions(conn: &Connection, path: &str, limit: usize, offset: usize) -> Result<Value> {
    let mut statement = conn.prepare(
        "SELECT r.source_id, r.batch_id, r.sha256, r.byte_size, r.records,
                r.batch_id=s.batch_id, s.active AND NOT s.archived, s.archived
         FROM source_revisions r JOIN sources s ON r.source_id=s.id
         WHERE s.path=?
         ORDER BY r.batch_id DESC, r.source_id DESC LIMIT ? OFFSET ?",
    )?;
    let rows = statement
        .query_map(params![path, limit + 1, offset], |row| {
            Ok(json!({
                "source_id": row.get::<_, i64>(0)?,
                "batch_id": row.get::<_, i64>(1)?,
                "sha256": row.get::<_, String>(2)?,
                "byte_size": row.get::<_, i64>(3)?,
                "records": row.get::<_, i64>(4)?,
                "latest_for_source": row.get::<_, bool>(5)?,
                "active_source": row.get::<_, bool>(6)?,
                "archived_source": row.get::<_, bool>(7)?,
            }))
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    Ok(page(rows, limit, offset))
}

fn check_page(limit: usize, offset: usize) -> Result<()> {
    ensure!((1..=100).contains(&limit), "File page limit must be 1–100");
    ensure!(offset <= 1_000_000, "File page offset exceeds 1000000");
    Ok(())
}

fn page<T: Serialize>(mut items: Vec<T>, limit: usize, offset: usize) -> Value {
    let truncated = items.len() > limit;
    items.truncate(limit);
    json!({"items": items, "truncated": truncated, "next_offset": truncated.then_some(offset + limit)})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::ImportOptions;
    use std::{fs, sync::atomic::AtomicBool};

    #[test]
    fn files_merge_discovery_current_indexes_and_saved_revisions() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let primary = fixture.path().join("input");
        let secondary = fixture.path().join("other");
        fs::create_dir_all(primary.join("nested"))?;
        fs::create_dir(&secondary)?;
        let indexed = primary.join("nested").join("Auth.log");
        let unindexed = secondary.join("other.log");
        let missing = primary.join("missing.log");
        fs::write(&indexed, "first event\n")?;
        fs::write(&unindexed, "not indexed\n")?;
        fs::write(&missing, "to be removed\n")?;

        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::init(&conn)?;
        let options = ImportOptions::default();
        let roots = [primary.clone(), secondary];
        let cancellation = AtomicBool::new(false);
        inventory::refresh(&conn, &roots, &options, &cancellation)?;
        ingest::import(&mut conn, std::slice::from_ref(&indexed), &options)?;
        fs::write(&indexed, "first event\nsecond event\n")?;
        ingest::import(&mut conn, std::slice::from_ref(&indexed), &options)?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&indexed),
            &ImportOptions {
                replace_scope: true,
                ..options.clone()
            },
        )?;
        fs::remove_file(missing)?;
        inventory::refresh(&conn, &roots, &options, &cancellation)?;

        let first = list(&conn, 1, 0, None)?;
        assert_eq!(first["multiple_roots"], true);
        assert_eq!(first["next_offset"], 1);
        let rest = list(&conn, 10, 1, None)?;
        let statuses: Vec<_> = std::iter::once(&first["items"][0])
            .chain(rest["items"].as_array().unwrap())
            .map(|item| item["status"].as_str().unwrap())
            .collect();
        assert_eq!(statuses, ["missing", "indexed", "unindexed"]);
        let query = list(&conn, 10, 0, Some("AUTH"))?;
        assert_eq!(query["items"].as_array().unwrap().len(), 1);
        let file = &query["items"][0];
        assert_eq!(file["relative_path"], "nested/Auth.log");
        assert_eq!(file["root_label"], "input");
        assert_eq!(file["records"], 2);
        assert!(file.get("path").is_none());
        assert_eq!(file["sha256_basis"], "observed");

        let inventory_id = file["inventory_id"].as_i64();
        let info = detail(&conn, inventory_id, None, 1, 0, 0, None)?;
        assert_eq!(
            info["file"]["path"],
            indexed.canonicalize()?.to_string_lossy().as_ref()
        );
        assert_eq!(info["file"]["observed_present"], true);
        assert_eq!(info["revisions"]["next_offset"], 1);
        assert_eq!(info["revisions"]["items"][0]["active_source"], true);
        assert_eq!(info["import_scopes"]["source_id"], file["source_id"]);

        let older = detail(&conn, inventory_id, None, 10, 1, 0, None)?;
        let older = older["revisions"]["items"].as_array().unwrap();
        assert_eq!(older.len(), 2);
        assert_eq!(older[0]["source_id"], older[1]["source_id"]);
        assert_eq!(older[0]["latest_for_source"], true);
        assert_eq!(older[1]["latest_for_source"], false);
        assert_eq!(older[0]["active_source"], false);
        let historical = detail(&conn, None, older[0]["source_id"].as_i64(), 1, 0, 0, None)?;
        assert_eq!(
            historical["import_scopes"]["source_id"],
            older[0]["source_id"]
        );
        assert_eq!(historical["file"]["source_id"], file["source_id"]);

        let duplicate_root = fixture.path().join("another").join("input");
        fs::create_dir_all(&duplicate_root)?;
        fs::write(duplicate_root.join("auth.log"), "different file\n")?;
        inventory::refresh(&conn, &[duplicate_root], &options, &cancellation)?;
        let duplicates = list(&conn, 10, 0, Some("auth.log"))?;
        let duplicates = duplicates["items"].as_array().unwrap();
        assert_eq!(duplicates.len(), 2);
        assert_ne!(duplicates[0]["root_label"], duplicates[1]["root_label"]);
        assert_eq!(duplicates[1]["relative_path"], "nested/Auth.log");
        Ok(())
    }

    #[test]
    fn source_only_case_keeps_imported_files_without_inventing_roots() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("direct.log");
        fs::write(&source, "imported directly\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[source], &ImportOptions::default())?;

        let page = list(&conn, 20, 0, None)?;
        assert_eq!(page["multiple_roots"], false);
        let row = &page["items"][0];
        assert_eq!(row["relative_path"], "direct.log");
        assert_eq!(row["status"], "indexed");
        assert_eq!(row["sha256_basis"], "indexed_revision");
        assert!(row["root_label"].is_null());
        assert!(row["inventory_id"].is_null());
        let info = detail(&conn, None, row["source_id"].as_i64(), 1, 0, 0, None)?;
        assert!(info["file"]["observed_present"].is_null());
        assert_eq!(info["import_scopes"]["source_id"], row["source_id"]);
        assert!(
            detail(&conn, Some(99), None, 1, 0, 0, None)
                .unwrap_err()
                .is::<FileNotFound>()
        );
        Ok(())
    }
}
