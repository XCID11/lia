use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rusqlite::types::Type;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const SCHEMA_VERSION: i64 = 1;
const MAX_EVIDENCE: usize = 100;
const MAX_SNAPSHOT_ITEMS: i64 = 100;
const MAX_SNAPSHOT_REPORTS: i64 = 10;

const SCHEMA: &str = "
CREATE TABLE classifications (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    max_batch_id INTEGER NOT NULL CHECK (max_batch_id > 0),
    record_count INTEGER NOT NULL CHECK (record_count > 0),
    status TEXT NOT NULL CHECK (status IN ('benign','suspicious','undetermined')),
    reason TEXT NOT NULL,
    evidence TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    revoked_at TEXT,
    revoked_by TEXT,
    replaces_id INTEGER REFERENCES classifications(id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE INDEX classifications_active ON classifications(id) WHERE revoked_at IS NULL;

CREATE TABLE nodes (
    id INTEGER PRIMARY KEY,
    category TEXT NOT NULL CHECK (category IN ('entity','finding')),
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    evidence TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX nodes_category ON nodes(category, id);
CREATE TABLE relations (
    id INTEGER PRIMARY KEY,
    from_id INTEGER NOT NULL REFERENCES nodes(id),
    to_id INTEGER NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL CHECK (kind IN ('supports','contradicts','derived_from','related_to')),
    basis TEXT NOT NULL CHECK (basis IN ('observed','inferred')),
    note TEXT NOT NULL,
    evidence TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK (from_id <> to_id)
);
CREATE TABLE todos (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_progress','completed','skipped')),
    finding_id INTEGER REFERENCES nodes(id),
    completion_reason TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK ((status IN ('completed','skipped')) = (completion_reason IS NOT NULL))
);
CREATE TABLE activity (
    id INTEGER PRIMARY KEY,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    started_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    result_count INTEGER CHECK (result_count >= 0),
    record_refs TEXT NOT NULL,
    truncated INTEGER NOT NULL CHECK (truncated IN (0,1)),
    error TEXT
);
CREATE TABLE reports (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    markdown TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
";

const CLASSIFICATION_COLUMNS: &str = "id, scope, max_batch_id, record_count, status, reason, evidence, actor, created_at, revoked_at, revoked_by, replaces_id";

#[derive(Debug, Serialize)]
pub struct Classification {
    pub id: i64,
    pub scope: Value,
    pub max_batch_id: i64,
    pub count: i64,
    pub status: String,
    pub reason: String,
    pub evidence: Vec<i64>,
    pub actor: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
    pub replaces_id: Option<i64>,
}

pub struct Activity<'a> {
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub started_at: &'a str,
    pub duration_ms: i64,
    pub result_count: Option<i64>,
    pub references: &'a [i64],
    pub truncated: bool,
    pub error: Option<&'a str>,
}

pub struct State {
    db: Connection,
}

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)
            .with_context(|| format!("Open investigation database {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let transaction = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let version = schema_version(&transaction)?;
        if version == 0 {
            transaction.execute_batch(SCHEMA)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        } else {
            ensure!(
                version == SCHEMA_VERSION,
                "Unsupported investigation schema version {version}"
            );
        }
        transaction.commit()?;
        Ok(Self { db })
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("Open investigation database {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        let version = schema_version(&db)?;
        ensure!(
            version == SCHEMA_VERSION,
            "Unsupported investigation schema version {version}"
        );
        Ok(Self { db })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_classification(
        &self,
        scope: &Value,
        max_batch_id: i64,
        count: i64,
        status: &str,
        reason: &str,
        evidence: &[i64],
        actor: &str,
    ) -> Result<i64> {
        ensure!(
            scope.is_object(),
            "Classification scope must be a JSON object"
        );
        let scope = serde_json::to_string(scope)?;
        ensure!(scope.len() <= 16_384, "Classification scope is too large");
        ensure!(
            max_batch_id > 0 && count > 0,
            "Classification scope is empty"
        );
        let evidence = classification_input(status, reason, evidence, actor)?;
        self.db.execute(
            "INSERT INTO classifications(scope,max_batch_id,record_count,status,reason,evidence,actor)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![scope, max_batch_id, count, status, reason, evidence, actor],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn revise_classification(
        &self,
        id: i64,
        status: &str,
        reason: &str,
        evidence: &[i64],
        actor: &str,
    ) -> Result<i64> {
        let evidence = classification_input(status, reason, evidence, actor)?;
        let transaction = self.db.unchecked_transaction()?;
        revoke(&transaction, id, actor)?;
        transaction.execute(
            "INSERT INTO classifications(scope,max_batch_id,record_count,status,reason,evidence,actor,replaces_id)
             SELECT scope, max_batch_id, record_count, ?2, ?3, ?4, ?5, id
             FROM classifications WHERE id=?1",
            params![id, status, reason, evidence, actor],
        )?;
        let revision_id = transaction.last_insert_rowid();
        transaction.commit()?;
        Ok(revision_id)
    }

    pub fn undo_classification(&self, id: i64, actor: &str) -> Result<()> {
        required(actor, "Actor", 128)?;
        revoke(&self.db, id, actor)
    }

    pub fn classifications(&self) -> Result<Vec<Classification>> {
        collect(
            &self.db,
            &format!(
                "SELECT {CLASSIFICATION_COLUMNS} FROM classifications WHERE revoked_at IS NULL ORDER BY id"
            ),
            [],
            classification_row,
        )
    }

    pub fn record_finding(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        ensure!(
            matches!(kind, "fact" | "hypothesis" | "finding" | "evidence"),
            "Finding kind must be fact, hypothesis, finding, or evidence"
        );
        self.record_node("finding", kind, title, body, evidence_json(evidence, true)?)
    }

    pub fn record_entity(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        required(kind, "Entity kind", 64)?;
        self.record_node("entity", kind, title, body, evidence_json(evidence, false)?)
    }

    fn record_node(
        &self,
        category: &str,
        kind: &str,
        title: &str,
        body: &str,
        evidence: String,
    ) -> Result<i64> {
        required(title, "Title", 512)?;
        bounded(body, "Details", 8192)?;
        self.db.execute(
            "INSERT INTO nodes(category,kind,title,body,evidence) VALUES (?1,?2,?3,?4,?5)",
            params![category, kind, title, body, evidence],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn record_relation(
        &self,
        from_id: i64,
        to_id: i64,
        kind: &str,
        basis: &str,
        note: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        ensure!(from_id != to_id, "A relation requires two different nodes");
        ensure!(
            matches!(
                kind,
                "supports" | "contradicts" | "derived_from" | "related_to"
            ),
            "Relation kind must be supports, contradicts, derived_from, or related_to"
        );
        ensure!(
            matches!(basis, "observed" | "inferred"),
            "Relation basis must be observed or inferred"
        );
        bounded(note, "Relation note", 8192)?;
        let evidence = evidence_json(evidence, basis == "observed")?;
        self.db.execute(
            "INSERT INTO relations(from_id,to_id,kind,basis,note,evidence) VALUES (?1,?2,?3,?4,?5,?6)",
            params![from_id, to_id, kind, basis, note, evidence],
        )
        .context("Save relation between existing graph nodes")?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn record_todo(
        &self,
        title: &str,
        description: &str,
        finding_id: Option<i64>,
    ) -> Result<i64> {
        required(title, "Title", 512)?;
        bounded(description, "Description", 8192)?;
        if let Some(id) = finding_id {
            let found = self
                .db
                .query_row(
                    "SELECT id FROM nodes WHERE id=?1 AND category='finding'",
                    [id],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            ensure!(found.is_some(), "Finding {id} does not exist");
        }
        self.db.execute(
            "INSERT INTO todos(title,description,finding_id) VALUES (?1,?2,?3)",
            params![title, description, finding_id],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn set_todo_status(
        &self,
        id: i64,
        status: &str,
        completion_reason: Option<&str>,
    ) -> Result<()> {
        ensure!(
            matches!(status, "pending" | "in_progress" | "completed" | "skipped"),
            "To-do status must be pending, in_progress, completed, or skipped"
        );
        if matches!(status, "completed" | "skipped") {
            required(
                completion_reason.unwrap_or_default(),
                "Completion reason",
                8192,
            )?;
        } else {
            ensure!(
                completion_reason.is_none(),
                "A completion reason requires completed or skipped status"
            );
        }
        let updated = self.db.execute(
            "UPDATE todos SET status=?2, completion_reason=?3, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?1",
            params![id, status, completion_reason],
        )?;
        ensure!(updated == 1, "To-do {id} does not exist");
        Ok(())
    }

    pub fn record_activity(&self, activity: Activity<'_>) -> Result<()> {
        required(activity.tool, "Tool name", 128)?;
        required(activity.started_at, "Start time", 64)?;
        let serialized_arguments = serde_json::to_string(activity.arguments)?;
        let arguments_truncated = serialized_arguments.len() > 16_384;
        let arguments = if arguments_truncated {
            json!({"omitted": true, "bytes": serialized_arguments.len()}).to_string()
        } else {
            serialized_arguments
        };
        let references_truncated = activity.references.len() > MAX_EVIDENCE;
        let references = serde_json::to_string(
            &activity.references[..activity.references.len().min(MAX_EVIDENCE)],
        )?;
        let error = activity.error.map(|message| truncate(message, 8192));
        let truncated = activity.truncated
            || arguments_truncated
            || references_truncated
            || activity
                .error
                .zip(error)
                .is_some_and(|(original, saved)| original.len() > saved.len());
        self.db.execute(
            "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,error)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                activity.tool, arguments, activity.started_at, activity.duration_ms,
                activity.result_count, references, truncated, error,
            ],
        )?;
        Ok(())
    }

    pub fn record_report(&self, title: &str, markdown: &str) -> Result<i64> {
        required(title, "Title", 512)?;
        required(markdown, "Report Markdown", 262_144)?;
        self.db.execute(
            "INSERT INTO reports(title,markdown) VALUES (?1,?2)",
            params![title, markdown],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn report_markdown(&self, id: i64) -> Result<String> {
        self.db
            .query_row("SELECT markdown FROM reports WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .with_context(|| format!("Read report {id}"))
    }

    pub fn snapshot(&self) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let classifications = collect(
            &db,
            &format!(
                "SELECT {CLASSIFICATION_COLUMNS} FROM classifications ORDER BY id DESC LIMIT ?1"
            ),
            [MAX_SNAPSHOT_ITEMS],
            classification_row,
        )?;
        let findings = nodes(&db, "finding")?;
        let entities = nodes(&db, "entity")?;
        let relations = collect(
            &db,
            "SELECT id,from_id,to_id,kind,basis,note,evidence,created_at FROM relations ORDER BY id DESC LIMIT ?1",
            [MAX_SNAPSHOT_ITEMS],
            |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "from_id": row.get::<_, i64>(1)?,
                    "to_id": row.get::<_, i64>(2)?,
                    "kind": row.get::<_, String>(3)?,
                    "basis": row.get::<_, String>(4)?,
                    "note": row.get::<_, String>(5)?,
                    "evidence": read_json::<Vec<i64>>(row, 6)?,
                    "created_at": row.get::<_, String>(7)?,
                }))
            },
        )?;
        let todos = collect(
            &db,
            "SELECT id,title,description,status,finding_id,completion_reason,created_at,updated_at
             FROM todos ORDER BY id DESC LIMIT ?1",
            [MAX_SNAPSHOT_ITEMS],
            |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "title": row.get::<_, String>(1)?,
                    "description": row.get::<_, String>(2)?,
                    "status": row.get::<_, String>(3)?,
                    "finding_id": row.get::<_, Option<i64>>(4)?,
                    "completion_reason": row.get::<_, Option<String>>(5)?,
                    "created_at": row.get::<_, String>(6)?,
                    "updated_at": row.get::<_, String>(7)?,
                }))
            },
        )?;
        let activity = collect(
            &db,
            "SELECT id,tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,error
             FROM activity ORDER BY id DESC LIMIT ?1",
            [MAX_SNAPSHOT_ITEMS],
            |row| Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "tool": row.get::<_, String>(1)?,
                "arguments": read_json::<Value>(row, 2)?,
                "started_at": row.get::<_, String>(3)?,
                "duration_ms": row.get::<_, i64>(4)?,
                "result_count": row.get::<_, Option<i64>>(5)?,
                "references": read_json::<Vec<i64>>(row, 6)?,
                "truncated": row.get::<_, bool>(7)?,
                "error": row.get::<_, Option<String>>(8)?,
            })),
        )?;
        let reports = collect(
            &db,
            "SELECT id,title,markdown,created_at FROM reports ORDER BY id DESC LIMIT ?1",
            [MAX_SNAPSHOT_REPORTS],
            |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "title": row.get::<_, String>(1)?,
                    "markdown": row.get::<_, String>(2)?,
                    "created_at": row.get::<_, String>(3)?,
                }))
            },
        )?;
        let counts = db.query_row(
            "SELECT
             (SELECT count(*) FROM classifications),
             (SELECT count(*) FROM classifications WHERE revoked_at IS NULL),
             (SELECT count(*) FROM nodes WHERE category='finding'),
             (SELECT count(*) FROM nodes WHERE category='entity'),
             (SELECT count(*) FROM relations),
             (SELECT count(*) FROM todos),
             (SELECT count(*) FROM activity),
             (SELECT count(*) FROM reports)",
            [],
            |row| {
                Ok(json!({
                    "classifications": row.get::<_, i64>(0)?,
                    "active_classifications": row.get::<_, i64>(1)?,
                    "findings": row.get::<_, i64>(2)?,
                    "entities": row.get::<_, i64>(3)?,
                    "relations": row.get::<_, i64>(4)?,
                    "todos": row.get::<_, i64>(5)?,
                    "activity": row.get::<_, i64>(6)?,
                    "reports": row.get::<_, i64>(7)?,
                }))
            },
        )?;
        db.commit()?;
        Ok(json!({
            "counts": counts,
            "classifications": classifications,
            "findings": findings,
            "entities": entities,
            "relations": relations,
            "todos": todos,
            "activity": activity,
            "reports": reports,
        }))
    }
}

fn schema_version(db: &Connection) -> Result<i64> {
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn classification_input(
    status: &str,
    reason: &str,
    evidence: &[i64],
    actor: &str,
) -> Result<String> {
    ensure!(
        matches!(status, "benign" | "suspicious" | "undetermined"),
        "Classification status must be benign, suspicious, or undetermined"
    );
    required(reason, "Reason", 8192)?;
    required(actor, "Actor", 128)?;
    evidence_json(evidence, true)
}

fn revoke(db: &Connection, id: i64, actor: &str) -> Result<()> {
    let updated = db.execute(
        "UPDATE classifications SET revoked_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'), revoked_by=?2
         WHERE id=?1 AND revoked_at IS NULL",
        params![id, actor],
    )?;
    ensure!(updated == 1, "Active classification {id} does not exist");
    Ok(())
}

fn classification_row(row: &Row<'_>) -> rusqlite::Result<Classification> {
    Ok(Classification {
        id: row.get(0)?,
        scope: read_json(row, 1)?,
        max_batch_id: row.get(2)?,
        count: row.get(3)?,
        status: row.get(4)?,
        reason: row.get(5)?,
        evidence: read_json(row, 6)?,
        actor: row.get(7)?,
        created_at: row.get(8)?,
        revoked_at: row.get(9)?,
        revoked_by: row.get(10)?,
        replaces_id: row.get(11)?,
    })
}

fn nodes(db: &Connection, category: &str) -> Result<Vec<Value>> {
    collect(
        db,
        "SELECT id,kind,title,body,evidence,created_at FROM nodes WHERE category=?1 ORDER BY id DESC LIMIT ?2",
        params![category, MAX_SNAPSHOT_ITEMS],
        |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "kind": row.get::<_, String>(1)?,
                "title": row.get::<_, String>(2)?,
                "body": row.get::<_, String>(3)?,
                "evidence": read_json::<Vec<i64>>(row, 4)?,
                "created_at": row.get::<_, String>(5)?,
            }))
        },
    )
}

fn collect<T>(
    db: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    mapper: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut statement = db.prepare(sql)?;
    let rows = statement.query_map(params, mapper)?;
    Ok(rows.collect::<rusqlite::Result<Vec<T>>>()?)
}

fn read_json<T: DeserializeOwned>(row: &Row<'_>, index: usize) -> rusqlite::Result<T> {
    let raw: String = row.get(index)?;
    serde_json::from_str(&raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn evidence_json(evidence: &[i64], required: bool) -> Result<String> {
    ensure!(
        !required || !evidence.is_empty(),
        "At least one evidence record is required"
    );
    ensure!(
        evidence.len() <= MAX_EVIDENCE,
        "At most {MAX_EVIDENCE} evidence records are allowed"
    );
    ensure!(
        evidence.iter().all(|id| *id > 0),
        "Evidence record IDs must be positive"
    );
    Ok(serde_json::to_string(evidence)?)
}

fn required(value: &str, field: &str, max_bytes: usize) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{field} is required");
    bounded(value, field, max_bytes)
}

fn bounded(value: &str, field: &str, max_bytes: usize) -> Result<()> {
    ensure!(
        value.len() <= max_bytes,
        "{field} exceeds {max_bytes} bytes"
    );
    Ok(())
}

fn truncate(value: &str, max_bytes: usize) -> &str {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_memory() -> Result<State> {
        let db = Connection::open_in_memory()?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.execute_batch(SCHEMA)?;
        Ok(State { db })
    }

    #[test]
    fn read_only_connections_see_committed_workspace_updates() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let writer = State::open(&path)?;
        let reader = State::open_read_only(&path)?;
        assert_eq!(reader.snapshot()?["counts"]["todos"], 0);
        assert!(
            reader
                .record_todo("Reject read-only write", "", None)
                .is_err()
        );

        writer.record_todo("Review log sample", "", None)?;
        assert_eq!(reader.snapshot()?["counts"]["todos"], 1);
        drop(writer);
        drop(reader);

        let reopened = State::open_read_only(&path)?;
        assert_eq!(
            reopened.snapshot()?["todos"][0]["title"],
            "Review log sample"
        );
        Ok(())
    }

    #[test]
    fn classification_revisions_retain_scope_and_history() -> Result<()> {
        let state = in_memory()?;
        let scope = json!({"text": "login failed"});
        let original = state.record_classification(
            &scope,
            2,
            6,
            "undetermined",
            "Needs context",
            &[3],
            "analyst",
        )?;
        let revision = state.revise_classification(
            original,
            "suspicious",
            "Repeated failures",
            &[3, 6],
            "reviewer",
        )?;
        assert!(
            state
                .revise_classification(original, "benign", "Obsolete", &[3], "reviewer")
                .is_err()
        );

        let active = state.classifications()?;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, revision);
        assert_eq!(active[0].scope, scope);
        assert_eq!(active[0].max_batch_id, 2);
        assert_eq!(active[0].count, 6);
        assert_eq!(active[0].replaces_id, Some(original));

        state.undo_classification(revision, "reviewer")?;
        let saved = state.snapshot()?;
        assert_eq!(saved["counts"]["active_classifications"], 0);
        assert_eq!(saved["counts"]["classifications"], 2);
        assert_eq!(saved["classifications"][1]["revoked_by"], "reviewer");
        Ok(())
    }

    #[test]
    fn state_records_evidence_and_validates_graph_references() -> Result<()> {
        let state = in_memory()?;
        assert!(
            state
                .record_finding("finding", "Observation", "", &[])
                .is_err()
        );
        let finding = state.record_finding("finding", "Observation", "", &[7])?;
        let entity = state.record_entity("user", "example", "", &[7])?;
        assert!(
            state
                .record_relation(entity, i64::MAX, "related_to", "observed", "", &[7])
                .is_err()
        );
        state.record_relation(entity, finding, "related_to", "observed", "", &[7])?;
        assert!(
            state
                .record_todo("Review evidence", "", Some(entity))
                .is_err()
        );
        let todo = state.record_todo("Review evidence", "", Some(finding))?;
        assert!(state.set_todo_status(todo, "completed", None).is_err());
        state.set_todo_status(todo, "completed", Some("Evidence reviewed"))?;
        state.record_activity(Activity {
            tool: "query",
            arguments: &json!({"text": "failed"}),
            started_at: "2026-01-01T00:00:00Z",
            duration_ms: 5,
            result_count: Some(1),
            references: &[7],
            truncated: false,
            error: None,
        })?;
        state.record_report("Investigation", "# Evidence")?;

        let saved = state.snapshot()?;
        assert_eq!(saved["findings"][0]["evidence"], json!([7]));
        assert_eq!(saved["relations"][0]["to_id"], finding);
        assert_eq!(saved["todos"][0]["completion_reason"], "Evidence reviewed");
        assert_eq!(saved["activity"][0]["references"], json!([7]));
        assert_eq!(saved["reports"][0]["markdown"], "# Evidence");
        Ok(())
    }
}
