use std::cell::Cell;
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use rusqlite::types::Type;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::report::Citations;

const SCHEMA_VERSION: i64 = 11;
pub(crate) const MAX_EVIDENCE: usize = 100;
pub(crate) const MAX_QUERY_EVIDENCE: usize = 20;
const MAX_SNAPSHOT_ITEMS: i64 = 100;
const MAX_DASHBOARD_ACTIVITY: i64 = 20;
#[cfg(test)]
const MAX_SNAPSHOT_REPORTS: i64 = 10;
const MAX_CASE_ITEMS: usize = 10;
const FINDING_PREVIEW_BYTES: usize = 1024;
pub(crate) const MAX_REPORT_BYTES: usize = 262_144;
const MAX_REVIEW_JOURNAL_BYTES: usize = 128 * 1024;
const MAX_REVIEW_JOURNALS: i64 = 128;
// Stored reports also contain the bounded, escaped publication snapshot.
pub(crate) const MAX_STORED_REPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECEIPT_BYTES: usize = 65_536;
const MAX_OPERATION_AUDIT_INPUT_BYTES: usize = 16_000;
const MAX_AGGREGATE_BYTES: usize = 96 * 1024;
const MAX_AGGREGATE_STORAGE_BYTES: i64 = 32 * 1024 * 1024;
const MAX_SAVED_AGGREGATES: i64 = 4096;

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

const ADD_MEMBERSHIPS_AND_PROVENANCE: &str = "
CREATE TABLE classification_memberships (
    id INTEGER PRIMARY KEY,
    ranges BLOB NOT NULL
);
ALTER TABLE classifications ADD COLUMN membership_id INTEGER REFERENCES classification_memberships(id);
ALTER TABLE nodes ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy'
    CHECK (provenance IN ('analyst','model','legacy'));
ALTER TABLE nodes ADD COLUMN review_status TEXT NOT NULL DEFAULT 'unreviewed'
    CHECK (review_status IN ('reviewed','unreviewed'));
ALTER TABLE nodes ADD COLUMN model_session TEXT;
";

const ADD_FINDING_REVIEWS: &str = "
CREATE TABLE finding_reviews (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES nodes(id),
    action TEXT NOT NULL CHECK (action IN ('confirm','dismiss','reopen')),
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX finding_reviews_history ON finding_reviews(finding_id, id);
";

const ADD_CASE_OPERATIONS: &str = "
CREATE TABLE case_operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    tool TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    activity_id INTEGER NOT NULL REFERENCES activity(id),
    status TEXT NOT NULL CHECK (status IN ('in_progress','completed','failed','uncertain')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result TEXT,
    error TEXT,
    CHECK ((status = 'completed') = (result IS NOT NULL)),
    CHECK ((status IN ('failed','uncertain')) = (error IS NOT NULL)),
    CHECK ((status = 'in_progress') = (finished_at IS NULL))
);
";

const ADD_RECORD_PROVENANCE: &str = "
ALTER TABLE relations ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy'
    CHECK (provenance IN ('analyst','model','legacy'));
ALTER TABLE relations ADD COLUMN model_session TEXT
    CHECK ((provenance = 'model') = (model_session IS NOT NULL));
ALTER TABLE todos ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy'
    CHECK (provenance IN ('analyst','model','legacy'));
ALTER TABLE todos ADD COLUMN model_session TEXT
    CHECK ((provenance = 'model') = (model_session IS NOT NULL));
";

const ADD_SAVED_QUERIES: &str = "
CREATE TABLE saved_queries (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('query','count','group')),
    captured_at TEXT NOT NULL,
    result_count INTEGER NOT NULL CHECK (result_count >= 0),
    complete INTEGER NOT NULL CHECK (complete IN (0,1)),
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    payload_bytes INTEGER NOT NULL CHECK (payload_bytes > 0)
);
";

const ADD_SAVED_AGGREGATE_KEYS: &str = "
CREATE TABLE saved_aggregate_keys (
    kind TEXT NOT NULL CHECK (kind IN ('count','group')),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    query_id INTEGER NOT NULL REFERENCES saved_queries(id),
    PRIMARY KEY (kind, fingerprint)
) WITHOUT ROWID;
";

const ADD_REPORT_REVIEW_CHECKS: &str = "
CREATE TABLE report_review_checks (
    draft_path TEXT PRIMARY KEY NOT NULL,
    windows_key TEXT NOT NULL,
    windows_namespace INTEGER NOT NULL CHECK (windows_namespace IN (0,1)),
    journal TEXT NOT NULL CHECK (json_valid(journal) AND json_type(journal) = 'object')
) WITHOUT ROWID;
CREATE INDEX report_review_checks_windows ON report_review_checks(windows_key);
";

const ADD_FINDING_QUERY_EVIDENCE: &str = "
ALTER TABLE nodes ADD COLUMN query_ids TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(query_ids) AND json_type(query_ids) = 'array');
";

const ADD_ACTIVITY_ACTORS: &str = "
ALTER TABLE activity ADD COLUMN actor TEXT NOT NULL DEFAULT 'legacy'
    CHECK (actor IN ('analyst','model','runtime','legacy'));
CREATE INDEX activity_by_actor ON activity(actor,id);
";

// A NULL value keeps pre-v9 query links explicit without rewriting old nodes.
const ADD_FINDING_EXPLICIT_QUERY_IDS: &str = "
ALTER TABLE nodes ADD COLUMN explicit_query_ids TEXT
    CHECK (explicit_query_ids IS NULL
           OR (json_valid(explicit_query_ids) AND json_type(explicit_query_ids) = 'array'));
";

// Older automatic and model-requested case_state calls shared the same envelope.
const LEGACY_ACTIVITY_ACTOR: &str = "CASE
    WHEN activity.tool <> 'case_state' AND json_valid(activity.arguments) THEN CASE
      WHEN (json_type(activity.arguments,'$._lia_session')='text'
            AND length(trim(json_extract(activity.arguments,'$._lia_session'))) > 0)
        OR (json_type(activity.arguments,'$.input._lia_session')='text'
            AND length(trim(json_extract(activity.arguments,'$.input._lia_session'))) > 0)
      THEN 'model' ELSE 'legacy' END
    ELSE 'legacy' END";

const EFFECTIVE_REVIEW_STATUS: &str = "coalesce((
    SELECT CASE action WHEN 'confirm' THEN 'reviewed' WHEN 'dismiss' THEN 'dismissed'
                       WHEN 'reopen' THEN 'unreviewed' END
    FROM finding_reviews WHERE finding_id=nodes.id ORDER BY finding_reviews.id DESC LIMIT 1
), nodes.review_status)";

const REVIEW_COLUMNS: &str = "id,finding_id,action,actor,reason,created_at";
const CLASSIFICATION_COLUMNS: &str = "id, scope, max_batch_id, record_count, status, reason, evidence, actor, created_at, revoked_at, revoked_by, replaces_id";
const TODO_COLUMNS: &str =
    "id,title,description,status,finding_id,completion_reason,created_at,updated_at";
const RELATION_COLUMNS: &str = "id,from_id,to_id,kind,basis,note,evidence,created_at";
const ACTIVITY_COLUMNS: &str =
    "id,tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,error";
const ACTIVITY_OPERATIONS_JOIN: &str = "LEFT JOIN (
    SELECT operation_id,activity_id,status,finished_at,result FROM case_operations
) o ON o.operation_id=json_extract(activity.arguments,'$.operation_id') AND o.activity_id=activity.id";
const ACTIVITY_RESULT_ID: &str =
    "CASE WHEN json_valid(o.result) THEN CASE
     WHEN activity.tool IN ('query','count','group') AND json_type(o.result,'$.query_id')='integer'
          THEN json_extract(o.result,'$.query_id')
     WHEN activity.tool IN ('finding','entity','relate','todo','classify','save_report','finalize_report')
          AND json_type(o.result,'$.id')='integer' THEN json_extract(o.result,'$.id') END END";
const GRAPH_EDITS: &str = "tool IN ('finding_edited','entity_edited','relation_edited')";
const SOURCE_METADATA_ACTIVITY: &str = "error IS NULL AND (
    tool IN ('import','index_source','inspect_source','source_no_finding','materialize','unmaterialize','source_visibility')
    OR CASE WHEN tool='inventory' AND json_valid(arguments) THEN (
        json_type(arguments,'$.paths')='array'
        OR json_type(arguments,'$.input.paths')='array'
        OR json_type(arguments,'$.omitted')='true'
    ) ELSE false END
)";
const REPORT_METADATA_COLUMNS: &str = "id,title,created_at";
const TODO_CHANGE_TOOL: &str = "todo_set";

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
    pub membership_frozen: bool,
}

pub struct Activity<'a> {
    pub tool: &'a str,
    pub actor: ActivityActor,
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
    activity_actor: Cell<ActivityActor>,
}

#[derive(Clone, Copy, Default)]
pub enum ActivityActor {
    #[default]
    Analyst,
    Model,
    Runtime,
}

impl ActivityActor {
    fn as_str(self) -> &'static str {
        match self {
            Self::Analyst => "analyst",
            Self::Model => "model",
            Self::Runtime => "runtime",
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ActivityFilter {
    #[default]
    Investigation,
    Model,
    Analyst,
    Runtime,
    Legacy,
    All,
}

impl ActivityFilter {
    fn predicate(self) -> &'static str {
        match self {
            Self::Investigation => "<> 'runtime'",
            Self::Model => "= 'model'",
            Self::Analyst => "= 'analyst'",
            Self::Runtime => "= 'runtime'",
            Self::Legacy => "= 'legacy'",
            Self::All => "IS NOT NULL",
        }
    }
}

struct RestoreActivityActor<'a>(&'a Cell<ActivityActor>, ActivityActor);

impl Drop for RestoreActivityActor<'_> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

#[derive(Clone, Copy)]
pub enum OperationKind {
    Sqlite,
    External,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    InProgress,
    Completed,
    Failed,
    Uncertain,
}

#[derive(Debug, Serialize)]
pub struct OperationReceipt {
    pub operation_id: String,
    pub tool: String,
    pub status: OperationStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_args: Option<Value>,
    pub replayed: bool,
}

#[derive(Debug)]
pub struct OperationConflict;

impl fmt::Display for OperationConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Operation ID is already associated with a different request")
    }
}

impl std::error::Error for OperationConflict {}

#[derive(Debug)]
pub struct OperationUncertain(pub anyhow::Error);

impl fmt::Display for OperationUncertain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The action may have changed the case: {:#}", self.0)
    }
}

impl std::error::Error for OperationUncertain {}

#[derive(Debug)]
pub enum StateItemNotFound {
    Todo(i64),
    Report(i64),
    Node(i64),
    SavedQuery(i64),
}

impl fmt::Display for StateItemNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Todo(id) => write!(f, "To-do {id} does not exist"),
            Self::Report(id) => write!(f, "Report {id} does not exist"),
            Self::Node(id) => write!(f, "Node {id} does not exist"),
            Self::SavedQuery(id) => write!(f, "Saved query Q{id} does not exist"),
        }
    }
}

impl std::error::Error for StateItemNotFound {}

#[derive(Debug)]
pub(crate) enum SavedQueryLimit {
    CaptureBytes,
    Capacity,
}

impl fmt::Display for SavedQueryLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaptureBytes => write!(f, "Saved query exceeds the 96 KiB capture limit"),
            Self::Capacity => write!(
                f,
                "Saved query storage is full. Read previous captures or run a live query without saving."
            ),
        }
    }
}

impl std::error::Error for SavedQueryLimit {}

pub(crate) struct NodeCitations<'a> {
    pub(crate) records: &'a [i64],
    pub(crate) queries: &'a [i64],
}

impl<'a> NodeCitations<'a> {
    fn records(records: &'a [i64]) -> Self {
        Self {
            records,
            queries: &[],
        }
    }
}

#[derive(Default)]
pub(crate) struct NodeEdit<'a> {
    pub(crate) kind: Option<&'a str>,
    pub(crate) title: Option<&'a str>,
    pub(crate) body: Option<&'a str>,
    pub(crate) records: CitationEdit<'a>,
    pub(crate) queries: CitationEdit<'a>,
}

#[derive(Default)]
pub(crate) struct CitationEdit<'a> {
    pub(crate) add: &'a [i64],
    pub(crate) replace: Option<&'a [i64]>,
    pub(crate) remove: &'a [i64],
}

impl CitationEdit<'_> {
    fn is_empty(&self) -> bool {
        self.add.is_empty() && self.replace.is_none() && self.remove.is_empty()
    }

    fn apply(
        &self,
        explicit: &[i64],
        linked: &[i64],
        label: &str,
        prefix: char,
        max: usize,
    ) -> Result<Vec<i64>> {
        if let Some(replacement) = self.replace {
            ensure!(
                self.add.is_empty() && self.remove.is_empty(),
                "Replacing {label} IDs cannot be combined with adding or removing them"
            );
            return merge_citation_ids(&[], replacement, label, max);
        }
        check_citation_ids(self.remove, label, max)?;
        for id in self.remove {
            ensure!(
                linked.contains(id),
                "{prefix}{id} is not linked to this node"
            );
            ensure!(
                !self.add.contains(id),
                "Cannot add and remove {prefix}{id} in the same edit"
            );
        }
        let retained: Vec<i64> = explicit
            .iter()
            .copied()
            .filter(|id| !self.remove.contains(id))
            .collect();
        merge_citation_ids(&retained, self.add, label, max)
    }
}

pub struct CaseStateQuery<'a> {
    pub finding_id: Option<i64>,
    pub todo_id: Option<i64>,
    pub text: Option<&'a str>,
    pub offset: usize,
    pub before: Option<i64>,
    pub todo_offset: usize,
    pub body_offset: usize,
    pub limit: usize,
}

impl Default for CaseStateQuery<'_> {
    fn default() -> Self {
        Self {
            finding_id: None,
            todo_id: None,
            text: None,
            offset: 0,
            before: None,
            todo_offset: 0,
            body_offset: 0,
            limit: MAX_CASE_ITEMS,
        }
    }
}

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)
            .with_context(|| format!("Open investigation database {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = schema_version(&transaction)?;
        match version {
            0 => transaction.execute_batch(SCHEMA)?,
            1..=SCHEMA_VERSION => {}
            _ => bail!("Unsupported investigation schema version {version}"),
        }
        if version < 2 {
            transaction.execute_batch(ADD_MEMBERSHIPS_AND_PROVENANCE)?;
        }
        if version < 3 {
            transaction.execute_batch(ADD_FINDING_REVIEWS)?;
        }
        if version < 4 {
            transaction.execute_batch(ADD_CASE_OPERATIONS)?;
        }
        if version < 5 {
            transaction.execute_batch(ADD_RECORD_PROVENANCE)?;
            if version == 4 {
                backfill_model_creators(&transaction)?;
            }
        }
        if version < 6 {
            transaction.execute_batch(ADD_SAVED_QUERIES)?;
        }
        if version < 7 {
            transaction.execute_batch(ADD_FINDING_QUERY_EVIDENCE)?;
        }
        if version < 8 {
            transaction.execute_batch(ADD_ACTIVITY_ACTORS)?;
            transaction.execute(
                &format!(
                    "UPDATE activity SET actor='model' WHERE ({LEGACY_ACTIVITY_ACTOR})='model'"
                ),
                [],
            )?;
        }
        if version < 9 {
            transaction.execute_batch(ADD_FINDING_EXPLICIT_QUERY_IDS)?;
        }
        if version < 10 {
            transaction.execute_batch(ADD_SAVED_AGGREGATE_KEYS)?;
            if version >= 6 {
                index_existing_aggregates(&transaction)?;
            }
        }
        if version < 11 {
            transaction.execute_batch(ADD_REPORT_REVIEW_CHECKS)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        transaction.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS activity_source_metadata ON activity(id)
             WHERE {SOURCE_METADATA_ACTIVITY};
             CREATE INDEX IF NOT EXISTS activity_graph_edits ON activity(id)
             WHERE {GRAPH_EDITS}"
        ))?;
        transaction.commit()?;
        Ok(Self {
            db,
            activity_actor: Cell::default(),
        })
    }

    pub fn operation(&self, id: &str) -> Result<Option<OperationReceipt>> {
        validate_operation_id(id)?;
        if schema_version(&self.db)? < 4 {
            return Ok(None);
        }
        Ok(operation_row(&self.db, id)?.map(|(receipt, _)| receipt))
    }

    pub fn aggregation_revision(&self, includes_classification: bool) -> Result<Value> {
        self.with_read_transaction(|db| {
            let classifications = if includes_classification {
                let (latest, revoked): (i64, i64) = db.query_row(
                    "SELECT coalesce(max(id),0), count(revoked_at) FROM classifications",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                json!({"latest_id":latest,"revoked":revoked})
            } else {
                Value::Null
            };
            Ok(json!({"source_activity_id":latest_metadata_activity(db)?,"classifications":classifications}))
        })
    }

    pub fn save_query(
        &self,
        kind: &str,
        captured_at: DateTime<Utc>,
        result_count: i64,
        complete: bool,
        payload: &Value,
    ) -> Result<i64> {
        let payload = encode_saved_query(payload)?;
        self.with_write_transaction(|db| {
            insert_saved_query(db, kind, captured_at, result_count, complete, &payload)
        })
    }

    pub(crate) fn save_aggregate(
        &self,
        kind: &str,
        captured_at: DateTime<Utc>,
        result_count: i64,
        complete: bool,
        payload: &Value,
    ) -> Result<(i64, DateTime<Utc>)> {
        ensure!(
            matches!(kind, "count" | "group"),
            "Invalid saved aggregate kind"
        );
        ensure!(
            has_aggregate_scope(payload),
            "A saved aggregate needs its selector, data revision and measurement"
        );
        let (payload, fingerprint) = encode_aggregate(payload.clone(), result_count, complete)?;
        self.with_write_transaction(|db| {
            let prior: Option<(i64, String)> = db
                .query_row(
                    "SELECT q.id,q.captured_at FROM saved_aggregate_keys k
                 JOIN saved_queries q ON q.id=k.query_id
                 WHERE k.kind=?1 AND k.fingerprint=?2",
                    params![kind, fingerprint.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((id, captured)) = prior {
                return Ok((
                    id,
                    DateTime::parse_from_rfc3339(&captured)?.with_timezone(&Utc),
                ));
            }
            let id = insert_saved_query(db, kind, captured_at, result_count, complete, &payload)?;
            db.execute(
                "INSERT INTO saved_aggregate_keys(kind,fingerprint,query_id) VALUES (?1,?2,?3)",
                params![kind, fingerprint.as_slice(), id],
            )?;
            Ok((id, captured_at))
        })
    }

    pub fn saved_queries(&self, limit: usize, before: Option<i64>) -> Result<Value> {
        validate_before_page(limit, before)?;
        if schema_version(&self.db)? < 6 {
            return Ok(before_page(Vec::new(), limit));
        }
        let rows = collect(
            &self.db,
            "SELECT id,kind,captured_at,result_count,complete FROM saved_queries
             WHERE (?1 IS NULL OR id<?1) ORDER BY id DESC LIMIT ?2",
            params![before, i64::try_from(limit)? + 1],
            |row| {
                Ok(
                    json!({"id":row.get::<_, i64>(0)?,"kind":row.get::<_, String>(1)?,
                    "captured_at":row.get::<_, String>(2)?,"result_count":row.get::<_, i64>(3)?,
                    "complete":row.get::<_, bool>(4)?}),
                )
            },
        )?;
        Ok(before_page(rows, limit))
    }

    pub fn saved_query(&self, id: i64) -> Result<Value> {
        ensure!(id > 0, "Saved query ID must be positive");
        ensure!(
            schema_version(&self.db)? >= 6,
            StateItemNotFound::SavedQuery(id)
        );
        let (kind, date, count, complete, payload): (String, String, i64, bool, String) = self
            .db
            .query_row(
                "SELECT kind,captured_at,result_count,complete,payload FROM saved_queries WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()?
            .ok_or(StateItemNotFound::SavedQuery(id))?;
        let payload: Value = serde_json::from_str(&payload)?;
        Ok(
            json!({"id":id,"kind":kind,"captured_at":date,"result_count":count,
            "complete":complete,"payload":payload}),
        )
    }

    pub fn run_operation_as(
        &self,
        id: &str,
        tool: &str,
        arguments: &Value,
        actor: ActivityActor,
        kind: OperationKind,
        run: impl FnOnce() -> Result<Value>,
    ) -> Result<OperationReceipt> {
        let _restore =
            RestoreActivityActor(&self.activity_actor, self.activity_actor.replace(actor));
        self.run_operation(id, tool, arguments, kind, run)
    }

    pub fn run_operation(
        &self,
        id: &str,
        tool: &str,
        arguments: &Value,
        kind: OperationKind,
        run: impl FnOnce() -> Result<Value>,
    ) -> Result<OperationReceipt> {
        validate_operation_id(id)?;
        required(tool, "Tool name", 128)?;
        let fields = arguments
            .as_object()
            .context("Operation arguments must be an object")?;
        let argument_bytes = serde_json::to_vec(arguments)?;
        let digest = format!("{:x}", Sha256::digest(&argument_bytes));
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if let Some((mut receipt, stored_digest)) = operation_row(&tx, id)? {
            ensure!(
                receipt.tool == tool && stored_digest == digest,
                OperationConflict
            );
            receipt.replayed = true;
            tx.commit()?;
            return Ok(receipt);
        }
        let started_at = Utc::now().to_rfc3339();
        let start = Instant::now();
        let arguments_truncated = argument_bytes.len() > MAX_OPERATION_AUDIT_INPUT_BYTES;
        let audit_arguments = operation_audit_arguments(id, fields, argument_bytes.len())?;
        self.record_activity(Activity {
            tool,
            actor: self.activity_actor.get(),
            arguments: &audit_arguments,
            started_at: &started_at,
            duration_ms: 0,
            result_count: None,
            references: &[],
            truncated: arguments_truncated,
            error: None,
        })?;
        let activity_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO case_operations(operation_id,tool,arguments_sha256,activity_id,status,started_at)
             VALUES (?1,?2,?3,?4,'in_progress',?5)",
            params![id, tool, digest, activity_id, started_at],
        )?;

        let (tx, result) = match kind {
            OperationKind::Sqlite => {
                tx.execute_batch("SAVEPOINT lia_operation_body")?;
                let result = run();
                if result.is_err() {
                    tx.execute_batch("ROLLBACK TO lia_operation_body")?;
                }
                tx.execute_batch("RELEASE lia_operation_body")?;
                (tx, result)
            }
            OperationKind::External => {
                // An interrupted cross-store/file operation cannot be safely repeated
                // until its effect has been checked against the destination.
                tx.commit()?;
                let result = run();
                let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)
                    .map_err(|error| OperationUncertain(error.into()))?;
                (tx, result)
            }
        };

        let finished = (|| -> Result<OperationReceipt> {
            let outcome = receipt_outcome(result)?;
            let finished_at = Utc::now().to_rfc3339();
            tx.execute(
                "UPDATE case_operations SET status=?2,finished_at=?3,result=?4,error=?5
                 WHERE operation_id=?1",
                params![
                    id,
                    outcome.status,
                    finished_at,
                    outcome.result,
                    outcome.diagnostic.as_ref().or(outcome.error.as_ref())
                ],
            )?;
            let (receipt, _) =
                operation_row(&tx, id)?.context("Operation receipt was not saved")?;
            let mut evidence = arguments["evidence"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .filter(|&record| record > 0)
                .take(MAX_EVIDENCE + 1)
                .collect::<Vec<_>>();
            if let Some(record) = receipt
                .result
                .as_ref()
                .and_then(|value| value["record_id"].as_i64())
            {
                evidence.push(record);
            }
            let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
            let count = receipt
                .result
                .as_ref()
                .and_then(|value| {
                    value["records"]
                        .as_i64()
                        .or_else(|| value["count"].as_i64())
                        .or_else(|| value["id"].as_i64().map(|_| 1))
                })
                .filter(|count| *count >= 0);
            let truncated =
                arguments_truncated || evidence.len() > MAX_EVIDENCE || outcome.truncated;
            let references = serde_json::to_string(&evidence[..evidence.len().min(MAX_EVIDENCE)])?;
            tx.execute(
                "UPDATE activity SET duration_ms=?2,result_count=?3,record_refs=?4,truncated=?5,error=?6
                WHERE id=?1",
                params![activity_id,duration_ms,count,references,truncated,outcome.error],
            )?;
            tx.commit()?;
            Ok(receipt)
        })();
        match kind {
            OperationKind::Sqlite => finished,
            OperationKind::External => finished.map_err(|error| OperationUncertain(error).into()),
        }
    }

    fn with_write_transaction<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if !self.db.is_autocommit() {
            // The caller owns a mutation savepoint and will roll it back on error.
            return run(&self.db);
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let result = run(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    fn with_read_transaction<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if !self.db.is_autocommit() {
            return run(&self.db);
        }
        let tx = self.db.unchecked_transaction()?;
        let result = run(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("Open investigation database {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        let version = schema_version(&db)?;
        ensure!(
            (1..=SCHEMA_VERSION).contains(&version),
            "Unsupported investigation schema version {version}"
        );
        Ok(Self {
            db,
            activity_actor: Cell::default(),
        })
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
        members: &[(i64, i64)],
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
        let ranges = encode_members(members, count)?;
        self.with_write_transaction(|db| {
            db.execute("INSERT INTO classification_memberships(ranges) VALUES (?1)", [ranges])?;
            let membership_id = db.last_insert_rowid();
            db.execute(
                "INSERT INTO classifications(scope,max_batch_id,record_count,status,reason,evidence,actor,membership_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![scope, max_batch_id, count, status, reason, evidence, actor, membership_id],
            )?;
            Ok(db.last_insert_rowid())
        })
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
        self.with_write_transaction(|db| {
            revoke(db, id, actor)?;
            db.execute(
                "INSERT INTO classifications(scope,max_batch_id,record_count,status,reason,evidence,actor,replaces_id,membership_id)
                 SELECT scope, max_batch_id, record_count, ?2, ?3, ?4, ?5, id, membership_id
                 FROM classifications WHERE id=?1",
                params![id, status, reason, evidence, actor],
            )?;
            Ok(db.last_insert_rowid())
        })
    }

    pub fn undo_classification(&self, id: i64, actor: &str) -> Result<()> {
        required(actor, "Actor", 128)?;
        revoke(&self.db, id, actor)
    }

    pub fn classifications(&self) -> Result<Vec<Classification>> {
        self.with_read_transaction(|db| {
            let membership = membership_flag(db)?;
            collect(
                db,
                &format!(
                    "SELECT {CLASSIFICATION_COLUMNS}, {membership} FROM classifications
                     WHERE revoked_at IS NULL ORDER BY id"
                ),
                [],
                classification_row,
            )
        })
    }

    pub fn classification_page(&self, limit: usize, before: Option<i64>) -> Result<Value> {
        validate_before_page(limit, before)?;
        let rows = classification_rows(&self.db, before, i64::try_from(limit + 1)?)?;
        let values = rows
            .into_iter()
            .map(serde_json::to_value)
            .collect::<serde_json::Result<_>>()?;
        Ok(before_page(values, limit))
    }

    pub fn classification_members(&self, id: i64) -> Result<Option<Vec<(i64, i64)>>> {
        let (count, membership_id, ranges) = self.with_read_transaction(|db| {
            let select = if schema_version(db)? == 1 {
                "SELECT record_count,NULL,NULL FROM classifications WHERE id=?1"
            } else {
                "SELECT c.record_count,c.membership_id,m.ranges FROM classifications c
                 LEFT JOIN classification_memberships m ON m.id=c.membership_id WHERE c.id=?1"
            };
            db.query_row(select, [id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })
            .with_context(|| format!("Read members of classification {id}"))
        })?;
        if membership_id.is_none() {
            return Ok(None);
        }
        let ranges = ranges.context("Classification membership is missing")?;
        Ok(Some(decode_members(&ranges, count)?))
    }

    #[cfg(test)]
    pub fn record_finding(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        self.record_finding_with_session(kind, title, body, NodeCitations::records(evidence), None)
    }

    pub(crate) fn record_model_finding(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        citations: NodeCitations<'_>,
        session: &str,
    ) -> Result<i64> {
        self.record_finding_with_session(kind, title, body, citations, Some(session))
    }

    fn record_finding_with_session(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        citations: NodeCitations<'_>,
        session: Option<&str>,
    ) -> Result<i64> {
        validate_finding_kind(kind)?;
        self.record_node("finding", kind, title, body, citations, session)
    }

    #[cfg(test)]
    pub fn record_entity(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        self.record_entity_with_session(kind, title, body, evidence, None)
    }

    pub fn record_model_entity(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
        session: &str,
    ) -> Result<i64> {
        self.record_entity_with_session(kind, title, body, evidence, Some(session))
    }

    fn record_entity_with_session(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        evidence: &[i64],
        session: Option<&str>,
    ) -> Result<i64> {
        required(kind, "Entity kind", 64)?;
        self.record_node(
            "entity",
            kind,
            title,
            body,
            NodeCitations::records(evidence),
            session,
        )
    }

    fn record_node(
        &self,
        category: &str,
        kind: &str,
        title: &str,
        body: &str,
        citations: NodeCitations<'_>,
        session: Option<&str>,
    ) -> Result<i64> {
        required(title, "Title", 512)?;
        bounded(body, "Details", 8192)?;
        let provenance = creator_provenance(session)?;
        let review_status = if session.is_some() {
            "unreviewed"
        } else {
            "reviewed"
        };
        let evidence = evidence_json(citations.records, false)?;
        let explicit_queries =
            merge_citation_ids(&[], citations.queries, "saved query", MAX_QUERY_EVIDENCE)?;
        let query_ids = if category == "finding" && session.is_some() {
            let body_citations = finding_body_citations(body, citations.records)?;
            effective_query_ids(&explicit_queries, &body_citations)?
        } else {
            explicit_queries.clone()
        };
        if category == "finding" {
            validate_finding_support(citations.records, &query_ids)?;
        }
        self.with_write_transaction(|db| {
            validate_saved_query_ids(db, &query_ids)?;
            let query_ids = serde_json::to_string(&query_ids)?;
            if category == "finding" && session.is_some() {
                let duplicate = db
                    .query_row(
                        "SELECT n.id FROM nodes n
                         WHERE n.category='finding' AND n.kind=?1 AND lower(trim(n.title))=lower(trim(?2))
                           AND (EXISTS (SELECT 1 FROM json_each(n.evidence) old
                                        JOIN json_each(?3) new ON old.value=new.value)
                             OR EXISTS (SELECT 1 FROM json_each(n.query_ids) old
                                        JOIN json_each(?4) new ON old.value=new.value))
                         ORDER BY n.id LIMIT 1",
                        params![kind, title, evidence, query_ids],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                if let Some(id) = duplicate {
                    bail!("Finding F{id} already has this title and shares cited evidence. Review it with lia_case_state and update it with lia_edit_node.");
                }
            }
            db.execute(
                "INSERT INTO nodes(category,kind,title,body,evidence,provenance,review_status,model_session,query_ids,explicit_query_ids)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![category, kind, title, body, evidence, provenance, review_status, session, query_ids, serde_json::to_string(&explicit_queries)?],
            )?;
            Ok(db.last_insert_rowid())
        })
    }

    pub(crate) fn node_category(&self, id: i64) -> Result<String> {
        ensure!(id > 0, "Node ID must be positive");
        self.db
            .query_row("SELECT category FROM nodes WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?
            .ok_or_else(|| StateItemNotFound::Node(id).into())
    }

    pub(crate) fn edit_node(
        &self,
        id: i64,
        category: &str,
        edit: NodeEdit<'_>,
        actor: &str,
        validate_records: impl FnOnce(&[i64]) -> Result<()>,
    ) -> Result<Value> {
        ensure!(
            matches!(category, "finding" | "entity"),
            "Node category must be finding or entity"
        );
        ensure!(id > 0, "Node ID must be positive");
        let finding = category == "finding";
        ensure!(
            edit.kind.is_some()
                || edit.title.is_some()
                || edit.body.is_some()
                || !edit.records.is_empty()
                || !edit.queries.is_empty(),
            "Supply a kind, title, body, or evidence to edit a node."
        );
        ensure!(
            finding
                || (edit.kind.is_none()
                    && edit.queries.is_empty()
                    && edit.records.replace.is_none()
                    && edit.records.remove.is_empty()),
            "Only Findings support kind changes, saved query links, and replacing or removing evidence"
        );
        required(actor, "Edit actor", 256)?;
        if let Some(kind) = edit.kind {
            validate_finding_kind(kind)?;
        }
        if let Some(title) = edit.title {
            required(title, "Title", 512)?;
        }
        if let Some(body) = edit.body {
            bounded(body, "Details", 8192)?;
        }

        self.with_write_transaction(|db| {
            let (old_kind, old_title, old_body, old_evidence, old_queries, old_explicit, review):
                (String, String, String, Vec<i64>, Vec<i64>, Vec<i64>, String) = db.query_row(
                &format!("SELECT kind,title,body,evidence,query_ids,coalesce(explicit_query_ids,query_ids),
                          {EFFECTIVE_REVIEW_STATUS} FROM nodes WHERE id=?1 AND category=?2"),
                params![id, category],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, read_json(row, 3)?,
                           read_json(row, 4)?, read_json(row, 5)?, row.get(6)?)),
            ).optional()?.with_context(|| format!("No {category} with ID {id}"))?;
            let kind = edit.kind.unwrap_or(&old_kind);
            let title = edit.title.unwrap_or(&old_title);
            let body = edit.body.unwrap_or(&old_body);
            let evidence = edit.records.apply(&old_evidence, &old_evidence, "evidence record", 'E', MAX_EVIDENCE)?;
            let explicit_queries = edit.queries.apply(&old_explicit, &old_queries, "saved query", 'Q', MAX_QUERY_EVIDENCE)?;
            let query_ids = if finding {
                let body_citations = finding_body_citations(body, &evidence)?;
                for id in &body_citations.ids.queries {
                    ensure!(
                        !edit.queries.remove.contains(id)
                            && (edit.queries.replace.is_none() || explicit_queries.contains(id)),
                        "Finding body still cites [Q{id}]. Update the body when removing or replacing this link."
                    );
                }
                let ids = effective_query_ids(&explicit_queries, &body_citations)?;
                validate_finding_support(&evidence, &ids)?;
                validate_saved_query_ids(db, &ids)?;
                ids
            } else {
                Vec::new()
            };
            validate_records(if finding { &evidence } else { edit.records.add })?;
            let changed = kind != old_kind || title != old_title || body != old_body
                || evidence != old_evidence || query_ids != old_queries || explicit_queries != old_explicit;
            let mut current_review = review.as_str();
            if changed {
                db.execute(
                    "UPDATE nodes SET kind=?2,title=?3,body=?4,evidence=?5,query_ids=?6,explicit_query_ids=?7 WHERE id=?1",
                    params![id,kind,title,body,serde_json::to_string(&evidence)?,
                            serde_json::to_string(&query_ids)?,serde_json::to_string(&explicit_queries)?],
                )?;
                if finding && review != "unreviewed" {
                    db.execute(
                        "INSERT INTO finding_reviews(finding_id,action,actor,reason)
                         VALUES (?1,'reopen',?2,'The finding changed and requires a new review.')",
                        params![id, actor],
                    )?;
                    current_review = "unreviewed";
                }
                record_edit_activity(db, self.activity_actor.get(), &format!("{category}_edited"), &json!({
                    "id":id,"actor":actor,"before":{
                        "kind":old_kind, "title":old_title, "body":old_body,
                        "evidence":old_evidence, "query_ids":old_queries, "explicit_query_ids":old_explicit,
                        "review_status":review,
                    }
                }), &evidence)?;
            }
            let mut result = json!({"id":id, "changed":changed, "evidence_count":evidence.len(),
                                    "review_status":finding.then_some(current_review)});
            if finding {
                result["kind"] = json!(kind);
                result["evidence"] = json!(evidence);
                result["query_ids"] = json!(query_ids);
                result["explicit_query_ids"] = json!(explicit_queries);
            }
            Ok(result)
        })
    }

    pub fn findings(
        &self,
        evidence_ids: Option<&[i64]>,
        limit: usize,
        offset: usize,
        before: Option<i64>,
    ) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let findings = finding_page(&db, evidence_ids, None, None, limit, offset, before)?;
        db.commit()?;
        Ok(findings)
    }

    pub fn finding_page_by_id(&self, id: i64) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let finding = finding_page(&db, None, Some(id), None, 1, 0, None)?;
        db.commit()?;
        Ok(finding)
    }

    pub fn graph_page(
        &self,
        category: &str,
        id: Option<i64>,
        limit: usize,
        before: Option<i64>,
    ) -> Result<Value> {
        validate_before_page(limit, before)?;
        ensure!(
            limit <= MAX_CASE_ITEMS,
            "Graph limit must be 1–{MAX_CASE_ITEMS}"
        );
        ensure!(
            id.is_none_or(|id| id > 0 && before.is_none()),
            "Exact graph ID must be positive and omit the cursor"
        );
        let (filter, position) = match (id, before) {
            (Some(id), None) => ("AND id=?1", Some(id)),
            (None, Some(before)) => ("AND id<?1", Some(before)),
            _ => ("AND ?1 IS NULL", None),
        };
        let params = params![position, i64::try_from(limit + 1)?];
        let mut items = match category {
            "entities" => {
                let columns = node_columns(&self.db)?;
                collect(
                    &self.db,
                    &format!(
                        "SELECT {columns} FROM nodes WHERE category='entity'
                    {filter} ORDER BY id DESC LIMIT ?2"
                    ),
                    params,
                    node_row,
                )?
            }
            "relations" => collect(
                &self.db,
                &format!(
                    "SELECT {RELATION_COLUMNS}, {} FROM relations
                 WHERE true {filter} ORDER BY id DESC LIMIT ?2",
                    creator_columns(&self.db)?
                ),
                params,
                relation_row,
            )?,
            _ => bail!("Graph category must be entities or relations"),
        };
        if let Some(id) = id {
            ensure!(
                !items.is_empty(),
                "Graph entry {id} does not exist in {category}"
            );
        } else {
            let text_key = if category == "entities" {
                "body"
            } else {
                "note"
            };
            for item in &mut items {
                let text = item[text_key]
                    .as_str()
                    .context("Invalid graph entry details")?;
                if text.len() > FINDING_PREVIEW_BYTES {
                    item[text_key] = json!(truncate(text, FINDING_PREVIEW_BYTES));
                    item["details_truncated"] = json!(true);
                }
                if let Some(evidence) = item["evidence"].as_array_mut() {
                    let count = evidence.len();
                    evidence.truncate(10);
                    item["evidence_count"] = json!(count);
                }
            }
        }
        Ok(before_page(items, limit))
    }

    #[cfg(test)]
    pub fn review_finding(
        &self,
        id: i64,
        action: &str,
        actor: &str,
        reason: &str,
    ) -> Result<Value> {
        ensure!(id > 0, "Finding ID must be positive");
        required(actor, "Review actor", 128)?;
        required(reason, "Review reason", 8192)?;
        let status = match action {
            "confirm" => "reviewed",
            "dismiss" => "dismissed",
            "reopen" => "unreviewed",
            _ => bail!("Finding review action must be confirm, dismiss, or reopen"),
        };
        self.with_write_transaction(|db| {
            let previous: String = db
                .query_row(
                    &format!(
                        "SELECT {EFFECTIVE_REVIEW_STATUS} FROM nodes WHERE id=?1 AND category='finding'"
                    ),
                    [id],
                    |row| row.get(0),
                )
                .optional()?
                .with_context(|| format!("Finding {id} does not exist"))?;
            ensure!(
                action != "reopen" || previous != "unreviewed",
                "Finding {id} is already open for review"
            );
            let mut review = db.query_row(
                &format!(
                    "INSERT INTO finding_reviews(finding_id,action,actor,reason) VALUES (?1,?2,?3,?4)
                     RETURNING {REVIEW_COLUMNS}"
                ),
                params![id, action, actor, reason],
                review_row,
            )?;
            review["review_status"] = json!(status);
            Ok(review)
        })
    }

    #[cfg(test)]
    pub fn finding_reviews(&self, id: i64, limit: usize, offset: usize) -> Result<Value> {
        ensure!(id > 0, "Finding ID must be positive");
        ensure!((1..=100).contains(&limit), "Review limit must be 1–100");
        let db = self.db.unchecked_transaction()?;
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=?1 AND category='finding')",
            [id],
            |row| row.get(0),
        )?;
        ensure!(exists, "Finding {id} does not exist");
        let mut items = if schema_version(&db)? >= 3 {
            collect(
                &db,
                &format!(
                    "SELECT {REVIEW_COLUMNS} FROM finding_reviews WHERE finding_id=?1
                     ORDER BY id DESC LIMIT ?2 OFFSET ?3"
                ),
                params![id, i64::try_from(limit + 1)?, i64::try_from(offset)?],
                review_row,
            )?
        } else {
            Vec::new()
        };
        db.commit()?;
        let truncated = items.len() > limit;
        items.truncate(limit);
        Ok(json!({
            "items": items,
            "truncated": truncated,
            "next_offset": truncated.then(|| offset.saturating_add(limit)),
        }))
    }

    pub fn finding_evidence_ids(&self) -> Result<Vec<i64>> {
        collect(
            &self.db,
            "SELECT DISTINCT cited.value
             FROM nodes AS n CROSS JOIN json_each(n.evidence) AS cited
             WHERE n.category='finding' AND cited.type='integer' AND cited.value>0 ORDER BY cited.value",
            [],
            |row| row.get(0),
        )
    }

    pub fn case_state(
        &self,
        evidence_ids: Option<&[i64]>,
        query: CaseStateQuery<'_>,
    ) -> Result<Value> {
        if let Some(id) = query.todo_id {
            ensure!(
                evidence_ids.is_none()
                    && query.finding_id.is_none()
                    && query.text.is_none()
                    && query.offset == 0
                    && query.before.is_none()
                    && query.todo_offset == 0
                    && query.body_offset == 0,
                "Exact to-do selection cannot be combined with other case state filters"
            );
            let mut todo = todo_by_id(&self.db, id)?;
            for field in ["description", "completion_reason"] {
                if let Some(text) = todo[field].as_str()
                    && text.len() > FINDING_PREVIEW_BYTES
                {
                    todo[field] = json!(truncate(text, FINDING_PREVIEW_BYTES));
                    todo[format!("{field}_truncated")] = json!(true);
                }
            }
            return Ok(json!({"todo": todo}));
        }
        ensure!(
            (1..=MAX_CASE_ITEMS).contains(&query.limit),
            "Case state limit must be 1–{MAX_CASE_ITEMS}"
        );
        ensure!(
            query.finding_id.is_some() || query.body_offset == 0,
            "Body offset requires a finding ID"
        );
        let db = self.db.unchecked_transaction()?;
        let mut findings = finding_page(
            &db,
            evidence_ids,
            query.finding_id,
            query.text,
            query.limit,
            query.offset,
            query.before,
        )?;
        if let Some(items) = findings["items"].as_array_mut() {
            for item in items.iter_mut() {
                finding_body_page(item, query.body_offset, query.finding_id.is_some())?;
                if query.finding_id.is_none()
                    && let Some(evidence) = item["evidence"].as_array_mut()
                    && evidence.len() > 10
                {
                    let count = evidence.len();
                    evidence.truncate(10);
                    item["evidence_count"] = json!(count);
                }
            }
            if let Some(id) = query.finding_id
                && let Some(item) = items.first_mut()
                && schema_version(&db)? >= 3
                && let Some(mut review) = latest_finding_review(&db, id)?
            {
                let reason = review["reason"]
                    .as_str()
                    .context("Review reason is not text")?;
                if reason.len() > FINDING_PREVIEW_BYTES {
                    review["reason"] = json!(truncate(reason, FINDING_PREVIEW_BYTES));
                    review["reason_truncated"] = json!(true);
                }
                item["latest_review"] = review;
            }
        }
        let (open_todos, todo_next_offset) = self.open_todos(query.limit, query.todo_offset)?;
        let active_classifications: i64 = db.query_row(
            "SELECT count(*) FROM classifications WHERE revoked_at IS NULL",
            [],
            |row| row.get(0),
        )?;
        db.commit()?;
        Ok(json!({
            "findings": findings,
            "open_todos": open_todos,
            "open_todos_next_offset": todo_next_offset,
            "active_classifications": active_classifications,
        }))
    }

    pub(crate) fn open_todos(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<Value>, Option<usize>)> {
        let mut tasks = collect(
            &self.db,
            "SELECT id,title,status,finding_id FROM todos WHERE status IN ('pending','in_progress')
             ORDER BY id DESC LIMIT ?1 OFFSET ?2",
            params![i64::try_from(limit + 1)?, i64::try_from(offset)?],
            |row| {
                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "title": row.get::<_, String>(1)?,
                    "status": row.get::<_, String>(2)?,
                    "finding_id": row.get::<_, Option<i64>>(3)?,
                }))
            },
        )?;
        let next = (tasks.len() > limit).then(|| offset.saturating_add(limit));
        tasks.truncate(limit);
        Ok((tasks, next))
    }

    #[cfg(test)]
    pub fn record_relation(
        &self,
        from_id: i64,
        to_id: i64,
        kind: &str,
        basis: &str,
        note: &str,
        evidence: &[i64],
    ) -> Result<i64> {
        self.record_relation_with_session(from_id, to_id, kind, basis, note, evidence, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_model_relation(
        &self,
        from_id: i64,
        to_id: i64,
        kind: &str,
        basis: &str,
        note: &str,
        evidence: &[i64],
        session: &str,
    ) -> Result<i64> {
        self.record_relation_with_session(
            from_id,
            to_id,
            kind,
            basis,
            note,
            evidence,
            Some(session),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_relation_with_session(
        &self,
        from_id: i64,
        to_id: i64,
        kind: &str,
        basis: &str,
        note: &str,
        evidence: &[i64],
        session: Option<&str>,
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
        let provenance = creator_provenance(session)?;
        self.db.execute(
            "INSERT INTO relations(from_id,to_id,kind,basis,note,evidence,provenance,model_session)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![from_id, to_id, kind, basis, note, evidence, provenance, session],
        )
        .context("Save relation between existing graph nodes")?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn edit_relation(
        &self,
        id: i64,
        note: Option<&str>,
        evidence: &[i64],
        actor: &str,
    ) -> Result<Value> {
        ensure!(id > 0, "Relation ID must be positive");
        ensure!(
            note.is_some() || !evidence.is_empty(),
            "Supply a note or evidence to edit a relation"
        );
        required(actor, "Edit actor", 256)?;
        if let Some(note) = note {
            bounded(note, "Relation note", 8192)?;
        }
        self.with_write_transaction(|db| {
            let (old_note, old_evidence): (String, Vec<i64>) = db.query_row(
                "SELECT note,evidence FROM relations WHERE id=?1", [id],
                |row| Ok((row.get(0)?, read_json(row, 1)?)),
            ).optional()?.with_context(|| format!("Relation {id} does not exist"))?;
            let note = note.unwrap_or(&old_note);
            let evidence = merge_citation_ids(&old_evidence, evidence, "evidence record", MAX_EVIDENCE)?;
            let note_changed = note != old_note;
            let evidence_changed = evidence != old_evidence;
            let changed = note_changed || evidence_changed;
            if changed {
                db.execute("UPDATE relations SET note=?2,evidence=?3 WHERE id=?1",
                    params![id,note,serde_json::to_string(&evidence)?])?;
                record_edit_activity(db, self.activity_actor.get(), "relation_edited", &json!({"id":id,"actor":actor,"before":{
                    "note":note_changed.then_some(old_note), "evidence":evidence_changed.then_some(old_evidence),
                }}), &evidence)?;
            }
            Ok(json!({"id":id,"changed":changed,"evidence_count":evidence.len()}))
        })
    }

    #[cfg(test)]
    pub fn record_todo(
        &self,
        title: &str,
        description: &str,
        finding_id: Option<i64>,
    ) -> Result<i64> {
        self.record_todo_with_session(title, description, finding_id, None)
    }

    pub fn record_model_todo(
        &self,
        title: &str,
        description: &str,
        finding_id: Option<i64>,
        session: &str,
    ) -> Result<i64> {
        self.record_todo_with_session(title, description, finding_id, Some(session))
    }

    fn record_todo_with_session(
        &self,
        title: &str,
        description: &str,
        finding_id: Option<i64>,
        session: Option<&str>,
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
        let provenance = creator_provenance(session)?;
        self.db.execute(
            "INSERT INTO todos(title,description,finding_id,provenance,model_session) VALUES (?1,?2,?3,?4,?5)",
            params![title, description, finding_id, provenance, session],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    pub fn edit_todo(
        &self,
        id: i64,
        title: Option<&str>,
        description: Option<&str>,
        actor: &str,
    ) -> Result<Value> {
        ensure!(
            title.is_some() || description.is_some(),
            "Supply a title or description to edit a task"
        );
        required(actor, "Edit actor", 256)?;
        if let Some(title) = title {
            required(title, "Title", 512)?;
        }
        if let Some(description) = description {
            bounded(description, "Description", 8192)?;
        }
        self.with_write_transaction(|db| {
            let before = todo_by_id(db, id)?;
            let old_title = before["title"].as_str().context("Invalid saved title")?;
            let old_description = before["description"].as_str().context("Invalid saved description")?;
            let title = title.unwrap_or(old_title);
            let description = description.unwrap_or(old_description);
            let title_changed = title != old_title;
            let description_changed = description != old_description;
            let changed = title_changed || description_changed;
            if changed {
                db.execute(
                    "UPDATE todos SET title=?2,description=?3,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?1",
                    params![id,title,description],
                )?;
                record_edit_activity(db, self.activity_actor.get(), "todo_edited", &json!({"id":id,"actor":actor,"before":{
                    "title":title_changed.then_some(old_title),
                    "description":description_changed.then_some(old_description),
                }}), &[])?;
            }
            Ok(json!({"id":id,"changed":changed,"status":before["status"]}))
        })
    }

    pub fn todo_page(
        &self,
        id: Option<i64>,
        status: Option<&str>,
        limit: usize,
        before: Option<i64>,
    ) -> Result<Value> {
        validate_before_page(limit, before)?;
        if let Some(id) = id {
            ensure!(
                status.is_none() && before.is_none(),
                "Exact to-do selection cannot be combined with status or cursor"
            );
            return Ok(before_page(vec![todo_by_id(&self.db, id)?], limit));
        }
        Ok(before_page(
            todo_rows(&self.db, status, before, limit + 1)?,
            limit,
        ))
    }

    pub fn todo_history(&self, id: i64, limit: usize, before: Option<i64>) -> Result<Value> {
        ensure!(id > 0, "To-do ID must be positive");
        validate_before_page(limit, before)?;
        let db = self.db.unchecked_transaction()?;
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM todos WHERE id=?1)",
            [id],
            |row| row.get(0),
        )?;
        ensure!(exists, StateItemNotFound::Todo(id));
        let cursor = if before.is_some() { "AND id<?3" } else { "" };
        let actor = activity_actor_column(schema_version(&db)?);
        let rows = collect(
            &db,
            &format!(
                "SELECT {ACTIVITY_COLUMNS},{actor} FROM activity
                      WHERE tool=?1 AND json_extract(arguments,'$.id')=?2 {cursor}
                      ORDER BY id DESC LIMIT ?4"
            ),
            params![TODO_CHANGE_TOOL, id, before, i64::try_from(limit + 1)?],
            activity_row,
        )?;
        db.commit()?;
        Ok(before_page(rows, limit))
    }

    pub fn set_todo_status(
        &self,
        id: i64,
        status: &str,
        completion_reason: Option<&str>,
    ) -> Result<()> {
        validate_todo_status(status)?;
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
        ensure!(id > 0, "To-do ID must be positive");
        self.with_write_transaction(|db| {
            let (previous_status, previous_reason): (String, Option<String>) = db
                .query_row(
                    "SELECT status,completion_reason FROM todos WHERE id=?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .ok_or(StateItemNotFound::Todo(id))?;
            db.execute(
                "UPDATE todos SET status=?2, completion_reason=?3, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?1",
                params![id, status, completion_reason],
            )?;
            // Task reasons are already bounded by the state field limit. Preserve the full text
            // of both decisions even when JSON escaping makes it larger than generic tool arguments.
            db.execute(
                "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,actor)
                 VALUES (?1,?2,strftime('%Y-%m-%dT%H:%M:%fZ','now'),0,1,'[]',0,?3)",
                params![TODO_CHANGE_TOOL, json!({
                    "id": id,
                    "previous_status": previous_status,
                    "previous_reason": previous_reason,
                    "status": status,
                    "reason": completion_reason,
                }).to_string(), self.activity_actor.get().as_str()],
            )?;
            Ok(())
        })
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
            "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,error,actor)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                activity.tool, arguments, activity.started_at, activity.duration_ms,
                activity.result_count, references, truncated, error, activity.actor.as_str(),
            ],
        )?;
        Ok(())
    }

    pub fn activity_page(&self, limit: usize, before: Option<i64>) -> Result<Value> {
        self.activity_page_filtered(limit, before, ActivityFilter::All)
    }

    pub(crate) fn activity_page_filtered(
        &self,
        limit: usize,
        before: Option<i64>,
        actor: ActivityFilter,
    ) -> Result<Value> {
        validate_before_page(limit, before)?;
        let rows = activity_rows(&self.db, before, i64::try_from(limit + 1)?, false, actor)?;
        Ok(before_page(rows, limit))
    }

    pub fn record_report(&self, title: &str, markdown: &str) -> Result<i64> {
        insert_report(&self.db, title, markdown)
    }

    pub(crate) fn report_review_checks(&self, path: &str) -> Result<Option<Value>> {
        validate_review_journal_path(path)?;
        if schema_version(&self.db)? < 11 {
            return Ok(None);
        }
        let Some(key) = existing_review_journal_path(&self.db, path, cfg!(windows))? else {
            return Ok(None);
        };
        let stored = self.db.query_row(
            "SELECT CASE WHEN length(CAST(journal AS BLOB))<=?2 THEN journal END
             FROM report_review_checks WHERE draft_path=?1",
            params![key, MAX_REVIEW_JOURNAL_BYTES],
            |row| row.get::<_, Option<String>>(0),
        )?;
        let stored = stored.context("Stored report check journal exceeds the 128 KiB limit")?;
        let journal: Value =
            serde_json::from_str(&stored).context("Read saved report check journal")?;
        ensure!(
            journal.is_object(),
            "Stored report check journal must be an object"
        );
        Ok(Some(journal))
    }

    pub(crate) fn save_report_review_checks(&self, path: &str, journal: &Value) -> Result<()> {
        validate_review_journal_path(path)?;
        ensure!(
            journal.is_object(),
            "Report check journal must be an object"
        );
        let journal = serde_json::to_string(journal)?;
        ensure!(
            journal.len() <= MAX_REVIEW_JOURNAL_BYTES,
            "Report check journal exceeds the 128 KiB limit. The saved checks are still available."
        );
        self.with_write_transaction(|db| {
            let windows = cfg!(windows);
            let existing = existing_review_journal_path(db, path, windows)?;
            if existing.is_none() {
                let count = db.query_row("SELECT count(*) FROM report_review_checks", [], |row| {
                    row.get::<_, i64>(0)
                })?;
                ensure!(
                    count < MAX_REVIEW_JOURNALS,
                    "This case can retain checks for up to {MAX_REVIEW_JOURNALS} report drafts. The saved checks are still available."
                );
            }
            let draft_path = existing.as_deref().unwrap_or(path);
            db.execute(
                "INSERT INTO report_review_checks(draft_path,windows_key,windows_namespace,journal)
                 VALUES (?1,?2,?3,?4)
                 ON CONFLICT(draft_path) DO UPDATE SET journal=excluded.journal,
                     windows_namespace=report_review_checks.windows_namespace OR excluded.windows_namespace
                 WHERE report_review_checks.journal<>excluded.journal
                     OR (NOT report_review_checks.windows_namespace AND excluded.windows_namespace)",
                params![draft_path,draft_path.to_uppercase(),windows,journal],
            )?;
            Ok(())
        })
    }

    #[cfg(test)]
    pub fn report_markdown(&self, id: i64) -> Result<String> {
        self.db
            .query_row("SELECT markdown FROM reports WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .with_context(|| format!("Read report {id}"))
    }

    pub fn report_page(&self, limit: usize, before: Option<i64>) -> Result<Value> {
        validate_before_page(limit, before)?;
        Ok(before_page(
            report_rows(&self.db, false, before, limit + 1)?,
            limit,
        ))
    }

    pub fn report_by_id(&self, id: i64) -> Result<Value> {
        ensure!(id > 0, "Report ID must be positive");
        self.db
            .query_row(
                &format!("SELECT {REPORT_METADATA_COLUMNS},markdown FROM reports WHERE id=?1"),
                [id],
                |row| report_row(row, true),
            )
            .optional()?
            .ok_or_else(|| StateItemNotFound::Report(id).into())
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let mut snapshot = graph_data(&db)?;
        snapshot["counts"] = case_counts(&db)?;
        snapshot["classifications"] = json!(classification_rows(&db, None, MAX_SNAPSHOT_ITEMS)?);
        snapshot["todos"] = json!(todo_rows(
            &db,
            None,
            None,
            usize::try_from(MAX_SNAPSHOT_ITEMS)?
        )?);
        snapshot["activity"] = json!(activity_rows(
            &db,
            None,
            MAX_SNAPSHOT_ITEMS,
            false,
            ActivityFilter::All
        )?);
        snapshot["reports"] = json!(report_rows(
            &db,
            true,
            None,
            usize::try_from(MAX_SNAPSHOT_REPORTS)?
        )?);
        db.commit()?;
        Ok(snapshot)
    }

    pub fn dashboard_snapshot(&self) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let counts = case_counts(&db)?;
        let activity = activity_rows(
            &db,
            None,
            MAX_DASHBOARD_ACTIVITY,
            true,
            ActivityFilter::Investigation,
        )?;
        let metadata_revision = latest_metadata_activity(&db)?;
        // An edit can fall outside the recent activity window between dashboard polls.
        let graph_edit: Option<i64> = db.query_row(
            &format!("SELECT max(id) FROM activity WHERE {GRAPH_EDITS}"),
            [],
            |row| row.get(0),
        )?;
        let open_todos = collect(
            &db,
            "SELECT id,title,status,finding_id,updated_at FROM todos
             WHERE status IN ('pending','in_progress') ORDER BY id DESC LIMIT 5",
            [],
            |row| {
                Ok(json!({
                    "id":row.get::<_, i64>(0)?, "title":row.get::<_, String>(1)?,
                    "status":row.get::<_, String>(2)?, "finding_id":row.get::<_, Option<i64>>(3)?,
                    "updated_at":row.get::<_, String>(4)?,
                }))
            },
        )?;
        db.commit()?;
        Ok(
            json!({"counts":counts,"open_todos":open_todos,"activity":activity,
                   "metadata_revision":metadata_revision,"graph_edit":graph_edit}),
        )
    }

    pub fn dashboard_graph(&self) -> Result<Value> {
        let db = self.db.unchecked_transaction()?;
        let graph = graph_data(&db)?;
        db.commit()?;
        Ok(graph)
    }
}

fn case_counts(db: &Connection) -> Result<Value> {
    let review_count = if schema_version(db)? >= 3 {
        "(SELECT count(*) FROM finding_reviews)"
    } else {
        "0"
    };
    Ok(db.query_row(
        &format!(
            "SELECT
         (SELECT count(*) FROM classifications),
         (SELECT count(*) FROM classifications WHERE revoked_at IS NULL),
         (SELECT count(*) FROM nodes WHERE category='finding'),
         (SELECT count(*) FROM nodes WHERE category='entity'),
         (SELECT count(*) FROM relations),
         (SELECT count(*) FROM todos),
         (SELECT count(*) FROM activity),
         (SELECT count(*) FROM reports),
         {review_count}"
        ),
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
                "finding_reviews": row.get::<_, i64>(8)?,
            }))
        },
    )?)
}

fn graph_data(db: &Connection) -> Result<Value> {
    let findings = nodes(db, "finding")?;
    let entities = nodes(db, "entity")?;
    let relations = collect(
        db,
        &format!(
            "SELECT {RELATION_COLUMNS}, {} FROM relations ORDER BY id DESC LIMIT ?1",
            creator_columns(db)?
        ),
        [MAX_SNAPSHOT_ITEMS],
        relation_row,
    )?;
    Ok(json!({"findings":findings,"entities":entities,"relations":relations}))
}

fn creator_provenance(session: Option<&str>) -> Result<&'static str> {
    if let Some(session) = session {
        required(session, "Model session", 256)?;
        Ok("model")
    } else {
        Ok("analyst")
    }
}

fn creator_columns(db: &Connection) -> Result<&'static str> {
    Ok(if schema_version(db)? >= 5 {
        "provenance,model_session"
    } else {
        "'legacy',NULL"
    })
}

fn backfill_model_creators(db: &Connection) -> Result<()> {
    for (tool, table, target, update) in [
        (
            "entity",
            "nodes",
            "AND nodes.category='entity' AND nodes.provenance<>'model' AND nodes.model_session IS NULL",
            ",review_status='unreviewed'",
        ),
        ("relate", "relations", "", ""),
        ("todo", "todos", "", ""),
    ] {
        // Only a successful creation receipt links the creator to this durable ID.
        // A To-do status change or edit can return the same ID later.
        db.execute(
            &format!("WITH calls AS (
                SELECT json_extract(o.result,'$.id') AS id,
                    CASE WHEN json_type(a.arguments,'$.input._lia_session')='text'
                            AND length(json_extract(a.arguments,'$.input._lia_session')) BETWEEN 1 AND 256
                         THEN json_extract(a.arguments,'$.input._lia_session') END AS session
                FROM case_operations o JOIN activity a ON a.id=o.activity_id AND a.tool=o.tool
                WHERE o.tool=?1 AND o.status='completed'
                    AND json_type(o.result,'$.id')='integer'
                    AND json_extract(a.arguments,'$.operation_id')=o.operation_id
                    AND (?1<>'todo' OR json_extract(a.arguments,'$.input.action')='add')
            ), origins AS (
                SELECT id, CASE WHEN count(*)=1 THEN min(session) END AS session FROM calls GROUP BY id
            )
            UPDATE {table} SET provenance=CASE WHEN origins.session IS NULL THEN 'legacy' ELSE 'model' END,
                   model_session=origins.session {update}
            FROM origins WHERE {table}.id=origins.id {target}"),
            [tool],
        )?;
    }
    Ok(())
}

pub fn validate_operation_id(id: &str) -> Result<()> {
    ensure!(
        (1..=160).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte)),
        "Operation ID must be 1–160 ASCII letters, digits, or _.:- characters"
    );
    Ok(())
}

fn operation_audit_arguments(
    id: &str,
    fields: &Map<String, Value>,
    input_bytes: usize,
) -> Result<Value> {
    if input_bytes <= MAX_OPERATION_AUDIT_INPUT_BYTES {
        return Ok(json!({"operation_id":id,"input":fields}));
    }

    // Keep paths, selectors, IDs and other small fields available when a
    // report body or a work file exceeds the activity budget.
    let mut input = Map::new();
    let mut available = MAX_OPERATION_AUDIT_INPUT_BYTES - 2;
    for (key, value) in fields {
        if key.len() > 256 {
            continue;
        }
        let size = serde_json::to_vec(value)?.len();
        let value = if size <= 2048 {
            value.clone()
        } else {
            json!({"omitted":true,"bytes":size})
        };
        let entry_bytes = serde_json::to_vec(key)?.len() + serde_json::to_vec(&value)?.len() + 2;
        if entry_bytes <= available {
            available -= entry_bytes;
            input.insert(key.clone(), value);
        }
    }
    Ok(
        json!({"operation_id":id,"input":input,"input_bytes":input_bytes,
        "omitted_fields":fields.len() - input.len()}),
    )
}

struct SavedOutcome {
    status: &'static str,
    result: Option<String>,
    error: Option<String>,
    diagnostic: Option<String>,
    truncated: bool,
}

// Failed receipts keep a NULL result. Store retry details with the error and
// continue to display the plain message in Activity.
const WORK_EDIT_DIAGNOSTIC_PREFIX: &str = "work_edit_error_v1:";

fn receipt_outcome(result: Result<Value>) -> Result<SavedOutcome> {
    Ok(match result {
        Ok(value) => {
            let mut encoded = serde_json::to_string(&value)?;
            let truncated = encoded.len() > MAX_RECEIPT_BYTES;
            if truncated {
                let mut summary = json!({"omitted":true, "bytes":encoded.len()});
                for key in [
                    "id",
                    "ref",
                    "path",
                    "sha256",
                    "query_id",
                    "report_id",
                    "finding_id",
                    "todo_id",
                    "inventory_id",
                    "source_id",
                    "record_id",
                    "record_ids",
                    "evidence",
                    "query_ids",
                    "next_tool",
                    "next_args",
                    "next_offset",
                    "next_after_id",
                    "snapshot",
                ] {
                    if let Some(field) = value.get(key)
                        && serde_json::to_string(field)?.len() <= 1024
                    {
                        summary[key] = field.clone();
                    }
                }
                encoded = summary.to_string();
            }
            SavedOutcome {
                status: "completed",
                result: Some(encoded),
                error: None,
                diagnostic: None,
                truncated,
            }
        }
        Err(error) => {
            let status = if error.is::<OperationUncertain>() {
                "uncertain"
            } else {
                "failed"
            };
            let diagnostic = error
                .downcast_ref::<crate::case_files::WorkEditError>()
                .map(|error| format!("{WORK_EDIT_DIAGNOSTIC_PREFIX}{}", error.response()));
            let text = format!("{error:#}");
            let error = truncate(&text, 8192).to_owned();
            SavedOutcome {
                status,
                result: None,
                truncated: error.len() < text.len(),
                error: Some(error),
                diagnostic,
            }
        }
    })
}

fn operation_row(db: &Connection, id: &str) -> Result<Option<(OperationReceipt, String)>> {
    let row = db
        .query_row(
            "SELECT tool,status,started_at,finished_at,result,error,arguments_sha256
         FROM case_operations WHERE operation_id=?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    row.map(
        |(tool, status, started_at, finished_at, result, error, digest)| {
            let status = match status.as_str() {
                "in_progress" => OperationStatus::InProgress,
                "completed" => OperationStatus::Completed,
                "failed" => OperationStatus::Failed,
                "uncertain" => OperationStatus::Uncertain,
                _ => bail!("Invalid saved operation status"),
            };
            let result = result.as_deref().map(serde_json::from_str).transpose()?;
            let diagnostic = if tool == "work_write" && status == OperationStatus::Failed {
                error.as_deref().and_then(|value| {
                    serde_json::from_str::<Value>(value.strip_prefix(WORK_EDIT_DIAGNOSTIC_PREFIX)?)
                        .ok()
                })
            } else {
                None
            };
            let diagnostic_text = |key| diagnostic.as_ref()?.get(key)?.as_str().map(str::to_owned);
            Ok((
                OperationReceipt {
                    operation_id: id.to_owned(),
                    tool,
                    status,
                    started_at,
                    finished_at,
                    result,
                    error: diagnostic_text("error").or(error),
                    code: diagnostic_text("code"),
                    restart_args: diagnostic
                        .and_then(|mut value| value.as_object_mut()?.remove("restart_args")),
                    replayed: false,
                },
                digest,
            ))
        },
    )
    .transpose()
}

fn validate_todo_status(status: &str) -> Result<()> {
    ensure!(
        matches!(status, "pending" | "in_progress" | "completed" | "skipped"),
        "To-do status must be pending, in_progress, completed, or skipped"
    );
    Ok(())
}

fn todo_rows(
    db: &Connection,
    status: Option<&str>,
    before: Option<i64>,
    limit: usize,
) -> Result<Vec<Value>> {
    let filter = match status {
        None => "",
        Some("open") => "AND status IN ('pending','in_progress')",
        Some(status) => {
            validate_todo_status(status)?;
            "AND status=?2"
        }
    };
    let cursor = if before.is_some() { "AND id<?1" } else { "" };
    let creator = creator_columns(db)?;
    collect(
        db,
        &format!(
            "SELECT {TODO_COLUMNS}, {creator} FROM todos WHERE true {cursor} {filter} ORDER BY id DESC LIMIT ?3"
        ),
        params![before, status, i64::try_from(limit)?],
        todo_row,
    )
}

fn todo_by_id(db: &Connection, id: i64) -> Result<Value> {
    ensure!(id > 0, "To-do ID must be positive");
    db.query_row(
        &format!(
            "SELECT {TODO_COLUMNS}, {} FROM todos WHERE id=?1",
            creator_columns(db)?
        ),
        [id],
        todo_row,
    )
    .optional()?
    .ok_or_else(|| StateItemNotFound::Todo(id).into())
}

fn todo_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "title": row.get::<_, String>(1)?,
        "description": row.get::<_, String>(2)?,
        "status": row.get::<_, String>(3)?,
        "finding_id": row.get::<_, Option<i64>>(4)?,
        "completion_reason": row.get::<_, Option<String>>(5)?,
        "created_at": row.get::<_, String>(6)?,
        "updated_at": row.get::<_, String>(7)?,
        "provenance": row.get::<_, String>(8)?,
        "model_session": row.get::<_, Option<String>>(9)?,
    }))
}

fn activity_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "tool": row.get::<_, String>(1)?,
        "arguments": read_json::<Value>(row, 2)?,
        "started_at": row.get::<_, String>(3)?,
        "duration_ms": row.get::<_, i64>(4)?,
        "result_count": row.get::<_, Option<i64>>(5)?,
        "references": read_json::<Vec<i64>>(row, 6)?,
        "truncated": row.get::<_, bool>(7)?,
        "error": row.get::<_, Option<String>>(8)?,
        "actor": row.get::<_, String>(9)?,
    }))
}

fn activity_actor_column(version: i64) -> &'static str {
    if version >= 8 {
        "activity.actor"
    } else {
        LEGACY_ACTIVITY_ACTOR
    }
}

fn activity_rows(
    db: &Connection,
    before: Option<i64>,
    limit: i64,
    compact: bool,
    filter: ActivityFilter,
) -> Result<Vec<Value>> {
    let version = schema_version(db)?;
    let actor = activity_actor_column(version);
    let actor_filter = filter.predicate();
    let has_operations = version >= 4;
    let (operation_columns, operation_join) = if has_operations {
        (
            "o.operation_id,o.status,o.finished_at",
            ACTIVITY_OPERATIONS_JOIN,
        )
    } else {
        ("NULL,NULL,NULL", "")
    };
    let result_id = if has_operations && !compact {
        ACTIVITY_RESULT_ID
    } else {
        "NULL"
    };
    let columns = if compact {
        "id,tool,'null',started_at,duration_ms,result_count,'[]',truncated,
         CASE WHEN length(error)>384 THEN substr(error,1,384)||'…' ELSE error END"
    } else {
        ACTIVITY_COLUMNS
    };
    let cursor = if before.is_some() {
        "activity.id < ?1"
    } else {
        "?1 IS NULL"
    };
    collect(
        db,
        &format!(
            "SELECT {columns},{actor},{operation_columns},{result_id}
                  FROM activity {operation_join} WHERE {cursor} AND ({actor}) {actor_filter}
                  ORDER BY activity.id DESC LIMIT ?2"
        ),
        params![before, limit],
        |row| {
            let mut item = activity_row(row)?;
            if let Some(id) = row.get::<_, Option<String>>(10)? {
                item["operation"] = json!({"id":id,"status":row.get::<_, String>(11)?,
                    "finished_at":row.get::<_, Option<String>>(12)?});
            }
            if let Some(id) = row.get::<_, Option<i64>>(13)?.filter(|id| *id > 0) {
                item["result"] = match item["tool"].as_str() {
                    Some("save_report" | "finalize_report") => json!({"report_id":id}),
                    Some("query" | "count" | "group") => json!({"query_id":id}),
                    _ => json!({"id":id}),
                };
            }
            if compact {
                let object = item.as_object_mut().expect("activity is a JSON object");
                object.remove("arguments");
                object.remove("references");
            }
            Ok(item)
        },
    )
}

fn latest_metadata_activity(db: &Connection) -> Result<Option<i64>> {
    let (join, completed) = if schema_version(db)? >= 4 {
        (
            ACTIVITY_OPERATIONS_JOIN,
            "AND (o.status IS NULL OR o.status='completed')",
        )
    } else {
        ("", "")
    };
    Ok(db
        .query_row(
            &format!(
                "SELECT activity.id FROM activity {join}
                  WHERE {SOURCE_METADATA_ACTIVITY} {completed} ORDER BY activity.id DESC LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?)
}

fn report_rows(
    db: &Connection,
    include_markdown: bool,
    before: Option<i64>,
    limit: usize,
) -> Result<Vec<Value>> {
    let markdown = if include_markdown { ",markdown" } else { "" };
    let cursor = if before.is_some() { "WHERE id<?1" } else { "" };
    collect(
        db,
        &format!(
            "SELECT {REPORT_METADATA_COLUMNS}{markdown} FROM reports {cursor} ORDER BY id DESC LIMIT ?2"
        ),
        params![before, i64::try_from(limit)?],
        |row| report_row(row, include_markdown),
    )
}

fn report_row(row: &Row<'_>, include_markdown: bool) -> rusqlite::Result<Value> {
    let mut report = json!({
        "id": row.get::<_, i64>(0)?,
        "title": row.get::<_, String>(1)?,
        "created_at": row.get::<_, String>(2)?,
    });
    if include_markdown {
        report["markdown"] = json!(row.get::<_, String>(3)?);
    }
    Ok(report)
}

fn validate_before_page(limit: usize, before: Option<i64>) -> Result<()> {
    ensure!((1..=100).contains(&limit), "Page limit must be 1–100");
    ensure!(
        before.is_none_or(|id| id > 0),
        "Page cursor must be positive"
    );
    Ok(())
}

fn before_page(mut items: Vec<Value>, limit: usize) -> Value {
    let truncated = items.len() > limit;
    items.truncate(limit);
    let next_before = items
        .last()
        .filter(|_| truncated)
        .and_then(|item| item["id"].as_i64());
    json!({"items": items, "truncated": truncated, "next_before": next_before})
}

fn insert_report(db: &Connection, title: &str, markdown: &str) -> Result<i64> {
    required(title, "Title", 512)?;
    required(
        markdown,
        "Report Markdown and publication metadata",
        MAX_STORED_REPORT_BYTES,
    )?;
    db.execute(
        "INSERT INTO reports(title,markdown) VALUES (?1,?2)",
        params![title, markdown],
    )?;
    Ok(db.last_insert_rowid())
}

fn schema_version(db: &Connection) -> Result<i64> {
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn encode_saved_query(payload: &Value) -> Result<String> {
    let payload = serde_json::to_string(payload)?;
    ensure!(
        payload.len() <= MAX_AGGREGATE_BYTES,
        SavedQueryLimit::CaptureBytes
    );
    Ok(payload)
}

fn has_aggregate_scope(payload: &Value) -> bool {
    payload["selector"].is_object()
        && payload["revision"]
            .as_object()
            .is_some_and(|fields| !fields.is_empty())
        && payload["measurement"].is_object()
}

fn encode_aggregate(
    mut payload: Value,
    result_count: i64,
    complete: bool,
) -> Result<(String, [u8; 32])> {
    payload.sort_all_objects();
    let payload = encode_saved_query(&payload)?;
    let mut hash = Sha256::new();
    hash.update(result_count.to_be_bytes());
    hash.update([u8::from(complete)]);
    hash.update(payload.as_bytes());
    Ok((payload, hash.finalize().into()))
}

fn insert_saved_query(
    db: &Connection,
    kind: &str,
    captured_at: DateTime<Utc>,
    result_count: i64,
    complete: bool,
    payload: &str,
) -> Result<i64> {
    let bytes = i64::try_from(payload.len())?;
    let (count, stored): (i64, i64) = db.query_row(
        "SELECT count(*), coalesce(sum(payload_bytes),0) FROM saved_queries",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        count < MAX_SAVED_AGGREGATES && stored.saturating_add(bytes) <= MAX_AGGREGATE_STORAGE_BYTES,
        SavedQueryLimit::Capacity
    );
    db.execute(
        "INSERT INTO saved_queries(kind,captured_at,result_count,complete,payload,payload_bytes)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            kind,
            captured_at.to_rfc3339(),
            result_count,
            complete,
            payload,
            bytes
        ],
    )?;
    Ok(db.last_insert_rowid())
}

fn index_existing_aggregates(db: &Connection) -> Result<()> {
    // Examine bounded old captures once. Never rewrite their payloads or IDs.
    let mut read = db.prepare(
        "SELECT id,kind,result_count,complete,payload FROM saved_queries
         WHERE kind IN ('count','group') AND payload_bytes<=?1
           AND length(CAST(payload AS BLOB))<=?1
         ORDER BY id LIMIT ?2",
    )?;
    let mut rows = read.query(params![MAX_AGGREGATE_BYTES, MAX_SAVED_AGGREGATES])?;
    let mut index = db.prepare(
        "INSERT INTO saved_aggregate_keys(kind,fingerprint,query_id) VALUES (?1,?2,?3)
         ON CONFLICT(kind,fingerprint) DO NOTHING",
    )?;
    while let Some(row) = rows.next()? {
        let raw: String = row.get(4)?;
        let Ok(payload) = serde_json::from_str(&raw) else {
            continue;
        };
        if !has_aggregate_scope(&payload) {
            continue;
        }
        let Ok((_, fingerprint)) = encode_aggregate(payload, row.get(2)?, row.get(3)?) else {
            continue;
        };
        index.execute(params![
            row.get::<_, String>(1)?,
            fingerprint.as_slice(),
            row.get::<_, i64>(0)?,
        ])?;
    }
    Ok(())
}

fn membership_flag(db: &Connection) -> Result<&'static str> {
    Ok(if schema_version(db)? == 1 {
        "0"
    } else {
        "membership_id IS NOT NULL"
    })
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

// Store each positive inclusive interval as the gap after the previous end
// and its length minus one. Dense sets can occupy just a few bytes.
fn encode_members(members: &[(i64, i64)], expected_count: i64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut previous = 0;
    let mut count = 0;
    for &(start, end) in members {
        ensure!(
            start > previous && end >= start,
            "Classification member ranges must be sorted and disjoint"
        );
        let span = end - start;
        push_varint(&mut bytes, u64::try_from(start - previous - 1)?);
        push_varint(&mut bytes, u64::try_from(span)?);
        previous = end;
        count += span + 1;
    }
    ensure!(
        count == expected_count,
        "Classification count does not match its recorded members"
    );
    Ok(bytes)
}

fn decode_members(mut bytes: &[u8], expected_count: i64) -> Result<Vec<(i64, i64)>> {
    let mut ranges = Vec::new();
    let mut previous = 0_i64;
    let mut count = 0;
    while !bytes.is_empty() {
        let gap = i64::try_from(take_varint(&mut bytes)?)?;
        let span = i64::try_from(take_varint(&mut bytes)?)?;
        let start = previous
            .checked_add(gap)
            .and_then(|value| value.checked_add(1))
            .context("Invalid stored classification member range")?;
        let end = start
            .checked_add(span)
            .context("Invalid stored classification member range")?;
        count += span + 1;
        ranges.push((start, end));
        previous = end;
    }
    ensure!(
        count == expected_count,
        "Stored classification membership does not match its record count"
    );
    Ok(ranges)
}

fn push_varint(bytes: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        bytes.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
}

fn take_varint(bytes: &mut &[u8]) -> Result<u64> {
    let mut value = 0;
    for shift in (0..=63).step_by(7) {
        let (&byte, tail) = bytes
            .split_first()
            .context("Incomplete classification member range")?;
        *bytes = tail;
        ensure!(
            shift < 63 || byte <= 1,
            "Invalid classification member range"
        );
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    bail!("Invalid classification member range")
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
        membership_frozen: row.get(12)?,
    })
}

fn classification_rows(
    db: &Connection,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<Classification>> {
    let membership = membership_flag(db)?;
    let cursor = if before.is_some() {
        "id < ?1"
    } else {
        "?1 IS NULL"
    };
    collect(
        db,
        &format!(
            "SELECT {CLASSIFICATION_COLUMNS}, {membership} FROM classifications
             WHERE {cursor} ORDER BY id DESC LIMIT ?2"
        ),
        params![before, limit],
        classification_row,
    )
}

fn nodes(db: &Connection, category: &str) -> Result<Vec<Value>> {
    let columns = node_columns(db)?;
    collect(
        db,
        &format!("SELECT {columns} FROM nodes WHERE category=?1 ORDER BY id DESC LIMIT ?2"),
        params![category, MAX_SNAPSHOT_ITEMS],
        node_row,
    )
}

fn node_columns(db: &Connection) -> Result<String> {
    let version = schema_version(db)?;
    let mut columns = match version {
        1 => "id,kind,title,body,evidence,created_at,'legacy','unreviewed',NULL".to_owned(),
        2 => "id,kind,title,body,evidence,created_at,provenance,review_status,model_session"
            .to_owned(),
        _ => format!(
            "id,kind,title,body,evidence,created_at,provenance,{EFFECTIVE_REVIEW_STATUS},model_session"
        ),
    };
    columns.push_str(if version >= 7 { ",query_ids" } else { ",'[]'" });
    Ok(columns)
}

fn review_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "finding_id": row.get::<_, i64>(1)?,
        "action": row.get::<_, String>(2)?,
        "actor": row.get::<_, String>(3)?,
        "reason": row.get::<_, String>(4)?,
        "created_at": row.get::<_, String>(5)?,
    }))
}

fn latest_finding_review(db: &Connection, id: i64) -> Result<Option<Value>> {
    Ok(db
        .query_row(
            &format!(
                "SELECT {REVIEW_COLUMNS} FROM finding_reviews WHERE finding_id=?1 ORDER BY id DESC LIMIT 1"
            ),
            [id],
            review_row,
        )
        .optional()?)
}

fn node_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "kind": row.get::<_, String>(1)?,
        "title": row.get::<_, String>(2)?,
        "body": row.get::<_, String>(3)?,
        "evidence": read_json::<Vec<i64>>(row, 4)?,
        "created_at": row.get::<_, String>(5)?,
        "provenance": row.get::<_, String>(6)?,
        "review_status": row.get::<_, String>(7)?,
        "model_session": row.get::<_, Option<String>>(8)?,
        "query_ids": read_json::<Vec<i64>>(row, 9)?,
    }))
}

fn relation_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "from_id": row.get::<_, i64>(1)?,
        "to_id": row.get::<_, i64>(2)?,
        "kind": row.get::<_, String>(3)?,
        "basis": row.get::<_, String>(4)?,
        "note": row.get::<_, String>(5)?,
        "evidence": read_json::<Vec<i64>>(row, 6)?,
        "created_at": row.get::<_, String>(7)?,
        "provenance": row.get::<_, String>(8)?,
        "model_session": row.get::<_, Option<String>>(9)?,
    }))
}

fn finding_page(
    db: &Connection,
    evidence_ids: Option<&[i64]>,
    id: Option<i64>,
    text: Option<&str>,
    limit: usize,
    offset: usize,
    before: Option<i64>,
) -> Result<Value> {
    ensure!((1..=100).contains(&limit), "Finding limit must be 1–100");
    ensure!(id.is_none_or(|id| id > 0), "Finding ID must be positive");
    ensure!(
        before.is_none_or(|id| id > 0),
        "Finding cursor must be positive"
    );
    ensure!(
        before.is_none() || offset == 0,
        "Finding cursor cannot be combined with an offset"
    );
    ensure!(
        id.is_none() || (offset == 0 && before.is_none()),
        "Finding list pagination does not apply to an exact finding ID"
    );
    if let Some(text) = text {
        required(text, "Finding search text", 1024)?;
    }
    if let Some(ids) = evidence_ids {
        ensure!(
            ids.iter().all(|id| *id > 0),
            "Evidence record IDs must be positive"
        );
    }
    let filter = evidence_ids.map(serde_json::to_string).transpose()?;
    let columns = node_columns(db)?;
    let id_filter = match (id, before) {
        (Some(_), _) => "AND id=?2",
        (_, Some(_)) => "AND id<?2",
        _ => "",
    };
    let mut items = collect(
        db,
        &format!(
            "SELECT {columns} FROM nodes WHERE category='finding' AND
             (?1 IS NULL OR EXISTS(
               SELECT 1 FROM json_each(nodes.evidence) AS cited
               WHERE cited.value IN (SELECT value FROM json_each(?1))
             )) {id_filter}
             AND (?3 IS NULL OR instr(lower(title),lower(?3))>0 OR instr(lower(body),lower(?3))>0)
             ORDER BY id DESC LIMIT ?4 OFFSET ?5"
        ),
        params![
            filter,
            id.or(before),
            text,
            i64::try_from(limit + 1)?,
            i64::try_from(offset)?
        ],
        node_row,
    )?;
    let truncated = items.len() > limit;
    items.truncate(limit);
    let next_before = items
        .last()
        .filter(|_| truncated)
        .and_then(|item| item["id"].as_i64());
    Ok(json!({
        "items": items,
        "truncated": truncated,
        "next_offset": (truncated && before.is_none()).then(|| offset.saturating_add(limit)),
        "next_before": next_before,
    }))
}

fn finding_body_page(item: &mut Value, offset: usize, exact: bool) -> Result<()> {
    let body = item["body"].as_str().context("Finding body is not text")?;
    ensure!(
        body.is_char_boundary(offset),
        "Finding body offset must be a UTF-8 boundary within the body"
    );
    let preview = truncate(&body[offset..], FINDING_PREVIEW_BYTES);
    let end = offset + preview.len();
    let truncated = end < body.len();
    if offset != 0 || truncated {
        item["body"] = json!(preview);
    }
    if truncated {
        item["body_truncated"] = json!(true);
    }
    if exact {
        item["body_offset"] = json!(offset);
        item["body_next_offset"] = json!(truncated.then_some(end));
    }
    Ok(())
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

fn check_citation_ids(ids: &[i64], label: &str, max: usize) -> Result<()> {
    ensure!(ids.len() <= max, "At most {max} {label} IDs are allowed");
    ensure!(ids.iter().all(|&id| id > 0), "{label} IDs must be positive");
    Ok(())
}

fn merge_citation_ids(before: &[i64], extra: &[i64], label: &str, max: usize) -> Result<Vec<i64>> {
    check_citation_ids(extra, label, max)?;
    let mut ids = before.to_vec();
    for &id in extra {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    check_citation_ids(&ids, label, max)?;
    Ok(ids)
}

fn validate_finding_kind(kind: &str) -> Result<()> {
    ensure!(
        matches!(kind, "fact" | "hypothesis" | "finding" | "evidence"),
        "Finding kind must be fact, hypothesis, finding, or evidence"
    );
    Ok(())
}

fn validate_finding_support(evidence: &[i64], queries: &[i64]) -> Result<()> {
    ensure!(
        !evidence.is_empty() || !queries.is_empty(),
        "A Finding needs at least one evidence record or saved query."
    );
    Ok(())
}

fn finding_body_citations(body: &str, evidence: &[i64]) -> Result<Citations> {
    let citations = Citations::parse_visible(body)?;
    if let Some(id) = citations
        .ids
        .evidence
        .iter()
        .find(|id| !evidence.contains(id))
    {
        bail!(
            "Finding body cites [E{id}], which is missing from evidence. Update the body or include the record."
        );
    }
    Ok(citations)
}

fn effective_query_ids(explicit: &[i64], citations: &Citations) -> Result<Vec<i64>> {
    let from_body: Vec<i64> = citations.ids.queries.iter().copied().collect();
    merge_citation_ids(explicit, &from_body, "saved query", MAX_QUERY_EVIDENCE)
}

fn validate_saved_query_ids(db: &Connection, ids: &[i64]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut find = db.prepare_cached("SELECT EXISTS(SELECT 1 FROM saved_queries WHERE id=?1)")?;
    for &id in ids {
        ensure!(
            find.query_row([id], |row| row.get::<_, bool>(0))?,
            StateItemNotFound::SavedQuery(id)
        );
    }
    Ok(())
}

fn record_edit_activity(
    db: &Connection,
    actor: ActivityActor,
    tool: &str,
    details: &Value,
    evidence: &[i64],
) -> Result<()> {
    // Previous values are restricted by the investigation fields' own limits.
    // Keeping them intact allows a later investigator to reconstruct the edit.
    db.execute(
        "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated,actor)
         VALUES (?1,?2,strftime('%Y-%m-%dT%H:%M:%fZ','now'),0,1,?3,0,?4)",
        params![tool, serde_json::to_string(details)?, serde_json::to_string(evidence)?, actor.as_str()],
    )?;
    Ok(())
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

fn validate_review_journal_path(path: &str) -> Result<()> {
    bounded(path, "Report draft path", 1024)?;
    ensure!(
        path.ends_with(".md")
            && !path.contains(['\\', ':'])
            && !path.chars().any(char::is_control)
            && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "Use a relative Markdown draft path in case work files"
    );
    Ok(())
}

fn existing_review_journal_path(
    db: &Connection,
    path: &str,
    windows: bool,
) -> Result<Option<String>> {
    // Keep the original spelling in portable cases and recognize Windows aliases,
    // including when a Windows-authored case moves across platforms.
    let (draft_path, count): (Option<String>, i64) = db.query_row(
        "SELECT min(draft_path),count(*) FROM report_review_checks
         WHERE draft_path=?1 OR (windows_key=?2 AND (?3 OR windows_namespace))",
        params![path, path.to_uppercase(), windows],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        count <= 1,
        "Multiple saved report check journals refer to this draft path"
    );
    Ok(draft_path)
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
        db.execute_batch(ADD_MEMBERSHIPS_AND_PROVENANCE)?;
        db.execute_batch(ADD_FINDING_REVIEWS)?;
        db.execute_batch(ADD_CASE_OPERATIONS)?;
        db.execute_batch(ADD_RECORD_PROVENANCE)?;
        db.execute_batch(ADD_SAVED_QUERIES)?;
        db.execute_batch(ADD_FINDING_QUERY_EVIDENCE)?;
        db.execute_batch(ADD_ACTIVITY_ACTORS)?;
        db.execute_batch(ADD_FINDING_EXPLICIT_QUERY_IDS)?;
        db.execute_batch(ADD_SAVED_AGGREGATE_KEYS)?;
        db.execute_batch(ADD_REPORT_REVIEW_CHECKS)?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(State {
            db,
            activity_actor: Cell::default(),
        })
    }

    #[test]
    fn report_check_journal_survives_reopen_and_follows_operation_transactions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let state = State::open(&path)?;
        let report = state.record_report("Existing case report", "# Published view")?;
        state
            .db
            .execute_batch("DROP TABLE report_review_checks; PRAGMA user_version=10;")?;
        drop(state);

        let old = State::open_read_only(&path)?;
        assert!(old.report_review_checks("daily/review.md")?.is_none());
        assert_eq!(old.report_markdown(report)?, "# Published view");
        drop(old);

        let state = State::open(&path)?;
        assert_eq!(schema_version(&state.db)?, SCHEMA_VERSION);
        let draft = "daily/review.md";
        let failed = json!({
            "draft_sha256":"first","checks":[{"id":1,"status":"mismatch","expected":2,"observed":1}],
        });
        state.save_report_review_checks(draft, &failed)?;
        drop(state);
        let state = State::open(&path)?;
        assert_eq!(state.report_review_checks(draft)?, Some(failed.clone()));
        let corrected = json!({
            "draft_sha256":"second","checks":[{"id":1,"status":"match","expected":1,"observed":1}],
            "history":[failed["checks"][0]],
        });
        let aborted = state.run_operation(
            "fixture.review-abort",
            "report_review",
            &json!({"path":draft}),
            OperationKind::Sqlite,
            || {
                state.save_report_review_checks(draft, &corrected)?;
                bail!("Fixture rolls back an attempted correction");
            },
        )?;
        assert_eq!(aborted.status, OperationStatus::Failed);
        assert_eq!(state.report_review_checks(draft)?, Some(failed));
        state.save_report_review_checks(draft, &corrected)?;
        drop(state);
        let reopened = State::open_read_only(&path)?;
        assert_eq!(reopened.report_review_checks(draft)?, Some(corrected));
        assert!(reopened.report_review_checks("other.md")?.is_none());
        assert_eq!(reopened.report_markdown(report)?, "# Published view");
        Ok(())
    }

    #[test]
    fn report_check_journal_refuses_oversize_or_excess_drafts_without_eviction() -> Result<()> {
        let state = in_memory()?;
        let draft = "review.md";
        let original = json!({"checks":[{"id":1,"status":"mismatch"}]});
        state.save_report_review_checks(draft, &original)?;
        assert!(
            state
                .save_report_review_checks("../review.md", &original)
                .is_err()
        );
        assert!(state.save_report_review_checks(draft, &json!([])).is_err());
        assert!(
            state
                .save_report_review_checks(
                    draft,
                    &json!({"oversized":"x".repeat(MAX_REVIEW_JOURNAL_BYTES)}),
                )
                .unwrap_err()
                .to_string()
                .contains("128 KiB")
        );
        assert_eq!(state.report_review_checks(draft)?, Some(original.clone()));

        state.with_write_transaction(|_| {
            for index in 1..MAX_REVIEW_JOURNALS {
                state.save_report_review_checks(&format!("draft-{index}.md"), &original)?;
            }
            Ok(())
        })?;
        assert!(
            state
                .save_report_review_checks("overflow.md", &original)
                .is_err()
        );
        let correction = json!({"checks":[{"id":1,"status":"match"}],"history":original["checks"]});
        state.save_report_review_checks(draft, &correction)?;
        assert_eq!(state.report_review_checks(draft)?, Some(correction));
        assert_eq!(state.report_review_checks("draft-1.md")?, Some(original));
        Ok(())
    }

    #[test]
    fn report_check_journal_recognizes_windows_aliases_and_rejects_ambiguity() -> Result<()> {
        let state = in_memory()?;
        let path = "Daily/Review.md";
        let pending = json!({"checks":[{"id":1,"status":"mismatch"}]});
        state.save_report_review_checks(path, &pending)?;
        assert_eq!(
            existing_review_journal_path(&state.db, "daily/review.md", true)?.as_deref(),
            Some(path)
        );
        state
            .db
            .execute("UPDATE report_review_checks SET windows_namespace=1", [])?;
        assert_eq!(
            state.report_review_checks("daily/review.md")?,
            Some(pending)
        );
        state.db.execute(
            "INSERT INTO report_review_checks(draft_path,windows_key,windows_namespace,journal)
             VALUES ('daily/review.md','DAILY/REVIEW.MD',0,'{}')",
            [],
        )?;
        assert!(existing_review_journal_path(&state.db, "daily/review.md", true).is_err());
        assert!(state.report_review_checks("daily/review.md").is_err());
        Ok(())
    }

    fn aggregate_fixture() -> Value {
        json!({
            "selector":{"source":1,"field":"result"},
            "revision":{"max_batch_id":12,"classifications":null},
            "measurement":{
                "start_offset":0,"items":[{"key":"valid","count":7}],
                "more_uncaptured_buckets":true,"omitted":{"unavailable_records":1},
            },
        })
    }

    #[test]
    fn saved_aggregate_reuses_only_the_same_measurement_and_preserves_its_time() -> Result<()> {
        let state = in_memory()?;
        let first_time = Utc::now();
        let later = first_time + chrono::Duration::minutes(5);
        let capture = aggregate_fixture();
        let (id, saved_time) = state.save_aggregate("group", first_time, 1, false, &capture)?;
        assert_eq!(saved_time, first_time);
        assert_eq!(
            state.save_aggregate("group", later, 1, false, &capture)?,
            (id, first_time)
        );
        assert_eq!(state.saved_query(id)?["payload"], capture);

        for (part, key, value) in [
            ("selector", "source", json!(2)),
            ("revision", "max_batch_id", json!(13)),
            ("measurement", "start_offset", json!(10)),
            ("measurement", "items", json!([{"key":"valid","count":8}])),
            ("measurement", "more_uncaptured_buckets", json!(false)),
            ("measurement", "omitted", json!({})),
        ] {
            let mut distinct = capture.clone();
            distinct[part][key] = value;
            let (new_id, new_time) = state.save_aggregate("group", later, 1, false, &distinct)?;
            assert_ne!(id, new_id);
            assert_eq!(new_time, later);
        }
        assert_ne!(
            state.save_aggregate("count", later, 1, false, &capture)?.0,
            id
        );
        assert_ne!(
            state.save_aggregate("group", later, 2, false, &capture)?.0,
            id
        );
        assert_ne!(
            state.save_aggregate("group", later, 1, true, &capture)?.0,
            id
        );
        let query1 = state.save_query("query", first_time, 1, true, &capture)?;
        let query2 = state.save_query("query", later, 1, true, &capture)?;
        assert_ne!(query1, query2);
        Ok(())
    }

    #[test]
    fn aggregate_key_rolls_back_with_receipt_and_reuse_survives_capacity() -> Result<()> {
        let state = in_memory()?;
        let capture = aggregate_fixture();
        let first_time = Utc::now();
        let receipt = state.run_operation(
            "failed.capture",
            "count",
            &json!({}),
            OperationKind::Sqlite,
            || {
                state.save_aggregate("count", first_time, 7, false, &capture)?;
                bail!("Fixture aborts capture");
            },
        )?;
        assert_eq!(receipt.status, OperationStatus::Failed);
        assert_eq!(state.saved_queries(1, None)?["items"], json!([]));
        let (id, _) = state.save_aggregate("count", first_time, 7, false, &capture)?;
        state.db.execute(
            "WITH RECURSIVE rows(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM rows WHERE n<?1)
             INSERT INTO saved_queries(kind,captured_at,result_count,complete,payload,payload_bytes)
             SELECT 'query',?2,1,1,'{}',2 FROM rows",
            params![MAX_SAVED_AGGREGATES - 1, first_time.to_rfc3339()],
        )?;
        assert_eq!(
            state.save_aggregate("count", Utc::now(), 7, false, &capture)?,
            (id, first_time)
        );
        let error = state
            .save_aggregate("count", Utc::now(), 6, false, &capture)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<SavedQueryLimit>(),
            Some(SavedQueryLimit::Capacity)
        ));
        let mut oversized = capture;
        oversized["measurement"]["fixture"] = json!("a".repeat(MAX_AGGREGATE_BYTES));
        let error = state
            .save_aggregate("group", Utc::now(), 6, false, &oversized)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<SavedQueryLimit>(),
            Some(SavedQueryLimit::CaptureBytes)
        ));
        Ok(())
    }

    #[test]
    fn aggregate_index_upgrade_reuses_exact_old_captures_and_keeps_duplicate_ids() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let capture = aggregate_fixture();
        let first_time = Utc::now();
        let later = first_time + chrono::Duration::minutes(5);
        let old = State::open(&path)?;
        let first = old.save_query("group", first_time, 1, false, &capture)?;
        let duplicate = old.save_query("group", later, 1, false, &capture)?;
        let mut no_revision = capture.clone();
        no_revision["revision"] = Value::Null;
        let unknown_scope = old.save_query("group", later, 1, false, &no_revision)?;
        let query = old.save_query("query", first_time, 1, false, &capture)?;
        old.db
            .execute_batch("DROP TABLE report_review_checks; DROP TABLE saved_aggregate_keys; PRAGMA user_version=9;")?;
        drop(old);

        let read = State::open_read_only(&path)?;
        let original = read.saved_queries(10, None)?;
        drop(read);

        let state = State::open(&path)?;
        assert_eq!(schema_version(&state.db)?, SCHEMA_VERSION);
        assert_eq!(state.saved_queries(10, None)?, original);
        assert_eq!(
            state.save_aggregate("group", later, 1, false, &capture)?,
            (first, first_time)
        );
        assert_eq!(
            state.saved_query(duplicate)?["captured_at"],
            later.to_rfc3339()
        );
        assert_eq!(state.saved_query(unknown_scope)?["payload"], no_revision);
        assert_eq!(state.saved_query(query)?["payload"], capture);
        let keys: i64 =
            state
                .db
                .query_row("SELECT count(*) FROM saved_aggregate_keys", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(keys, 1);
        Ok(())
    }

    #[test]
    fn a_model_finding_with_the_same_title_kind_and_shared_evidence_points_to_the_existing_node()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = State::open(&directory.path().join("investigation.sqlite"))?;
        let first = state.record_model_finding(
            "fact",
            "Account added",
            "Observed the account change.",
            NodeCitations::records(&[7]),
            "session-1",
        )?;
        let repeated = state
            .record_model_finding(
                "fact",
                "account added",
                "The same change after more review.",
                NodeCitations::records(&[7, 8]),
                "session-2",
            )
            .unwrap_err();
        assert!(repeated.to_string().contains(&format!("Finding F{first}")));
        assert!(repeated.to_string().contains("lia_edit_node"));
        let separate = state.record_model_finding(
            "fact",
            "Account added",
            "A separate change.",
            NodeCitations::records(&[9]),
            "session-2",
        )?;
        assert_ne!(first, separate);
        Ok(())
    }

    #[test]
    fn finding_corrections_keep_prior_values_and_reconcile_implicit_and_explicit_links()
    -> Result<()> {
        let state = in_memory()?;
        let explicit = state.save_query("count", Utc::now(), 1, true, &json!({}))?;
        let inferred = state.save_query("count", Utc::now(), 2, true, &json!({}))?;
        let old_body = format!("Compared [E7] with [Q{inferred}]. `[Q999]` is a literal.");
        let finding = state.record_model_finding(
            "fact",
            "Original observation",
            &old_body,
            NodeCitations {
                records: &[7, 8],
                queries: &[explicit],
            },
            "fixture",
        )?;
        state.review_finding(finding, "confirm", "analyst", "Checked original values")?;
        let original = state.finding_page_by_id(finding)?;
        assert_eq!(
            original["items"][0]["query_ids"],
            json!([explicit, inferred])
        );

        for (edit, marker) in [
            (
                NodeEdit {
                    records: CitationEdit {
                        remove: &[7],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                "[E7]".to_owned(),
            ),
            (
                NodeEdit {
                    queries: CitationEdit {
                        remove: &[inferred],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                format!("[Q{inferred}]"),
            ),
        ] {
            let error = state
                .edit_node(finding, "finding", edit, "pi:fixture", |_| Ok(()))
                .unwrap_err();
            assert!(error.to_string().contains(&marker));
            assert_eq!(state.finding_page_by_id(finding)?, original);
        }
        let corrected = state.edit_node(
            finding,
            "finding",
            NodeEdit {
                kind: Some("hypothesis"),
                title: Some("Limited observation"),
                body: Some("Only [E8] supports the narrower observation."),
                records: CitationEdit {
                    replace: Some(&[8]),
                    ..Default::default()
                },
                ..Default::default()
            },
            "pi:fixture",
            |ids| {
                assert_eq!(ids, &[8]);
                Ok(())
            },
        )?;
        assert_eq!(corrected["id"], finding);
        assert_eq!(corrected["kind"], "hypothesis");
        assert_eq!(corrected["review_status"], "unreviewed");
        assert_eq!(corrected["evidence"], json!([8]));
        assert_eq!(corrected["query_ids"], json!([explicit]));
        assert_eq!(corrected["explicit_query_ids"], json!([explicit]));
        let history = state.activity_page(10, None)?;
        assert_eq!(history["items"][0]["tool"], "finding_edited");
        assert_eq!(
            state.dashboard_snapshot()?["graph_edit"],
            history["items"][0]["id"]
        );
        assert_eq!(
            history["items"][0]["arguments"]["before"],
            json!({
                "kind":"fact", "title":"Original observation", "body":old_body,
                "evidence":[7,8], "query_ids":[explicit,inferred], "explicit_query_ids":[explicit],
                "review_status":"reviewed",
            })
        );
        assert_eq!(
            state.finding_reviews(finding, 10, 0)?["items"][0]["action"],
            "reopen"
        );
        let removed = state.edit_node(
            finding,
            "finding",
            NodeEdit {
                queries: CitationEdit {
                    remove: &[explicit],
                    ..Default::default()
                },
                ..Default::default()
            },
            "pi:fixture",
            |_| Ok(()),
        )?;
        assert_eq!(removed["query_ids"], json!([]));
        assert!(
            state
                .edit_node(
                    finding,
                    "finding",
                    NodeEdit {
                        body: Some("Unsupported assertion"),
                        records: CitationEdit {
                            replace: Some(&[]),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    "pi:fixture",
                    |_| Ok(()),
                )
                .unwrap_err()
                .to_string()
                .contains("at least one evidence record or saved query")
        );
        Ok(())
    }

    #[test]
    fn pre_v9_finding_links_remain_explicit_after_body_edit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let state = State::open(&path)?;
        let query = state.save_query("count", Utc::now(), 1, true, &json!({}))?;
        let finding = state.record_model_finding(
            "fact",
            "Old finding",
            &format!("Previously cited [Q{query}]."),
            NodeCitations {
                records: &[7],
                queries: &[query],
            },
            "fixture",
        )?;
        state.db.execute_batch(
            "DROP TABLE report_review_checks;
             DROP TABLE saved_aggregate_keys;
             ALTER TABLE nodes DROP COLUMN explicit_query_ids;
             PRAGMA user_version=8;",
        )?;
        drop(state);
        let old = State::open_read_only(&path)?;
        assert_eq!(
            old.finding_page_by_id(finding)?["items"][0]["query_ids"],
            json!([query])
        );
        drop(old);
        let state = State::open(&path)?;
        let revised = state.edit_node(
            finding,
            "finding",
            NodeEdit {
                body: Some("Corrected old prose."),
                ..Default::default()
            },
            "pi:fixture",
            |_| Ok(()),
        )?;
        assert_eq!(revised["query_ids"], json!([query]));
        assert_eq!(revised["explicit_query_ids"], json!([query]));
        Ok(())
    }

    #[test]
    fn task_pages_and_dashboard_find_old_open_tasks_and_exact_model_detail() -> Result<()> {
        let state = in_memory()?;
        let description = "€".repeat(500);
        let first = state.record_todo("Check historical window", &description, None)?;
        let second = state.record_todo("Verify matching record", "", None)?;
        state.set_todo_status(second, "in_progress", None)?;
        for id in 0..MAX_SNAPSHOT_ITEMS {
            let task = state.record_todo(&format!("Closed {id}"), "", None)?;
            state.set_todo_status(task, "completed", Some("Checked"))?;
        }

        let snapshot = state.snapshot()?;
        assert!(snapshot.get("open_todos").is_none());
        assert_eq!(snapshot["counts"]["todos"], 102);
        assert!(
            snapshot["todos"]
                .as_array()
                .unwrap()
                .iter()
                .all(|todo| todo["status"] == "completed")
        );
        let browser = state.dashboard_snapshot()?;
        assert_eq!(browser["open_todos"][0]["id"], second);
        assert_eq!(browser["open_todos"][1]["id"], first);

        let page = state.todo_page(None, Some("open"), 1, None)?;
        assert_eq!(page["items"][0]["id"], second);
        assert_eq!(page["next_before"], second);
        state.record_todo("Newly opened", "", None)?;
        let tail = state.todo_page(None, Some("open"), 1, page["next_before"].as_i64())?;
        assert_eq!(tail["items"][0]["id"], first);
        assert_eq!(tail["next_before"], Value::Null);
        assert_eq!(
            state.todo_page(Some(first), None, 1, None)?["items"][0]["description"],
            description
        );
        assert!(state.todo_page(Some(first), Some("open"), 1, None).is_err());
        assert!(state.todo_page(None, Some("unknown"), 1, None).is_err());
        assert!(
            state
                .todo_page(Some(i64::MAX), None, 1, None)
                .unwrap_err()
                .is::<StateItemNotFound>()
        );

        let exact = state.case_state(
            None,
            CaseStateQuery {
                todo_id: Some(first),
                ..Default::default()
            },
        )?;
        assert_eq!(exact["todo"]["description"], "€".repeat(341));
        assert_eq!(exact["todo"]["description_truncated"], true);
        assert!(exact.get("findings").is_none());
        assert!(
            state
                .case_state(
                    Some(&[1]),
                    CaseStateQuery {
                        todo_id: Some(first),
                        ..Default::default()
                    }
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn task_status_and_full_reasons_commit_with_history() -> Result<()> {
        let state = in_memory()?;
        let first = state.record_todo("Recheck an earlier decision", "", None)?;
        let reason = "\u{0001}".repeat(8192);
        state.set_todo_status(first, "skipped", Some(&reason))?;
        let second = state.record_todo("Independent task", "", None)?;
        state.set_todo_status(second, "completed", Some("Unrelated"))?;
        state.set_todo_status(first, "pending", None)?;
        let page = state.todo_history(first, 1, None)?;
        assert_eq!(page["items"][0]["arguments"]["previous_reason"], reason);
        assert_eq!(page["items"][0]["arguments"]["status"], "pending");
        assert_eq!(page["items"][0]["truncated"], false);
        let tail = state.todo_history(first, 1, page["next_before"].as_i64())?;
        assert_eq!(tail["items"][0]["arguments"]["reason"], reason);
        assert_eq!(tail["items"][0]["arguments"]["status"], "skipped");
        assert_eq!(tail["next_before"], Value::Null);

        state.db.execute_batch(
            "CREATE TRIGGER reject_audit BEFORE INSERT ON activity
             BEGIN SELECT RAISE(ABORT,'audit failed'); END;",
        )?;
        assert!(
            state
                .set_todo_status(first, "completed", Some("Evidence checked"))
                .is_err()
        );
        assert_eq!(
            state.todo_page(Some(first), None, 1, None)?["items"][0]["status"],
            "pending"
        );
        assert_eq!(
            state.todo_history(first, 10, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        Ok(())
    }

    #[test]
    fn report_listing_omits_markdown_and_preserves_old_report_lookup() -> Result<()> {
        let state = in_memory()?;
        let old = state.record_report("Original", "Original body")?;
        for i in 0..MAX_SNAPSHOT_REPORTS {
            state.record_report(&format!("Progress {i}"), "Progress body")?;
        }
        let snapshot = state.snapshot()?;
        assert_eq!(snapshot["reports"][0]["markdown"], "Progress body");
        let browser = state.dashboard_snapshot()?;
        assert_eq!(browser["counts"]["reports"], MAX_SNAPSHOT_REPORTS + 1);
        assert!(browser.get("reports").is_none());
        let first_page = state.report_page(usize::try_from(MAX_SNAPSHOT_REPORTS)?, None)?;
        assert!(first_page["items"][0].get("markdown").is_none());
        assert_eq!(
            state.report_page(1, first_page["next_before"].as_i64())?["items"][0]["id"],
            old
        );
        assert_eq!(state.report_by_id(old)?["markdown"], "Original body");
        assert_eq!(state.report_markdown(old)?, "Original body");
        assert!(
            state
                .report_by_id(i64::MAX)
                .unwrap_err()
                .is::<StateItemNotFound>()
        );
        Ok(())
    }

    #[test]
    fn dashboard_poll_keeps_large_case_details_out_of_the_summary() -> Result<()> {
        let state = in_memory()?;
        let body = "synthetic investigation body\n".repeat(280);
        let finding = state.record_finding("fact", "Finding", &body, &[1])?;
        let entity = state.record_entity("account", "Entity", &body, &[1])?;
        state.record_relation(finding, entity, "related_to", "observed", &body, &[1])?;
        state.record_todo("Review evidence", &body, Some(finding))?;
        state.record_report("Old report", &body)?;
        let save_decision = || {
            state.record_classification(
                &json!({"id":1}),
                1,
                1,
                "undetermined",
                &body,
                &[1],
                "fixture",
                &[(1, 1)],
            )
        };
        let older = save_decision()?;
        save_decision()?;
        let page = state.classification_page(1, None)?;
        assert_eq!(page["items"][0]["reason"], body);
        assert_eq!(page["items"][0]["membership_frozen"], true);
        save_decision()?;
        assert_eq!(
            state.classification_page(1, page["next_before"].as_i64())?["items"][0]["id"],
            older
        );

        let log = |tool, arguments: &Value, error| {
            state.record_activity(Activity {
                tool,
                actor: ActivityActor::Analyst,
                arguments,
                started_at: "2026-10-10T00:00:00Z",
                duration_ms: 5,
                result_count: None,
                references: &[1],
                truncated: false,
                error,
            })
        };
        log("inventory", &json!({"paths":["synthetic-input"]}), None)?;
        let discovery_id = state.db.last_insert_rowid();
        for _ in 0..MAX_DASHBOARD_ACTIVITY {
            log("query", &json!({"text":body}), None)?;
        }
        log(
            "inventory",
            &json!({"_lia_session":"fixture", "offset":0}),
            None,
        )?;
        log("import", &json!({"paths":["fixture-missing"]}), Some(&body))?;
        let browser = state.dashboard_snapshot()?;
        assert_eq!(browser["metadata_revision"], discovery_id);
        assert!(browser["open_todos"][0].get("description").is_none());
        assert!(browser["activity"][0].get("arguments").is_none());
        assert!(browser["activity"][0].get("references").is_none());
        assert!(
            browser["activity"][0]["error"]
                .as_str()
                .unwrap()
                .ends_with('…')
        );
        for key in [
            "classifications",
            "findings",
            "entities",
            "relations",
            "reports",
            "todos",
        ] {
            assert!(browser.get(key).is_none(), "unexpected {key}");
        }
        let snapshot = state.snapshot()?;
        assert_eq!(snapshot["activity"][0]["error"], body);
        assert_eq!(snapshot["todos"][0]["description"], body);
        assert_eq!(snapshot["reports"][0]["markdown"], body);
        assert_eq!(state.activity_page(1, None)?["items"][0]["error"], body);
        let graph = state.dashboard_graph()?;
        assert_eq!(graph["findings"], snapshot["findings"]);
        assert_eq!(graph["entities"], snapshot["entities"]);
        assert_eq!(graph["relations"], snapshot["relations"]);
        assert!(serde_json::to_vec(&browser)?.len() < serde_json::to_vec(&snapshot)?.len() / 20);
        state.run_operation(
            "sources.a",
            "index_source",
            &json!({"id":7}),
            OperationKind::External,
            || {
                assert_eq!(
                    state.dashboard_snapshot()?["metadata_revision"],
                    discovery_id
                );
                Ok(json!({"id":7}))
            },
        )?;
        assert!(
            state.dashboard_snapshot()?["metadata_revision"]
                .as_i64()
                .unwrap()
                > discovery_id
        );
        Ok(())
    }

    #[test]
    fn oversized_receipt_keeps_saved_result_ids_and_completed_status() -> Result<()> {
        let state = in_memory()?;
        let operation = "query.large";
        let receipt = state.run_operation(
            operation,
            "query",
            &json!({"save":true,"private_argument":"input only"}),
            OperationKind::Sqlite,
            || {
                Ok(json!({
                    "query_id": 7,
                    "evidence": [1, 2],
                    "next_after_id": 2,
                    "items": ["x".repeat(MAX_RECEIPT_BYTES)],
                }))
            },
        )?;
        assert_eq!(receipt.status, OperationStatus::Completed);
        let result = receipt.result.as_ref().unwrap();
        assert_eq!(result["omitted"], true);
        assert!(result["bytes"].as_u64().unwrap() > MAX_RECEIPT_BYTES as u64);
        assert_eq!(result["query_id"], 7);
        assert_eq!(result["evidence"], json!([1, 2]));
        assert_eq!(result["next_after_id"], 2);
        assert!(result.get("items").is_none());
        assert!(result.get("private_argument").is_none());
        let looked_up = state.operation(operation)?.unwrap();
        assert_eq!(looked_up.status, OperationStatus::Completed);
        assert_eq!(looked_up.result, receipt.result);
        Ok(())
    }

    #[test]
    fn receipt_and_sqlite_mutation_commit_once_and_roll_back_together() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let state = State::open(&path)?;
        let args = json!({"z": "fixture", "a": 3});
        let task = state.record_todo("Check synthetic record", "Corroborate evidence", None)?;
        let saved = state.run_operation(
            "task.complete",
            "todo_set",
            &args,
            OperationKind::Sqlite,
            || {
                state.set_todo_status(task, "completed", Some("Proof was verified"))?;
                Ok(json!({"id":task}))
            },
        )?;
        assert_eq!(saved.status, OperationStatus::Completed);
        assert_eq!(saved.result, Some(json!({"id":task})));
        drop(state);

        let state = State::open(&path)?;
        let replayed = state.run_operation(
            "task.complete",
            "todo_set",
            &json!({"a":3,"z":"fixture"}),
            OperationKind::Sqlite,
            || panic!("durable operation was run again"),
        )?;
        assert!(replayed.replayed);
        assert_eq!(replayed.result, saved.result);
        assert_eq!(
            state.todo_history(task, 10, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            state
                .run_operation(
                    "task.complete",
                    "todo_set",
                    &json!({"a":4}),
                    OperationKind::Sqlite,
                    || panic!("conflicting operation ran")
                )
                .unwrap_err()
                .is::<OperationConflict>()
        );

        let failure =
            state.run_operation("task.bad", "todo_set", &args, OperationKind::Sqlite, || {
                state.set_todo_status(task, "pending", None)?;
                bail!("injected error after SQLite mutation")
            })?;
        assert_eq!(failure.status, OperationStatus::Failed);
        assert_eq!(
            state.todo_page(Some(task), None, 1, None)?["items"][0]["status"],
            "completed"
        );
        assert_eq!(
            state.todo_history(task, 10, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let activity = state.activity_page(2, None)?;
        assert_eq!(
            activity["items"][0]["arguments"]["operation_id"],
            "task.bad"
        );
        assert_eq!(activity["items"][0]["operation"]["status"], "failed");
        assert!(activity["items"][0]["operation"]["finished_at"].is_string());
        assert_eq!(
            activity["items"][0]["error"],
            "injected error after SQLite mutation"
        );
        let older = state.activity_page(2, activity["next_before"].as_i64())?;
        assert_eq!(older["items"].as_array().unwrap().len(), 1);
        for _ in 0..MAX_DASHBOARD_ACTIVITY {
            state.record_activity(Activity {
                tool: "fixture-query",
                actor: ActivityActor::Analyst,
                arguments: &json!({"operation_id":"task.bad"}),
                started_at: "2026-10-10T00:00:00Z",
                duration_ms: 0,
                result_count: None,
                references: &[],
                truncated: false,
                error: None,
            })?;
        }
        let browser = state.dashboard_snapshot()?;
        assert_eq!(
            browser["activity"].as_array().unwrap().len() as i64,
            MAX_DASHBOARD_ACTIVITY
        );
        assert!(browser["activity"][0].get("operation").is_none());
        assert_eq!(
            state.snapshot()?["activity"].as_array().unwrap().len() as i64,
            MAX_DASHBOARD_ACTIVITY + 3
        );
        Ok(())
    }

    #[test]
    fn activity_exposes_only_result_ids_from_saved_receipts() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = State::open(&directory.path().join("investigation.sqlite"))?;
        state.run_operation(
            "fixture.finding",
            "finding",
            &json!({"title":"Fixture Finding"}),
            OperationKind::Sqlite,
            || Ok(json!({"id":7,"body":"private finding body"})),
        )?;
        state.run_operation(
            "fixture.report",
            "save_report",
            &json!({"path":"fixture.md"}),
            OperationKind::External,
            || Ok(json!({"id":9,"markdown":"private report Markdown"})),
        )?;
        state.run_operation(
            "fixture.read",
            "inspect_source",
            &json!({"id":1}),
            OperationKind::External,
            || Ok(json!({"id":1,"text":"private log content"})),
        )?;

        let first = state.activity_page(2, None)?;
        assert!(first["items"][0].get("result").is_none());
        assert_eq!(first["items"][1]["result"], json!({"report_id":9}));
        let older = state.activity_page(2, first["next_before"].as_i64())?;
        assert_eq!(older["items"][0]["result"], json!({"id":7}));
        for entry in state.dashboard_snapshot()?["activity"].as_array().unwrap() {
            assert!(entry.get("result").is_none());
        }
        Ok(())
    }

    #[test]
    fn activity_actor_filters_preserve_pages_and_nested_mutations() -> Result<()> {
        let state = in_memory()?;
        let task = state.record_todo("Check fixture", "", None)?;
        state.run_operation_as(
            "model.todo",
            "todo",
            &json!({"action":"set", "id":task}),
            ActivityActor::Model,
            OperationKind::Sqlite,
            || {
                state.set_todo_status(task, "completed", Some("Fixture verified"))?;
                Ok(json!({"id":task}))
            },
        )?;
        state.record_activity(Activity {
            tool: "case_state",
            actor: ActivityActor::Runtime,
            arguments: &json!({"limit":3}),
            started_at: "2026-10-10T00:00:00Z",
            duration_ms: 1,
            result_count: None,
            references: &[],
            truncated: false,
            error: None,
        })?;
        state.set_todo_status(task, "pending", None)?;

        let page = state.activity_page_filtered(1, None, ActivityFilter::Investigation)?;
        assert_eq!(page["items"][0]["actor"], "analyst");
        let older = state.activity_page_filtered(
            5,
            page["next_before"].as_i64(),
            ActivityFilter::Investigation,
        )?;
        assert_eq!(older["items"].as_array().unwrap().len(), 2);
        assert_eq!(older["items"][0]["tool"], "todo_set");
        assert_eq!(older["items"][0]["actor"], "model");
        assert_eq!(older["items"][1]["actor"], "model");
        let runtime = state.activity_page_filtered(5, None, ActivityFilter::Runtime)?;
        assert_eq!(runtime["items"].as_array().unwrap().len(), 1);
        assert_eq!(runtime["items"][0]["tool"], "case_state");
        assert_eq!(
            state.activity_page(5, None)?["items"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            state.todo_history(task, 5, None)?["items"][1]["actor"],
            "model"
        );
        let recent = state.dashboard_snapshot()?["activity"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(recent.len(), 3);
        assert!(recent.iter().all(|row| row["actor"] != "runtime"));
        Ok(())
    }

    #[test]
    fn activity_actor_upgrade_preserves_ambiguous_history_as_legacy() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let db = Connection::open(&path)?;
        for schema in [
            SCHEMA,
            ADD_MEMBERSHIPS_AND_PROVENANCE,
            ADD_FINDING_REVIEWS,
            ADD_CASE_OPERATIONS,
            ADD_RECORD_PROVENANCE,
            ADD_SAVED_QUERIES,
            ADD_FINDING_QUERY_EVIDENCE,
        ] {
            db.execute_batch(schema)?;
        }
        for (tool, arguments) in [
            ("query", json!({"_lia_session":"fixture-session"})),
            ("case_state", json!({"_lia_session":"fixture-session"})),
            (
                "finding",
                json!({"input":{"_lia_session":"fixture-session"}}),
            ),
            ("query", json!({})),
        ] {
            db.execute(
                "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated)
                 VALUES (?1,?2,'2026-10-10T00:00:00Z',0,0,'[]',0)",
                params![tool, arguments.to_string()],
            )?;
        }
        db.pragma_update(None, "user_version", 7)?;
        drop(db);

        let before = State::open_read_only(&path)?.activity_page(5, None)?;
        let state = State::open(&path)?;
        let after = state.activity_page(5, None)?;
        assert_eq!(before, after);
        let actors = after["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["actor"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actors, ["legacy", "model", "legacy", "model"]);
        Ok(())
    }

    #[test]
    fn failed_work_edit_keeps_copyable_recovery_in_its_receipt() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let db = directory.path().join("investigation.sqlite");
        let state = State::open(&db)?;
        let args = json!({"path":"fixture.md"});
        let receipt = state.run_operation(
            "work.edit",
            "work_write",
            &args,
            OperationKind::External,
            || Err(crate::case_files::WorkEditError::changed_revision("fixture.md").into()),
        )?;
        assert_eq!(receipt.status, OperationStatus::Failed);
        assert!(receipt.result.is_none());
        assert_eq!(receipt.code.as_deref(), Some("work_revision_changed"));
        assert_eq!(receipt.restart_args.as_ref().unwrap()["start_line"], 1);
        assert_eq!(
            state.activity_page(1, None)?["items"][0]["error"],
            json!(receipt.error)
        );
        drop(state);

        let state = State::open(&db)?;
        let replay = state.run_operation(
            "work.edit",
            "work_write",
            &args,
            OperationKind::External,
            || panic!("a saved failed operation should replay its receipt"),
        )?;
        assert!(replay.replayed);
        assert_eq!(replay.status, OperationStatus::Failed);
        assert_eq!(replay.code, receipt.code);
        assert_eq!(replay.restart_args, receipt.restart_args);
        Ok(())
    }

    #[test]
    fn external_effect_with_failed_acknowledgment_is_left_uncertain_and_cannot_replay() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let db = directory.path().join("investigation.sqlite");
        let side_effect = directory.path().join("fixture-report.md");
        let state = State::open(&db)?;
        state.db.execute_batch(
            "CREATE TRIGGER reject_receipt BEFORE UPDATE ON case_operations
            BEGIN SELECT RAISE(ABORT, 'receipt write failed'); END;",
        )?;
        let args = json!({"path":"fixture-report.md","scope":{"source":17},
            "finding_ids":[8,9],"markdown":"synthetic written report\n".repeat(2048)});
        let error = state
            .run_operation(
                "report.export",
                "save_report",
                &args,
                OperationKind::External,
                || {
                    let reader = State::open_read_only(&db)?;
                    assert_eq!(
                        reader.operation("report.export")?.unwrap().status,
                        OperationStatus::InProgress
                    );
                    let page = reader.activity_page(1, None)?;
                    let activity = &page["items"][0];
                    assert_eq!(activity["arguments"]["input"]["path"], "fixture-report.md");
                    assert_eq!(
                        activity["arguments"]["input"]["scope"],
                        json!({"source":17})
                    );
                    assert_eq!(activity["arguments"]["input"]["finding_ids"], json!([8, 9]));
                    assert_eq!(activity["arguments"]["input"]["markdown"]["omitted"], true);
                    assert_eq!(activity["truncated"], true);
                    let operation =
                        json!({"id":"report.export","status":"in_progress","finished_at":null});
                    assert_eq!(activity["operation"], operation);
                    assert_eq!(
                        reader.dashboard_snapshot()?["activity"][0]["operation"],
                        operation
                    );
                    std::fs::write(&side_effect, "# Report fixture")?;
                    Ok(json!({"path":"fixture-report.md"}))
                },
            )
            .unwrap_err();
        assert!(error.is::<OperationUncertain>());
        state.db.execute_batch("DROP TRIGGER reject_receipt")?;
        drop(state);

        let state = State::open(&db)?;
        let record = state.run_operation(
            "report.export",
            "save_report",
            &args,
            OperationKind::External,
            || panic!("uncertain operation was rerun"),
        )?;
        assert_eq!(record.status, OperationStatus::InProgress);
        assert!(record.replayed);
        let activity = state.activity_page(100, None)?;
        assert_eq!(activity["items"].as_array().unwrap().len(), 1);
        assert_eq!(activity["items"][0]["operation"]["status"], "in_progress");
        assert_eq!(std::fs::read_to_string(&side_effect)?, "# Report fixture");
        Ok(())
    }

    #[test]
    fn case_edits_keep_identity_citations_and_prior_review_history() -> Result<()> {
        let state = in_memory()?;
        let title = "Analyst observation";
        let original_body = format!("Original interpretation {}", "€".repeat(500));
        let finding = state.record_finding("fact", title, &original_body, &[7])?;
        let entity = state.record_entity(
            "account",
            "Synthetic account",
            "Original account context",
            &[],
        )?;
        let relation = state.record_relation(
            finding,
            entity,
            "supports",
            "observed",
            "Old relationship note",
            &[7],
        )?;
        let task = state.record_todo(
            "Revisit this finding",
            "Verify the original evidence",
            Some(finding),
        )?;
        state.review_finding(
            finding,
            "confirm",
            "analyst",
            "Original confirmed independently",
        )?;
        state.set_todo_status(task, "completed", Some("Original task complete"))?;

        let result = state.run_operation(
            "case.revision.a",
            "edit_node",
            &json!({"id":finding}),
            OperationKind::Sqlite,
            || {
                state.edit_node(
                    finding,
                    "finding",
                    NodeEdit {
                        body: Some("Updated body"),
                        records: CitationEdit {
                            add: &[8, 7],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    "pi:fixture",
                    |_| Ok(()),
                )
            },
        )?;
        assert_eq!(result.status, OperationStatus::Completed);
        assert_eq!(
            result.result.as_ref().unwrap()["review_status"],
            "unreviewed"
        );
        let updated = state.finding_page_by_id(finding)?;
        assert_eq!(updated["items"][0]["body"], "Updated body");
        assert_eq!(updated["items"][0]["provenance"], "analyst");
        assert_eq!(updated["items"][0]["evidence"], json!([7, 8]));
        let history = state.finding_reviews(finding, 10, 0)?;
        assert_eq!(history["items"][0]["action"], "reopen");
        assert_eq!(history["items"][1]["action"], "confirm");
        let saved = state.activity_page(10, None)?;
        assert_eq!(
            saved["items"][0]["arguments"]["before"]["body"],
            original_body
        );
        assert_eq!(
            state.edit_node(
                finding,
                "finding",
                NodeEdit {
                    records: CitationEdit {
                        add: &[7],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                "pi:fixture",
                |_| Ok(()),
            )?["changed"],
            false
        );
        assert!(
            state
                .edit_node(
                    finding,
                    "entity",
                    NodeEdit {
                        title: Some("wrong category"),
                        ..Default::default()
                    },
                    "pi:fixture",
                    |_| Ok(()),
                )
                .is_err()
        );

        state.edit_node(
            entity,
            "entity",
            NodeEdit {
                title: Some("Updated account"),
                body: Some(&original_body),
                records: CitationEdit {
                    add: &[8],
                    ..Default::default()
                },
                ..Default::default()
            },
            "pi:fixture",
            |_| Ok(()),
        )?;
        state.edit_relation(
            relation,
            Some("Updated relationship note"),
            &[8],
            "pi:fixture",
        )?;
        state.edit_todo(task, None, Some("Different scope note"), "pi:fixture")?;
        let graph = state.graph_page("entities", None, 1, None)?;
        assert_eq!(graph["items"][0]["details_truncated"], true);
        let entity_detail = state.graph_page("entities", Some(entity), 1, None)?;
        assert_eq!(entity_detail["items"][0]["body"], original_body);
        let relation_detail = state.graph_page("relations", Some(relation), 1, None)?;
        assert_eq!(relation_detail["items"][0]["from_id"], finding);
        assert_eq!(relation_detail["items"][0]["to_id"], entity);
        assert_eq!(relation_detail["items"][0]["evidence"], json!([7, 8]));
        let task_detail = state.todo_page(Some(task), None, 1, None)?;
        assert_eq!(task_detail["items"][0]["finding_id"], finding);
        assert_eq!(
            task_detail["items"][0]["completion_reason"],
            "Original task complete"
        );
        Ok(())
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
            &[(2, 6), (10, 10)],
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
        assert!(active[0].membership_frozen);
        let members = Some(vec![(2, 6), (10, 10)]);
        assert_eq!(state.classification_members(original)?, members);
        assert_eq!(state.classification_members(revision)?, members);
        let membership_count: i64 = state.db.query_row(
            "SELECT count(*) FROM classification_memberships",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(membership_count, 1);

        state.undo_classification(revision, "reviewer")?;
        let saved = state.snapshot()?;
        assert_eq!(saved["counts"]["active_classifications"], 0);
        assert_eq!(saved["counts"]["classifications"], 2);
        assert_eq!(saved["classifications"][1]["revoked_by"], "reviewer");
        Ok(())
    }

    #[test]
    fn classification_status_reads_compose_with_atomic_receipts() -> Result<()> {
        let state = in_memory()?;
        let original = state.record_classification(
            &json!({"source":1}),
            1,
            2,
            "undetermined",
            "Initial decision",
            &[1],
            "analyst",
            &[(1, 2)],
        )?;
        let request = json!({"classification":["undetermined"]});
        let saved = state.run_operation(
            "classify.followup",
            "classify",
            &request,
            OperationKind::Sqlite,
            || {
                let active = state.classifications()?;
                assert_eq!(active.len(), 1);
                assert_eq!(active[0].id, original);
                let members = state
                    .classification_members(original)?
                    .context("Frozen members")?;
                let id = state.record_classification(
                    &request,
                    1,
                    2,
                    "benign",
                    "Verified prior uncertainty",
                    &[1],
                    "fixture",
                    &members,
                )?;
                Ok(json!({"id":id}))
            },
        )?;
        assert_eq!(saved.status, OperationStatus::Completed);
        assert_eq!(state.classifications()?.len(), 2);
        assert_eq!(
            state.classification_members(saved.result.unwrap()["id"].as_i64().unwrap())?,
            Some(vec![(1, 2)])
        );
        Ok(())
    }

    #[test]
    fn membership_round_trips_sparse_and_large_ranges() -> Result<()> {
        let members = [(1, 1_000_000), (1_000_002, 1_000_002), (i64::MAX, i64::MAX)];
        let packed = encode_members(&members, 1_000_002)?;
        assert!(packed.len() <= 20);
        assert_eq!(decode_members(&packed, 1_000_002)?, members);
        assert!(encode_members(&[(1, 2), (2, 4)], 5).is_err());
        assert!(encode_members(&[(1, 2)], 3).is_err());
        assert!(decode_members(&[128], 1).is_err());
        assert!(decode_members(&packed, 1).is_err());
        Ok(())
    }

    #[test]
    fn legacy_classifications_and_findings_read_before_and_after_upgrade() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let legacy = Connection::open(&path)?;
        legacy.execute_batch(SCHEMA)?;
        legacy.pragma_update(None, "user_version", 1)?;
        legacy.execute_batch(
            "INSERT INTO classifications(id,scope,max_batch_id,record_count,status,reason,evidence,actor)
                VALUES (1,'{}',1,1,'suspicious','old selector','[1]','old analyst');
             INSERT INTO nodes(category,kind,title,body,evidence)
                VALUES ('finding','hypothesis','old title','old body','[1]');",
        )?;
        drop(legacy);
        let read = State::open_read_only(&path)?;
        assert_eq!(read.snapshot()?["findings"][0]["provenance"], "legacy");
        assert_eq!(
            read.finding_page_by_id(1)?["items"][0]["query_ids"],
            json!([])
        );
        assert_eq!(
            read.findings(Some(&[1]), 10, 0, None)?["items"][0]["title"],
            "old title"
        );
        assert_eq!(read.classification_members(1)?, None);
        assert!(!read.classifications()?[0].membership_frozen);
        assert_eq!(read.snapshot()?["counts"]["finding_reviews"], 0);
        assert_eq!(read.finding_reviews(1, 25, 0)?["items"], json!([]));
        assert_eq!(schema_version(&read.db)?, 1);

        let write = State::open(&path)?;
        assert_eq!(schema_version(&write.db)?, SCHEMA_VERSION);
        assert_eq!(
            read.finding_page_by_id(1)?["items"][0]["query_ids"],
            json!([])
        );
        let revised = write.revise_classification(1, "benign", "revised", &[1], "analyst")?;
        assert_eq!(write.classification_members(revised)?, None);
        assert_eq!(
            read.snapshot()?["findings"][0]["review_status"],
            "unreviewed"
        );
        assert_eq!(read.classification_members(revised)?, None);
        write.review_finding(1, "confirm", "analyst", "Original citation verified")?;
        assert_eq!(read.snapshot()?["findings"][0]["review_status"], "reviewed");
        assert_eq!(read.snapshot()?["findings"][0]["provenance"], "legacy");
        Ok(())
    }

    #[test]
    fn review_schema_upgrade_preserves_existing_model_finding() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let old = Connection::open(&path)?;
        old.execute_batch(SCHEMA)?;
        old.execute_batch(ADD_MEMBERSHIPS_AND_PROVENANCE)?;
        old.pragma_update(None, "user_version", 2)?;
        old.execute(
            "INSERT INTO nodes(category,kind,title,body,evidence,provenance,model_session)
             VALUES ('finding','hypothesis','Old model title','Original body','[7]','model','earlier')",
            [],
        )?;
        drop(old);

        let reader = State::open_read_only(&path)?;
        let original = reader.finding_page_by_id(1)?;
        assert_eq!(original["items"][0]["review_status"], "unreviewed");
        assert_eq!(reader.finding_reviews(1, 25, 0)?["items"], json!([]));
        assert_eq!(schema_version(&reader.db)?, 2);

        let state = State::open(&path)?;
        assert_eq!(schema_version(&state.db)?, SCHEMA_VERSION);
        state.review_finding(
            1,
            "dismiss",
            "analyst",
            "Citation did not support the claim",
        )?;
        let mut expected = original;
        expected["items"][0]["review_status"] = json!("dismissed");
        assert_eq!(reader.finding_page_by_id(1)?, expected);
        assert_eq!(reader.snapshot()?["counts"]["finding_reviews"], 1);
        Ok(())
    }

    #[test]
    fn finding_reviews_preserve_provenance_and_paginate_decisions() -> Result<()> {
        let state = in_memory()?;
        let manual = state.record_finding("fact", "Analyst observation", "", &[7])?;
        let model = state.record_model_finding(
            "hypothesis",
            "Proposed finding",
            "",
            NodeCitations::records(&[7, 9]),
            "s1",
        )?;
        let entity = state.record_entity("host", "A host", "", &[9])?;
        for (id, action, actor, reason) in [
            (model, "reopen", "analyst", "Already open"),
            (model, "confirm", "analyst", " "),
            (model, "confirm", " ", "Verified"),
            (model, "unknown", "analyst", "Verified"),
            (entity, "confirm", "analyst", "Verified"),
            (0, "confirm", "analyst", "Verified"),
        ] {
            assert!(state.review_finding(id, action, actor, reason).is_err());
        }
        assert_eq!(state.snapshot()?["counts"]["finding_reviews"], 0);
        assert!(state.finding_reviews(entity, 25, 0).is_err());

        let confirmed = state.review_finding(model, "confirm", "reviewer", "Both records agree")?;
        assert_eq!(confirmed["review_status"], "reviewed");
        assert!(confirmed["created_at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(
            state.findings(Some(&[9]), 25, 0, None)?["items"][0]["review_status"],
            "reviewed"
        );

        let dismissal_reason = "€".repeat(400);
        let dismissed =
            state.review_finding(model, "dismiss", "another analyst", &dismissal_reason)?;
        assert_eq!(dismissed["review_status"], "dismissed");
        assert_eq!(
            state.snapshot()?["findings"][0]["review_status"],
            "dismissed"
        );
        let exact = state.case_state(
            Some(&[9]),
            CaseStateQuery {
                finding_id: Some(model),
                ..Default::default()
            },
        )?;
        let latest = &exact["findings"]["items"][0]["latest_review"];
        assert_eq!(latest["action"], "dismiss");
        assert_eq!(latest["reason"], "€".repeat(341));
        assert_eq!(latest["reason_truncated"], true);

        state.review_finding(model, "reopen", "reviewer", "New context to evaluate")?;
        state.review_finding(manual, "reopen", "reviewer", "Recheck the record")?;
        let scoped = state.case_state(Some(&[9]), CaseStateQuery::default())?;
        let finding = &scoped["findings"]["items"][0];
        assert_eq!(finding["review_status"], "unreviewed");
        assert_eq!(finding["provenance"], "model");
        assert_eq!(finding["model_session"], "s1");
        assert_eq!(finding["evidence"], json!([7, 9]));
        assert!(finding.get("latest_review").is_none());
        assert_eq!(state.snapshot()?["counts"]["finding_reviews"], 4);

        let page = state.finding_reviews(model, 2, 0)?;
        assert_eq!(page["truncated"], true);
        assert_eq!(page["next_offset"], 2);
        assert_eq!(page["items"][0]["action"], "reopen");
        assert_eq!(page["items"][1]["action"], "dismiss");
        assert_eq!(page["items"][1]["actor"], "another analyst");
        assert_eq!(page["items"][1]["reason"], dismissal_reason);
        let tail = state.finding_reviews(model, 2, 2)?;
        assert_eq!(tail["truncated"], false);
        assert_eq!(tail["items"][0]["id"], confirmed["id"]);
        assert_eq!(tail["items"][0]["reason"], "Both records agree");
        Ok(())
    }

    #[test]
    fn model_entities_relations_and_tasks_retain_creator_after_analyst_edits() -> Result<()> {
        let state = in_memory()?;
        let analyst = state.record_entity("host", "Analyst account", "", &[1])?;
        let finding = state.record_model_finding(
            "fact",
            "Observed log",
            "",
            NodeCitations::records(&[1]),
            "current-chat",
        )?;
        let entity =
            state.record_model_entity("account", "Seen in log", "", &[1], "current-chat")?;
        let relation = state.record_model_relation(
            finding,
            entity,
            "related_to",
            "observed",
            "",
            &[1],
            "current-chat",
        )?;
        let todo = state.record_model_todo("Validate login", "", Some(finding), "current-chat")?;
        state.edit_node(
            entity,
            "entity",
            NodeEdit {
                body: Some("Extended explanation"),
                ..Default::default()
            },
            "analyst",
            |_| Ok(()),
        )?;
        state.edit_relation(relation, Some("Other interpretation"), &[], "analyst")?;
        state.set_todo_status(todo, "in_progress", None)?;
        assert!(
            state
                .record_model_entity("account", "No model session", "", &[], " ")
                .is_err()
        );

        let old = state.graph_page("entities", Some(analyst), 1, None)?;
        assert_eq!(old["items"][0]["provenance"], "analyst");
        assert_eq!(old["items"][0]["review_status"], "reviewed");
        let graph = state.dashboard_graph()?;
        for item in [
            &graph["entities"][0],
            &graph["relations"][0],
            &state.todo_page(Some(todo), None, 1, None)?["items"][0],
        ] {
            assert_eq!(item["provenance"], "model");
            assert_eq!(item["model_session"], "current-chat");
        }
        assert_eq!(graph["entities"][0]["review_status"], "unreviewed");
        assert_eq!(graph["findings"][0]["review_status"], "unreviewed");
        assert!(graph["relations"][0].get("review_status").is_none());
        let human_relation =
            state.record_relation(analyst, entity, "related_to", "inferred", "", &[])?;
        let human_todo = state.record_todo("Check separate event", "", None)?;
        assert_eq!(
            state.graph_page("relations", Some(human_relation), 1, None)?["items"][0]["provenance"],
            "analyst"
        );
        assert_eq!(
            state.todo_page(Some(human_todo), None, 1, None)?["items"][0]["provenance"],
            "analyst"
        );
        Ok(())
    }

    #[test]
    fn creator_migration_uses_completed_creation_receipts_and_keeps_unrelated_analyst_labels()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let db = Connection::open(&path)?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(ADD_MEMBERSHIPS_AND_PROVENANCE)?;
        db.execute_batch(ADD_FINDING_REVIEWS)?;
        db.execute_batch(ADD_CASE_OPERATIONS)?;
        db.pragma_update(None, "user_version", 4)?;
        db.execute_batch("INSERT INTO nodes(id,category,kind,title,body,evidence,provenance,review_status,model_session) VALUES
              (1,'entity','host','Known analyst','','[]','analyst','reviewed',NULL),
              (2,'entity','host','Proven model','','[]','analyst','reviewed',NULL),
              (3,'entity','host','Creation session unavailable','','[]','analyst','reviewed',NULL),
              (4,'entity','host','Conflicting creation receipts','','[]','analyst','reviewed',NULL),
              (5,'finding','fact','Reviewed finding','','[1]','model','unreviewed','finding-chat');
            INSERT INTO finding_reviews(finding_id,action,actor,reason) VALUES (5,'confirm','analyst','Original review');
            INSERT INTO relations(id,from_id,to_id,kind,basis,note,evidence) VALUES
              (1,1,2,'related_to','inferred','Proven model','[]'),
              (2,2,3,'related_to','inferred','Legacy creator','[]');
            INSERT INTO todos(id,title,description) VALUES (1,'Model created',''),(2,'Only model edit observed','');")?;
        let completed = |key: &str, tool: &str, row_id: i64, input: Value| -> Result<()> {
            let arguments = serde_json::to_vec(&input)?;
            let digest = format!("{:x}", Sha256::digest(&arguments));
            let audit =
                operation_audit_arguments(key, input.as_object().unwrap(), arguments.len())?;
            let at = "2026-10-10T00:00:00Z";
            db.execute(
                "INSERT INTO activity(tool,arguments,started_at,duration_ms,result_count,record_refs,truncated)
                 VALUES (?1,?2,?3,0,1,'[]',0)",
                params![tool, audit.to_string(), at],
            )?;
            db.execute(
                "INSERT INTO case_operations(operation_id,tool,arguments_sha256,activity_id,status,started_at,finished_at,result)
                 VALUES (?1,?2,?3,?4,'completed',?5,?5,?6)",
                params![key, tool, digest, db.last_insert_rowid(), at, json!({"id":row_id}).to_string()],
            )?;
            Ok(())
        };
        completed(
            "case.entity.2",
            "entity",
            2,
            json!({"_lia_session":"entity-chat"}),
        )?;
        completed(
            "case.entity.3",
            "entity",
            3,
            json!({"title":"No retained session"}),
        )?;
        completed(
            "case.entity.4a",
            "entity",
            4,
            json!({"_lia_session":"older-chat"}),
        )?;
        completed(
            "case.entity.4b",
            "entity",
            4,
            json!({"_lia_session":"other-chat"}),
        )?;
        completed(
            "case.relate.1",
            "relate",
            1,
            json!({"_lia_session":"relation-chat"}),
        )?;
        completed(
            "case.todo.1a",
            "todo",
            1,
            json!({"action":"add","_lia_session":"author-chat"}),
        )?;
        completed(
            "case.todo.1b",
            "todo",
            1,
            json!({"action":"set","_lia_session":"editor-chat"}),
        )?;
        completed(
            "case.todo.2",
            "todo",
            2,
            json!({"action":"edit","_lia_session":"editor-chat"}),
        )?;
        drop(db);
        let read = State::open_read_only(&path)?;
        assert_eq!(
            read.graph_page("relations", Some(1), 1, None)?["items"][0]["provenance"],
            "legacy"
        );
        assert_eq!(
            read.todo_page(Some(1), None, 1, None)?["items"][0]["provenance"],
            "legacy"
        );
        drop(read);

        let after = State::open(&path)?;
        assert_eq!(schema_version(&after.db)?, SCHEMA_VERSION);
        let read_entity = |id| {
            Ok::<_, anyhow::Error>(
                after.graph_page("entities", Some(id), 1, None)?["items"][0].clone(),
            )
        };
        let analyst = read_entity(1)?;
        assert_eq!(analyst["provenance"], "analyst");
        assert_eq!(analyst["review_status"], "reviewed");
        let proven = read_entity(2)?;
        assert_eq!(proven["provenance"], "model");
        assert_eq!(proven["review_status"], "unreviewed");
        assert_eq!(proven["model_session"], "entity-chat");
        for id in [3, 4] {
            let unknown = read_entity(id)?;
            assert_eq!(unknown["provenance"], "legacy");
            assert_eq!(unknown["review_status"], "unreviewed");
            assert!(unknown["model_session"].is_null());
        }
        let finding = after.finding_page_by_id(5)?;
        assert_eq!(finding["items"][0]["review_status"], "reviewed");
        assert_eq!(finding["items"][0]["model_session"], "finding-chat");
        assert_eq!(
            after.graph_page("relations", Some(1), 1, None)?["items"][0]["model_session"],
            "relation-chat"
        );
        assert_eq!(
            after.graph_page("relations", Some(2), 1, None)?["items"][0]["provenance"],
            "legacy"
        );
        assert_eq!(
            after.todo_page(Some(1), None, 1, None)?["items"][0]["model_session"],
            "author-chat"
        );
        assert_eq!(
            after.todo_page(Some(2), None, 1, None)?["items"][0]["provenance"],
            "legacy"
        );
        Ok(())
    }

    #[test]
    fn saved_model_findings_keep_citations_provenance_and_pending_review() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("investigation.sqlite");
        let write = State::open(&path)?;
        let manual = write.record_finding("fact", "Manual", "", &[7, 9])?;
        let model = write.record_model_finding(
            "hypothesis",
            "Check this",
            &"€".repeat(700),
            NodeCitations::records(&[7, 11]),
            "session a",
        )?;
        write.record_entity("host", "Unrelated", "", &[90])?;
        drop(write);

        let read = State::open_read_only(&path)?;
        let first_page = read.findings(Some(&[7]), 1, 0, None)?;
        assert_eq!(first_page["truncated"], true);
        assert_eq!(first_page["next_offset"], 1);
        let finding = &first_page["items"][0];
        assert_eq!(finding["id"], model);
        assert_eq!(finding["model_session"], "session a");
        assert_eq!(finding["provenance"], "model");
        assert_eq!(finding["review_status"], "unreviewed");
        let second_page = read.findings(Some(&[7]), 1, 1, None)?;
        assert_eq!(second_page["items"][0]["id"], manual);
        assert_eq!(second_page["items"][0]["review_status"], "reviewed");
        assert_eq!(read.findings(Some(&[]), 1, 0, None)?["items"], json!([]));
        assert_eq!(read.finding_evidence_ids()?, vec![7, 9, 11]);
        let relevant = read.case_state(Some(&[11]), CaseStateQuery::default())?;
        assert_eq!(relevant["findings"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(relevant["findings"]["items"][0]["id"], model);
        assert_eq!(relevant["findings"]["items"][0]["body_truncated"], true);
        Ok(())
    }

    #[test]
    fn finding_cursor_stays_stable_with_new_findings_and_scope_filters() -> Result<()> {
        let state = in_memory()?;
        let earliest = state.record_finding("fact", "Match first", "", &[7])?;
        let middle = state.record_finding("fact", "Another title", "match body", &[7])?;
        let text_miss = state.record_finding("fact", "Different label", "", &[7])?;
        state.record_finding("fact", "Match elsewhere", "", &[9])?;
        let latest = state.record_finding("fact", "Match latest", "", &[7])?;

        let page = state.findings(Some(&[7]), 1, 0, None)?;
        assert_eq!(page["items"][0]["id"], latest);
        assert_eq!(page["next_offset"], 1);
        assert_eq!(page["next_before"], latest);
        let model_page = state.case_state(
            Some(&[7]),
            CaseStateQuery {
                text: Some("MATCH"),
                limit: 1,
                ..Default::default()
            },
        )?;
        assert_eq!(model_page["findings"]["next_before"], latest);

        state.record_finding("fact", "Match new arrival", "", &[7])?;
        let before = page["next_before"].as_i64();
        let next = state.findings(Some(&[7]), 1, 0, before)?;
        assert_eq!(next["items"][0]["id"], text_miss);
        assert_eq!(next["next_before"], text_miss);
        assert_eq!(next["next_offset"], Value::Null);
        let offset_page = state.findings(Some(&[7]), 1, 1, None)?;
        assert_eq!(offset_page["items"][0]["id"], latest);

        let model_next = state.case_state(
            Some(&[7]),
            CaseStateQuery {
                text: Some("MATCH"),
                before,
                limit: 1,
                ..Default::default()
            },
        )?;
        assert_eq!(model_next["findings"]["items"][0]["id"], middle);
        assert_eq!(model_next["findings"]["next_before"], middle);
        let model_end = state.case_state(
            Some(&[7]),
            CaseStateQuery {
                text: Some("MATCH"),
                before: Some(middle),
                limit: 1,
                ..Default::default()
            },
        )?;
        assert_eq!(model_end["findings"]["items"][0]["id"], earliest);
        assert_eq!(model_end["findings"]["next_before"], Value::Null);
        assert_eq!(model_end["findings"]["truncated"], false);
        assert!(state.findings(None, 1, 1, before).is_err());
        assert!(state.findings(None, 1, 0, Some(0)).is_err());
        assert!(
            state
                .case_state(
                    None,
                    CaseStateQuery {
                        finding_id: Some(latest),
                        before,
                        ..Default::default()
                    }
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn case_state_recovers_older_findings_and_open_tasks_with_bounded_pages() -> Result<()> {
        let state = in_memory()?;
        let evidence: Vec<_> = (1..=30).collect();
        let body = format!("{} Literal_%Case", "€".repeat(400));
        let earlier = state.record_finding("hypothesis", "Earlier evidence", &body, &evidence)?;
        let first_todo = state.record_todo("Older open task", "", Some(earlier))?;
        for index in 0..12 {
            state.record_finding(
                "fact",
                &format!("Later evidence {index}"),
                "literal-xxcase",
                &[30],
            )?;
            state.record_todo(&format!("Later open task {index}"), "", None)?;
        }

        let recent = state.case_state(None, CaseStateQuery::default())?;
        assert_eq!(recent["findings"]["items"].as_array().unwrap().len(), 10);
        assert_eq!(recent["findings"]["next_offset"], 10);
        assert_eq!(recent["open_todos_next_offset"], 10);
        let earlier_page = state.case_state(
            None,
            CaseStateQuery {
                offset: 10,
                todo_offset: 10,
                ..Default::default()
            },
        )?;
        assert_eq!(earlier_page["findings"]["items"][2]["id"], earlier);
        assert_eq!(earlier_page["open_todos"][2]["id"], first_todo);
        assert_eq!(earlier_page["open_todos_next_offset"], Value::Null);

        let literal = state.case_state(
            Some(&[30]),
            CaseStateQuery {
                text: Some("LITERAL_%CASE"),
                limit: 1,
                ..Default::default()
            },
        )?;
        let found = &literal["findings"]["items"][0];
        assert_eq!(found["id"], earlier);
        assert_eq!(found["body_truncated"], true);
        assert_eq!(found["evidence_count"], 30);
        assert_eq!(literal["findings"]["next_offset"], Value::Null);

        let exact = state.case_state(
            Some(&[30]),
            CaseStateQuery {
                finding_id: Some(earlier),
                ..Default::default()
            },
        )?;
        let first = &exact["findings"]["items"][0];
        assert_eq!(first["evidence"], json!(evidence));
        let detail = state.finding_page_by_id(earlier)?;
        assert_eq!(detail["items"][0]["body"], body);
        assert_eq!(detail["items"][0]["evidence"], json!(evidence));
        let next = first["body_next_offset"].as_u64().unwrap() as usize;
        assert_eq!(next, 1023);
        let tail = state.case_state(
            Some(&[30]),
            CaseStateQuery {
                finding_id: Some(earlier),
                body_offset: next,
                ..Default::default()
            },
        )?;
        assert_eq!(tail["findings"]["items"][0]["body"], &body[next..]);
        assert_eq!(
            tail["findings"]["items"][0]["body_next_offset"],
            Value::Null
        );
        let outside_scope = state.case_state(
            Some(&[31]),
            CaseStateQuery {
                finding_id: Some(earlier),
                ..Default::default()
            },
        )?;
        assert_eq!(outside_scope["findings"]["items"], json!([]));
        assert!(
            state
                .case_state(
                    None,
                    CaseStateQuery {
                        finding_id: Some(earlier),
                        body_offset: 1,
                        ..Default::default()
                    },
                )
                .is_err()
        );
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
            actor: ActivityActor::Analyst,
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
