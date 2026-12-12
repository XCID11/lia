//! Integrated case workflows through the model tools and Dashboard data reader.
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use serde_json::{Value, json};

use crate::{
    core::{self, Api, ToolActor, ToolRequest},
    ingest::{self, ImportOptions},
    inventory,
    runtime::{self, Workspace},
    web::{LogReader, WebQuery},
};

struct Case {
    api: Arc<Api>,
    conn: Connection,
    dashboard: LogReader,
    cancelled: Arc<AtomicBool>,
    directory: tempfile::TempDir,
}

impl Case {
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let workspace = Arc::new(
            Workspace::acquire(&directory.path().join("case"), true)?
                .context("Fixture case is locked")?,
        );
        let conn = workspace.connect(false, "256MB", 1)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let dashboard = runtime::web_reader(
            conn.try_clone()?,
            conn.try_clone()?,
            Arc::new(Mutex::new(runtime::EvidencePager::default())),
            workspace.state_path(),
            Arc::clone(&cancelled),
        );
        let api = super::case_api(workspace, conn.try_clone()?, None)?;
        Ok(Self {
            api,
            conn,
            dashboard,
            cancelled,
            directory,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> Result<PathBuf> {
        let path = self.path(name);
        fs::write(&path, content)?;
        Ok(path)
    }

    fn discover(&self, inputs: &[PathBuf]) -> Result<Value> {
        inventory::refresh(
            &self.conn,
            inputs,
            &ImportOptions::default(),
            &self.cancelled,
        )
    }

    async fn reply(&self, tool: &str, arguments: Value) -> Result<Value> {
        Arc::clone(&self.api)
            .call(ToolRequest {
                operation_id: core::secret()?,
                tool: tool.to_owned(),
                arguments,
                session: "workflow-fixture".to_owned(),
                actor: ToolActor::Model,
                timestamp_offset_message_id: None,
            })
            .await
    }

    async fn tool(&self, tool: &str, arguments: Value) -> Result<Value> {
        let receipt = self.reply(tool, arguments).await?;
        ensure!(receipt["status"] == "completed", "{tool}: {receipt}");
        Ok(receipt["result"].clone())
    }

    async fn index(&self, id: i64) -> Result<Value> {
        self.tool("index_source", json!({"id":id})).await
    }

    async fn read(&self, id: i64) -> Result<Value> {
        self.tool("read", json!({"id":id})).await
    }

    async fn classify(&self, selector: Value, status: &str, reason: &str) -> Result<Value> {
        let preview = self
            .tool("classify", json!({"action":"preview","selector":selector}))
            .await?;
        self.tool("classify", json!({"action":"set","selector":selector,"status":status,
            "reason":reason,"review":preview["review"],"evidence":preview["required_evidence_ids"]})).await
    }

    fn view(&self, resource: &str, input: WebQuery) -> Result<Value> {
        (self.dashboard)(resource, &input)
    }
}

fn rows(page: &Value) -> Result<&[Value]> {
    page["items"]
        .as_array()
        .map(Vec::as_slice)
        .context("Expected result items")
}

fn bucket(page: &Value, index: usize) -> Result<Value> {
    let key = rows(page)?
        .get(index)
        .and_then(|row| row["key_sha256"].as_str())
        .context("Expected replayable bucket key")?;
    let mut scope = page["bucket_scope"].clone();
    ensure!(scope.is_object(), "Missing replayable bucket scope");
    scope["key_sha256"] = json!(key);
    Ok(scope)
}

#[tokio::test]
async fn fragmented_classifications_match_dashboard_and_replayed_bucket() -> Result<()> {
    let case = Case::new()?;
    let records = (1..=100)
        .map(|id| {
            let action = if id % 2 == 0 {
                "routine"
            } else {
                "investigate"
            };
            format!("{{\"action\":\"{action}\"}}\n")
        })
        .collect::<String>();
    let log = case.write("events.jsonl", &records)?;
    case.discover(&[log])?;
    case.index(1).await?;
    let routine = json!({"where":{"op":"field","field":"action","value":"routine"}});
    assert_eq!(
        case.classify(routine, "benign", "Known fixture routine")
            .await?["records"],
        50
    );

    let input = || WebQuery {
        classification: Some("unreviewed".into()),
        limit: 100,
        ..Default::default()
    };
    let unreviewed = case.view("records", input())?;
    let ids = rows(&unreviewed)?
        .iter()
        .map(|row| row["id"].as_i64().context("Missing ID"))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(ids, (1..=100).step_by(2).collect::<Vec<_>>());
    assert!(
        rows(&unreviewed)?
            .iter()
            .all(|row| row["classification"] == "unreviewed")
    );
    let groups = case
        .tool(
            "group",
            json!({"field":"action","classification":["unreviewed","undetermined"]}),
        )
        .await?;
    assert_eq!(rows(&groups)?.len(), 1);
    assert_eq!(groups["items"][0]["count"], 50);
    let within = bucket(&groups, 0)?;
    let decision = case
        .classify(
            json!({"id":1,"classification":["unreviewed"]}),
            "suspicious",
            "Inspect fixture exception",
        )
        .await?;
    let selected = case
        .tool("count", json!({"within":within,"save":false}))
        .await?;
    assert_eq!(selected["records"], 49);
    let first = case.tool("query", json!({"within":within})).await?;
    assert_eq!(first["items"][0]["id"], 3);
    case.tool("classify", json!({"action":"undo","id":decision["id"]}))
        .await?;
    assert_eq!(
        case.tool("query", json!({"within":within})).await?["items"][0]["id"],
        1
    );

    let source = case.tool("sources", json!({"source":1})).await?;
    assert_eq!(source["indexed_records"], 100);
    assert_eq!(source["all_records_selected"], true);
    ingest::archive_source(&case.conn, 1)?;
    let historical = case
        .tool("query", json!({"id":2,"classification":["benign"]}))
        .await?;
    assert_eq!(historical["items"][0]["id"], 2);
    assert!(
        rows(
            &case
                .tool("query", json!({"classification":["benign"]}))
                .await?
        )?
        .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn core_regroups_typed_tuples_in_utc_hours_and_replays_filtered_members() -> Result<()> {
    let case = Case::new()?;
    let source = case.write("events.jsonl", concat!(
        "{\"timestamp\":\"2026-10-01T10:15:00+02:00\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"failed\"}\n",
        "{\"timestamp\":\"2026-10-01T08:30:00Z\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"expected\"}\n",
        "{\"timestamp\":\"2026-10-01T09:00:00Z\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"failed\"}\n",
        "{\"timestamp\":\"2026-10-01T08:45:00Z\",\"user\":\"alex\",\"host\":\"west\",\"action\":\"failed\"}\n",
    ))?;
    case.discover(&[source])?;
    case.index(1).await?;
    let tuples = case
        .tool("group", json!({"fields":["user","host"]}))
        .await?;
    assert_eq!(tuples["items"][0]["count"], 3);
    let hours = case
        .tool(
            "group",
            json!({"within":bucket(&tuples, 0)?,"interval":"hour"}),
        )
        .await?;
    assert_eq!(hours["items"][0]["count"], 2);
    let exceptions = case
        .tool(
            "query",
            json!({"within":bucket(&hours, 0)?,
        "where":{"op":"not","term":{"op":"field","field":"action","value":"expected"}}}),
        )
        .await?;
    assert_eq!(rows(&exceptions)?.len(), 1);
    assert_eq!(exceptions["items"][0]["id"], 1);
    Ok(())
}

#[tokio::test]
async fn case_preserves_original_coordinates_after_classification_and_append() -> Result<()> {
    let case = Case::new()?;
    let original = concat!(
        "{\"timestamp\":\"2026-10-01T10:00:00+02:00\",\"user\":\"bob\",\"message\":\"login failed\"}\n",
        "{\"timestamp\":\"2026-10-01T07:00:00Z\",\"user\":\"alice\",\"message\":\"login accepted\"}\n",
    );
    let source = case.write("events.jsonl", original)?;
    case.discover(std::slice::from_ref(&source))?;
    assert_eq!(case.index(1).await?["records"], 2);
    case.tool("materialize", json!({"source_id":1,"day":"2026-10-01"}))
        .await?;
    assert_eq!(case.index(1).await?["skipped_sources"], 1);
    let timeline = case.tool("query", json!({"sort":"timestamp"})).await?;
    assert_eq!(timeline["items"][0]["id"], 2);
    assert_eq!(
        timeline["items"][1]["timestamp"],
        "2026-10-01T08:00:00.000000Z"
    );
    assert_eq!(timeline["items"][1]["parsed_fields"]["user"], "bob");
    let evidence = case.tool("read", json!({"ids":[2,"E1"]})).await?;
    assert_eq!(evidence["items"][0]["record_id"], 2);
    assert_eq!(evidence["items"][1]["record_id"], 1);
    assert_eq!(evidence["items"][1]["original_status"], "verified");

    let groups = case.tool("group", json!({"field":"user"})).await?;
    let bob = rows(&groups)?
        .iter()
        .position(|item| item["key"] == "bob")
        .context("Bob bucket")?;
    let set = case
        .classify(
            json!({"within":bucket(&groups, bob)?}),
            "suspicious",
            "Needs fixture review",
        )
        .await?;
    assert_eq!(set["records"], 1);
    assert_eq!(case.view("coverage", WebQuery::default())?["suspicious"], 1);

    let identity = || crate::reference::file_identity(&fs::File::open(&source)?);
    let initial = identity()?;
    fs::write(
        &source,
        format!("{original}{{\"message\":\"new event\",\"user\":\"bob\"}}\n"),
    )?;
    let evidence = case.tool("read", json!({"id":1,"context":1})).await?;
    assert_eq!(evidence["neighbors"][0]["record_id"], 2);
    if ingest::same_native_file(initial.as_deref(), identity()?.as_deref()) {
        assert_eq!(evidence["original_status"], "verified_prefix");
        assert_eq!(evidence["verified_byte_size"], original.len());
        assert_eq!(evidence["sha256"], evidence["indexed_sha256"]);
    } else {
        assert_eq!(evidence["original_status"], "changed");
    }
    assert_eq!(evidence["byte_offset"], 0);
    assert!(
        evidence["raw_message"]
            .as_str()
            .unwrap()
            .contains("login failed")
    );
    let appended = case.index(1).await?;
    assert_eq!(appended["records"], 1);
    assert_eq!(appended["appended_sources"], 1);
    let updated = case.read(1).await?;
    assert_eq!(updated["original_status"], "verified");
    assert_ne!(updated["sha256"], updated["indexed_sha256"]);
    let coverage = case.view("coverage", WebQuery::default())?;
    assert_eq!(coverage["suspicious"], 1);
    assert_eq!(coverage["unreviewed"], 2);
    case.tool("classify", json!({"action":"undo","id":set["id"]}))
        .await?;
    assert_eq!(case.view("coverage", WebQuery::default())?["reviewed"], 0);
    let activity = case.tool("activity", json!({"limit":10})).await?;
    assert!(rows(&activity)?.len() >= 8);
    assert!(
        rows(&activity)?
            .iter()
            .any(|entry| entry["tool"] == "classify" && entry["actor"] == "model")
    );
    Ok(())
}

#[tokio::test]
async fn unavailable_originals_keep_normalized_keys_and_only_cache_selected_records() -> Result<()>
{
    let case = Case::new()?;
    let source = case.write("events.jsonl", concat!(
        "{\"timestamp\":\"2026-10-01T10:00:00Z\",\"user\":\"bob\",\"message\":\"login failed\"}\n",
        "{\"timestamp\":\"2026-10-02T00:00:00Z\",\"user\":\"alice\",\"message\":\"login accepted\"}\n",
    ))?;
    let unavailable = case.path("temporarily-removed.jsonl");
    let options = ImportOptions {
        group_index: true,
        ..Default::default()
    };
    inventory::refresh(
        &case.conn,
        std::slice::from_ref(&source),
        &options,
        &case.cancelled,
    )?;
    assert_eq!(case.index(1).await?["records"], 2);
    assert_eq!(
        case.tool("sources", json!({})).await?["items"][0]["materialized"],
        false
    );
    let page = case.tool("query", json!({"text":"login failed"})).await?;
    assert_eq!(page["items"][0]["parsed_fields"]["user"], "bob");
    assert_eq!(page["items"][0]["id"], 1);
    assert_eq!(case.read(1).await?["payload_available"], true);
    let digest = case.tool("group", json!({})).await?["items"][0]["key_sha256"].clone();
    assert!(digest.is_string());
    assert_eq!(
        rows(&case.tool("group", json!({"exact":true})).await?)?.len(),
        2
    );
    case.classify(
        json!({"text":"login failed","from":"2026-10-01T00:00:00Z",
        "to":"2026-10-02T00:00:00Z"}),
        "suspicious",
        "Needs fixture review",
    )
    .await?;

    fs::rename(&source, &unavailable)?;
    let evidence = case.read(1).await?;
    assert_eq!(evidence["original_status"], "missing");
    assert_eq!(evidence["payload_available"], false);
    let metadata = case.tool("query", json!({"id":1})).await?;
    assert!(metadata["items"][0]["raw"].is_null());
    assert_eq!(metadata["items"][0]["id"], 1);
    assert_eq!(
        case.tool("group", json!({})).await?["items"][0]["key_sha256"],
        digest
    );
    let coverage = case.view("coverage", WebQuery::default())?;
    assert_eq!(coverage["available"], true);
    assert_eq!(coverage["suspicious"], 1);
    let unavailable_search = case.tool("query", json!({"text":"login failed"})).await?;
    assert!(rows(&unavailable_search)?.is_empty());
    assert_eq!(unavailable_search["complete"], false);
    assert_eq!(unavailable_search["omitted"]["unavailable_records"], 2);

    fs::rename(&unavailable, &source)?;
    case.tool("materialize", json!({"source_id":1,"day":"2026-10-01"}))
        .await?;
    let sources = case.tool("sources", json!({})).await?;
    assert_eq!(sources["items"][0]["materialized"], false);
    assert_eq!(sources["items"][0]["cached_records"], 1);
    fs::remove_file(&source)?;
    let cached = case
        .tool("query", json!({"id":1,"text":"login failed"}))
        .await?;
    assert_eq!(case.read(2).await?["payload_available"], false);
    assert_eq!(cached["items"][0]["id"], 1);
    assert_eq!(cached["items"][0]["parsed_fields"]["user"], "bob");
    assert_eq!(case.view("coverage", WebQuery::default())?["suspicious"], 1);
    assert_eq!(case.read(1).await?["payload_available"], true);
    case.tool("materialize", json!({"source_id":1,"day":"2026-10-01"}))
        .await?;
    let sources = case.tool("sources", json!({})).await?;
    assert_eq!(sources["items"][0]["records"], 2);
    assert_eq!(sources["items"][0]["batch_id"], 1);
    Ok(())
}

#[tokio::test]
async fn additive_scopes_preserve_records_and_accept_compound_filters() -> Result<()> {
    let case = Case::new()?;
    let path = case.write("events.jsonl", concat!(
        "{\"timestamp\":\"2026-12-01T01:00:00Z\",\"action\":\"login_failed\",\"user\":\"alice\"}\n",
        "{\"timestamp\":\"2026-12-02T01:00:00Z\",\"action\":\"login_failed\",\"user\":\"bob\"}\n",
        "{\"timestamp\":\"2026-12-03T01:00:00Z\",\"action\":\"login_accepted\",\"user\":\"alice\"}\n",
    ))?;
    case.discover(&[path])?;
    case.tool(
        "index_source",
        json!({"id":1,"options":{"until":"2026-12-03T00:00:00Z"}}),
    )
    .await?;
    let extended = case
        .tool(
            "index_source",
            json!({"id":1,"options":{"since":"2026-12-02T00:00:00Z"}}),
        )
        .await?;
    assert_eq!(extended["extended_sources"], 1);
    assert_eq!(extended["overlapping_records"], 1);
    assert_eq!(extended["records"], 1);
    let predicate = json!({"where":{"op":"and","terms":[
        {"op":"regex","pattern":"login_(failed|accepted)"},
        {"op":"field","field":"action","value":"login_failed"},
        {"op":"not","term":{"op":"field","field":"user","value":"bob"}},
    ]}});
    let matches = case.tool("query", predicate.clone()).await?;
    assert_eq!(rows(&matches)?.len(), 1);
    assert_eq!(matches["items"][0]["id"], 1);
    assert_eq!(matches["complete"], true);
    let replacement = case
        .tool(
            "index_source",
            json!({"id":1,"options":{"since":"2026-12-03T00:00:00Z"},
        "replace_scope":true}),
        )
        .await?;
    assert_eq!(replacement["scope_replacements"][0]["reason"], "explicit");
    assert_eq!(
        replacement["scope_replacements"][0]["previous_source_id"],
        1
    );
    assert!(rows(&case.tool("query", predicate).await?)?.is_empty());
    assert_eq!(case.read(1).await?["original_status"], "verified");
    Ok(())
}

#[tokio::test]
async fn inventory_ignores_a_known_missing_input_and_indexes_the_selected_file() -> Result<()> {
    let case = Case::new()?;
    let absent = case.write("previous.log", "previous record\n")?;
    let available = case.write("recent.log", "routine\nunique match\n")?;
    case.discover(std::slice::from_ref(&absent))?;
    let absent_path = absent.canonicalize()?;
    fs::remove_file(&absent)?;
    let refreshed = case.discover(&[absent, available])?;
    assert_eq!(
        refreshed["skipped_inputs"][0]["reason"],
        "known_missing_input"
    );
    assert_eq!(refreshed["seen"], 1);
    assert_eq!(
        refreshed["skipped_inputs"],
        json!([{"path":absent_path,"reason":"known_missing_input"}])
    );
    let recent = case.tool("inventory", json!({"path":"recent.log"})).await?;
    let id = recent["items"][0]["inventory_id"]
        .as_i64()
        .context("Missing recently discovered ID")?;
    let result = case
        .tool(
            "index_source",
            json!({"id":id,"options":{"contains":"unique"}}),
        )
        .await?;
    assert_eq!(result["records"], 1);
    assert_eq!(result["filtered"], 1);
    assert_eq!(case.read(1).await?["raw_message"], "unique match");
    Ok(())
}

#[tokio::test]
async fn failed_index_keeps_other_receipts_and_resumes_without_duplicating_records() -> Result<()> {
    let case = Case::new()?;
    let logs = case.path("logs");
    fs::create_dir(&logs)?;
    case.write("logs/a.log", "first operation\n")?;
    let malformed = case.write("logs/b.json", "[{\"message\":\"incomplete document\"}")?;
    case.write("logs/c.log", "third operation\n")?;
    case.discover(&[logs])?;
    let first = case.index(1).await?;
    let failed = case.reply("index_source", json!({"id":2})).await?;
    assert_eq!(failed["status"], "failed", "{failed}");
    let lookup = case.api.lookup(
        failed["operation_id"]
            .as_str()
            .context("Missing failure receipt ID")?,
    )?;
    assert_eq!(lookup["status"], "failed");
    let third = case.index(3).await?;
    assert_eq!(first["records"], 1);
    assert_eq!(third["records"], 1);
    assert_eq!(case.read(1).await?["raw_message"], "first operation");
    assert_eq!(case.read(2).await?["raw_message"], "third operation");
    assert_eq!(case.view("overview", WebQuery::default())?["records"], 2);

    fs::write(&malformed, "[{\"message\":\"repaired document\"}]\n")?;
    assert_eq!(case.index(1).await?["skipped_sources"], 1);
    assert_eq!(case.index(2).await?["records"], 1);
    assert_eq!(case.index(3).await?["skipped_sources"], 1);
    assert_eq!(case.view("overview", WebQuery::default())?["records"], 3);
    assert_eq!(case.read(1).await?["raw_message"], "first operation");
    assert_eq!(case.read(2).await?["raw_message"], "third operation");
    assert!(
        case.read(3).await?["raw_message"]
            .as_str()
            .is_some_and(|raw| raw.contains("repaired document"))
    );
    Ok(())
}

#[tokio::test]
async fn inventory_keeps_unindexed_files_and_replacement_preserves_historical_findings()
-> Result<()> {
    let case = Case::new()?;
    let logs = case.path("logs");
    fs::create_dir(&logs)?;
    let source = case.write(
        "logs/focus.log",
        "2026-10-01T01:00:00Z check focus\n2026-10-01T01:00:01Z followup\n",
    )?;
    case.write("logs/small.log", "routine event\n")?;
    assert_eq!(case.discover(&[logs])?["present"], 2);
    assert_eq!(case.view("overview", WebQuery::default())?["records"], 0);
    assert!(case.tool("inventory", json!({})).await?["items"][1]["sha256"].is_null());
    let inspected = case.tool("inspect_source", json!({"id":2})).await?;
    assert_eq!(inspected["complete"], true);
    assert_eq!(inspected["text"], "routine event\n");
    assert_eq!(inspected["sha256"].as_str().map(str::len), Some(64));
    assert!(rows(&case.tool("sources", json!({})).await?)?.is_empty());

    let indexed = case.index(1).await?;
    assert_eq!(indexed["records"], 2);
    assert_eq!(indexed["source_id"], 1);
    case.tool(
        "finding",
        json!({"kind":"fact","title":"Checked original revision",
        "body":"The original contained [E1].","evidence":[1]}),
    )
    .await?;
    fs::write(&source, "2026-10-01T01:00:00Z check focus\n")?;
    let replacement = case.index(1).await?;
    assert_eq!(replacement["replaced_sources"], 1);
    assert_eq!(replacement["records"], 1);
    assert_eq!(replacement["source_id"], 2);
    let page = case
        .tool("query", json!({"text":"check","details":true}))
        .await?;
    assert_eq!(page["indexed_scope_complete"], true);
    assert_eq!(page["complete"], false);
    assert_eq!(page["unindexed_inventory_files"], 1);
    assert_eq!(rows(&page)?.len(), 1);
    assert_eq!(page["items"][0]["source_id"], 2);
    let old = case.tool("case_state", json!({"source":1})).await?;
    assert_eq!(
        old["findings"]["items"][0]["title"],
        "Checked original revision"
    );
    let new = case.tool("case_state", json!({"source":2})).await?;
    assert!(rows(&new["findings"])?.is_empty());

    ingest::archive_source(&case.conn, 2)?;
    assert!(rows(&case.tool("query", json!({})).await?)?.is_empty());
    assert_eq!(
        case.tool("query", json!({"source":2})).await?["items"][0]["id"],
        3
    );
    ingest::restore_source(&case.conn, 2)?;
    assert_eq!(case.tool("query", json!({})).await?["items"][0]["id"], 3);
    Ok(())
}

#[tokio::test]
async fn truncated_records_cannot_form_exact_buckets_or_complete_negative_searches() -> Result<()> {
    let case = Case::new()?;
    let source = case.write(
        "oversize.log",
        "common prefix aaa hidden-one\ncommon prefix aaa hidden-two\n",
    )?;
    case.discover(&[source])?;
    let index = case
        .tool(
            "index_source",
            json!({"id":1,"options":{"max_record_bytes":16}}),
        )
        .await?;
    assert_eq!(index["oversized_records"], 2);
    for incomplete in [
        case.tool("query", json!({"text":"hidden-one"})).await?,
        case.tool("group", json!({"exact":true})).await?,
    ] {
        assert_eq!(incomplete["complete"], false);
        assert_eq!(incomplete["omitted"]["truncated_candidates"], 2);
        assert!(rows(&incomplete)?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn search_distinguishes_missing_files_and_unresolved_dates_from_negative_results()
-> Result<()> {
    let case = Case::new()?;
    let logs = case.path("logs");
    fs::create_dir(&logs)?;
    case.write(
        "logs/a.log",
        "2026-10-01T04:00:00Z routine event\nerror with no timestamp\n",
    )?;
    let missing = case.write("logs/b.log", "2026-10-01T04:00:01Z other event\n")?;
    case.discover(std::slice::from_ref(&logs))?;
    case.index(1).await?;
    fs::remove_file(&missing)?;
    case.discover(&[logs])?;

    let result = case.tool("query", json!({"text":"routine"})).await?;
    assert_eq!(result["items"][0]["id"], 1);
    assert_eq!(result["inventory_scope"]["missing"], 1);
    assert_eq!(result["complete"], false);
    let result = case
        .tool(
            "query",
            json!({"source":1,"text":"error",
        "from":"2026-10-01T00:00:00Z","to":"2026-10-02T00:00:00Z"}),
        )
        .await?;
    assert!(rows(&result)?.is_empty());
    assert_eq!(result["complete"], false);
    assert_eq!(result["omitted"]["unknown_timestamps"], 1);
    Ok(())
}

#[tokio::test]
async fn a_changed_original_cannot_supply_search_text_under_an_old_record_id() -> Result<()> {
    let case = Case::new()?;
    let replaced = case.write("a.log", "2026-10-01T01:00:00Z original event\n")?;
    let available = case.write("b.log", "2026-10-01T01:00:01Z modified event\n")?;
    case.discover(&[replaced.clone(), available])?;
    case.index(1).await?;
    case.index(2).await?;
    let modified = replaced.metadata()?.modified()?;
    fs::write(&replaced, "2026-11-01T01:00:00Z modified event\n")?;
    fs::OpenOptions::new()
        .write(true)
        .open(&replaced)?
        .set_times(fs::FileTimes::new().set_modified(modified))?;

    let page = case.tool("query", json!({"text":"modified event"})).await?;
    assert_eq!(rows(&page)?.len(), 1);
    assert_eq!(page["items"][0]["id"], 2);
    assert_eq!(page["complete"], false);
    assert_eq!(page["omitted"]["unavailable_records"], 1);
    assert_eq!(case.read(1).await?["original_status"], "changed");
    let dashboard = case.view(
        "evidence",
        WebQuery {
            id: Some(1),
            ..Default::default()
        },
    )?;
    assert_eq!(dashboard["status"], "changed");
    assert!(dashboard["raw"].is_null());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn evidence_verifies_a_growing_original_only_if_the_indexed_prefix_matches() -> Result<()> {
    let case = Case::new()?;
    let original = "original event\n";
    let path = case.write("events.log", original)?;
    case.discover(std::slice::from_ref(&path))?;
    case.index(1).await?;
    fs::write(&path, format!("{original}unindexed event\n"))?;

    let verified = case.read(1).await?;
    assert_eq!(verified["original_status"], "verified_prefix");
    assert_eq!(verified["raw_message"], "original event");
    assert_eq!(verified["verified_byte_size"], original.len());
    assert_eq!(verified["sha256"], verified["indexed_sha256"]);
    let search = case
        .tool("query", json!({"text":"unindexed event"}))
        .await?;
    assert!(rows(&search)?.is_empty());
    assert_eq!(search["complete"], false);

    fs::write(&path, "modified event\nunindexed event\n")?;
    let changed = case.read(1).await?;
    assert_eq!(changed["original_status"], "changed");
    assert_eq!(changed["payload_available"], false);
    Ok(())
}

#[tokio::test]
async fn historical_context_reads_adjacent_records_from_the_same_verified_revision() -> Result<()> {
    let case = Case::new()?;
    let mut content = (1..=41)
        .map(|id| format!("routine event {id}\n"))
        .collect::<String>();
    let source = case.write("events.log", &content)?;
    case.discover(std::slice::from_ref(&source))?;
    case.index(1).await?;
    content.push_str("routine event 42\n");
    fs::write(&source, &content)?;
    case.index(1).await?;
    fs::write(&source, format!("{content}routine event 43\n"))?;
    case.index(1).await?;
    fs::write(&source, content)?;

    let evidence = case.tool("read", json!({"id":"E39","context":4})).await?;
    assert_eq!(evidence["original_status"], "verified_indexed");
    let neighbors = evidence["neighbors"]
        .as_array()
        .context("Missing neighboring evidence")?;
    assert_eq!(neighbors.len(), 8);
    assert_eq!(neighbors[0]["record_id"], 35);
    assert_eq!(neighbors[6]["raw_message"], "routine event 42");
    assert_eq!(neighbors[6]["sha256"], evidence["sha256"]);
    assert_eq!(neighbors[7]["record_id"], 43);
    assert_eq!(neighbors[7]["payload_available"], false);
    Ok(())
}

#[tokio::test]
async fn core_and_dashboard_continue_by_id_and_nanosecond_time_order() -> Result<()> {
    let case = Case::new()?;
    let source = case.write(
        "events.log",
        concat!(
            "2026-11-01T06:00:00.000000900Z initially indexed, latest in time\n",
            "2026-11-01T06:00:00.000000100Z first event at earliest time\n",
            "2026-11-01T06:00:00.000000100Z second event at earliest time\n",
            "a record without a timestamp\n",
        ),
    )?;
    case.discover(&[source])?;
    case.index(1).await?;
    let first = case.tool("query", json!({"limit":1})).await?;
    assert_eq!(first["next_after_id"], 1);
    let rest = case
        .tool(
            "query",
            json!({"after_id":first["next_after_id"],"limit":3}),
        )
        .await?;
    assert_eq!(rest["items"][0]["id"], 2);
    assert_eq!(rest["items"][2]["id"], 4);
    assert!(rest["next_after_id"].is_null());

    let mut cursor = None;
    for expected in [2, 3, 1] {
        let core = case
            .tool(
                "query",
                json!({"sort":"timestamp","after_id":cursor,"limit":1}),
            )
            .await?;
        let dashboard = case.view(
            "records",
            WebQuery {
                sort: Some(crate::query::RecordOrder::Utc),
                after_id: cursor,
                limit: 1,
                ..Default::default()
            },
        )?;
        assert_eq!(core["items"][0]["id"], expected);
        assert_eq!(dashboard["items"][0]["id"], expected);
        assert_eq!(
            dashboard["items"][0]["timestamp"],
            core["items"][0]["timestamp"]
        );
        assert_eq!(dashboard["next_after_id"], core["next_after_id"]);
        assert_eq!(core["omitted"]["unknown_timestamps"], 1);
        cursor = core["next_after_id"].as_i64();
    }
    assert!(cursor.is_none());
    Ok(())
}

#[test]
fn discovery_excludes_case_configuration_and_runtime_even_on_resume() -> Result<()> {
    let case = Case::new()?;
    let parent = case.directory.path().canonicalize()?;
    let mut excluded_paths = vec![parent.join("case")];
    for folder in ["config", "pi", "skills"] {
        fs::create_dir(parent.join(folder))?;
        case.write(&format!("{folder}/private.txt"), "not a log")?;
        excluded_paths.push(parent.join(folder));
    }
    excluded_paths.push(case.write("lia", "binary")?.canonicalize()?);
    let log = case.write("config-extra.log", "event")?.canonicalize()?;
    let options = ImportOptions {
        excluded_paths,
        ..Default::default()
    };
    let refresh = |root: &std::path::Path| {
        inventory::refresh(&case.conn, &[root.to_owned()], &options, &case.cancelled)
    };
    assert_eq!(refresh(&parent)?["seen"], 1);
    assert!(refresh(&parent.join("config/private.txt")).is_err());
    assert!(refresh(&parent.join("case")).is_err());
    assert_eq!(refresh(&parent)?["seen"], 1);
    super::check_input_separation(&case.conn, &options.excluded_paths)?;
    assert!(super::check_input_separation(&case.conn, &[log]).is_err());
    assert!(super::check_input_separation(&case.conn, &[parent]).is_err());
    Ok(())
}
