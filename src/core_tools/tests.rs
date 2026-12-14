use super::import::{ImportConfig, operator_clock};
use super::*;
use crate::ingest::ImportOptions;

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Seek, SeekFrom, Write},
};

fn complete_report_review(context: &mut Context<'_>, path: &str) -> Result<Value> {
    let mut page = context.execute("report_review", &json!({"path":path}))?;
    if page["review_state"] == "field_review_needed" {
        page = context.execute(
            "report_review",
            &json!({"path":path,
            "no_field_checks_reason":"This fixture tests citation retrieval only."}),
        )?;
    }
    ensure!(
        page["publishable"] == true,
        "Fixture review did not complete: {page}"
    );
    Ok(page)
}

#[test]
fn count_distinguishes_one_record_from_the_source_with_the_same_number() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let input = root.join("sample.log");
    fs::write(&input, "first entry\nsecond entry\n")?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[input], &ImportOptions::default())?;
    let state = State::open(&root.join("case.sqlite"))?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(root, None)?,
        case_id: "fixture",
    };
    let file = context.execute("count", &json!({"source":1,"patterns":["second"]}))?;
    assert_eq!(file["records"], 2);
    assert_eq!(file["patterns"][0]["records"], 1);
    assert!(file.get("count_guidance").is_none());

    let record = context.execute("count", &json!({"id":1,"save":false}))?;
    assert_eq!(record["records"], 1);
    let note = record["count_guidance"].as_str().unwrap();
    assert!(note.contains("E1") && note.contains("source"));
    let patterns = context.execute("count", &json!({"id":1,"patterns":["second"]}))?;
    assert_eq!(patterns["records"], 1);
    assert_eq!(patterns["patterns"][0]["records"], 0);
    assert_eq!(patterns["count_guidance"], note);

    let zero = context.execute(
        "count",
        &json!({"id":1,"source":1,"text":"second","details":true}),
    )?;
    assert_eq!(zero["records"], 0);
    assert_eq!(zero["count_guidance"], note);
    let replay = context.execute("case_state", &json!({"query_id":zero["query_id"]}))?;
    let saved = &replay["saved_query"];
    assert_eq!(
        saved["selector"],
        json!({"id":1,"source":1,"text":"second"})
    );
    assert_eq!(saved["measurement"]["count_guidance"], note);
    assert_eq!(saved["measurement"]["records"], 0);
    Ok(())
}

#[test]
fn field_diagnostics_follow_count_query_group_and_classification_condition_semantics() -> Result<()>
{
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let input = root.join("typed.csv");
    fs::write(
        &input,
        "status,message\n200,fixture match\n404,other sample\n",
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    inventory::refresh(
        &conn,
        std::slice::from_ref(&input),
        &ImportOptions::default(),
        &cancelled,
    )?;
    let state = State::open(&root.join("case.sqlite"))?;
    let files = CaseFiles::new(root, None)?;
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    assert_eq!(
        context.execute("index_source", &json!({"id":1}))?["records"],
        2
    );
    let source = 1;
    let wrong_type = json!({"op":"field","field":"status","value":200});
    let missing = json!({"op":"field","field":"Status","value":"200"});
    let same_type = json!({"op":"field","field":"status","value":"201"});
    for (condition, expected) in [
        (&wrong_type, "type_mismatch"),
        (&missing, "field_missing"),
        (&same_type, "no_matching_value"),
    ] {
        let count = context.execute("count", &json!({"source":source,"where":condition}))?;
        assert_eq!(count["records"], 0, "{count}");
        assert_eq!(
            count["field_diagnostics"]["items"][0]["status"], expected,
            "{count}"
        );
        let id = count["query_id"].as_i64().unwrap();
        let insert = format!("{{{{lia:zero Q{id}}}}}");
        let rendered = report_measurement::render(&state, &insert);
        if expected == "no_matching_value" {
            assert_eq!(count["measurement_insert"]["zero"], insert);
            let text = rendered?;
            assert!(text.contains("No records matched") && text.contains(&condition.to_string()));
        } else {
            assert!(count.get("measurement_insert").is_none());
            assert!(rendered.is_err());
        }
        let rows = context.execute("query", &json!({"source":source,"where":condition}))?;
        assert_eq!(rows["items"], json!([]));
        assert_eq!(
            rows["field_diagnostics"]["items"][0]["status"], expected,
            "{rows}"
        );
    }
    let selector = json!({"source":source,"where":wrong_type});
    let classify = context.execute("classify", &json!({"action":"preview","selector":selector}))?;
    assert_eq!(classify["records"], 0, "{classify}");
    assert!(classify["review"].is_null());
    assert_eq!(
        classify["field_diagnostics"]["items"][0]["status"], "type_mismatch",
        "{classify}"
    );
    assert!(context.execute("classify", &json!({"action":"set","selector":selector,"status":"suspicious","reason":"Fixture","evidence":[]})).is_err());
    let group = context.execute(
        "group",
        &json!({"source":source,"field":"Status","save":false}),
    )?;
    assert_eq!(group["matching_records"], 2);
    assert_eq!(group["total_groups"], 0);
    assert_eq!(
        group["field_diagnostics"]["items"][0]["status"], "field_missing",
        "{group}"
    );
    let text = json!({"op":"text","text":"fixture match"});
    let count = context.execute(
        "count",
        &json!({"source":source,"where":{"op":"or","terms":[wrong_type,text]},"save":false}),
    )?;
    assert_eq!(count["records"], 1);
    assert_eq!(
        count["field_diagnostics"]["items"][0]["status"],
        "type_mismatch"
    );
    let count = context.execute(
        "count",
        &json!({"source":source,"where":{"op":"not","term":wrong_type},"save":false}),
    )?;
    assert_eq!(count["records"], 2);
    Ok(())
}

#[test]
fn preview_and_index_agree_on_fractional_timestamp_conflicts() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let input = root.join("clock.csv");
    fs::write(
        &input,
        concat!(
            "clock,message\n",
            "2026-06-02T10:22:13.51+09:00,first sample\n",
            "2026-06-02T10:22:14.509504+09:00,second sample\n"
        ),
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    inventory::refresh(
        &conn,
        std::slice::from_ref(&input),
        &ImportOptions::default(),
        &cancelled,
    )?;
    let state = State::open(&root.join("case.sqlite"))?;
    let files = CaseFiles::new(root, None)?;
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let request = |format| {
        json!({"id":1,"options":{"parser":{
            "type":"native","timestamp_field":"clock","timestamp_format":format,
        }}})
    };
    let unsafe_options = request("%Y-%m-%dT%H:%M:%S.%f%:z");
    let preview = context.execute("preview_import", &unsafe_options)?;
    assert_eq!(
        preview["timestamp_validation"]["blocking"], true,
        "{preview}"
    );
    let error = context
        .execute("index_source", &unsafe_options)
        .unwrap_err();
    assert!(format!("{error:#}").contains("Timestamp format conflict"));
    assert_eq!(query::overview(&conn)?["records"], 0);
    let fixed = request("%Y-%m-%dT%H:%M:%S%.f%:z");
    let preview = context.execute("preview_import", &fixed)?;
    assert_eq!(
        preview["timestamp_validation"]["blocking"], false,
        "{preview}"
    );
    assert_eq!(context.execute("index_source", &fixed)?["records"], 2);
    let before = context.execute("query", &json!({"id":1}))?;
    let time = before["items"][0]["timestamp"]
        .as_str()
        .context("Expected indexed timestamp")?;
    assert_eq!(
        DateTime::parse_from_rfc3339(time)?.timestamp_subsec_nanos(),
        510_000_000
    );
    // Replacing an existing index with a conflicting formatter cannot retire its evidence.
    let mut replacement = unsafe_options;
    replacement["replace_scope"] = json!(true);
    assert!(context.execute("index_source", &replacement).is_err());
    assert_eq!(
        context.execute("query", &json!({"id":1}))?["items"][0]["timestamp"],
        time
    );
    Ok(())
}

#[test]
fn source_schema_pages_bounded_current_samples_with_exact_integer_examples() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let original = fixture.path().join("events.jsonl");
    fs::write(
        &original,
        concat!(
            "{\"a\":true,\"b\":2,\"c\":\"event\",\"d\":null,\"ts\":\"2026-07-01T12:00:00Z\",",
            "\"event\":{\"a/b\":9007199254740993,\"~key\":null}}\n",
            "{\"event\":{},\"ts\":\"unknown\"}\n",
            "broken\n",
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    let cancelled = AtomicBool::new(false);
    ingest::import_with_cancel(
        &mut conn,
        std::slice::from_ref(&original),
        &ImportOptions::default(),
        &cancelled,
    )?;
    let args: SourcesArgs = serde_json::from_value(json!({"source":1,"schema":true}))?;
    assert_eq!(args.source, Some(1));
    assert!(args.schema);
    let first = source_schema(&conn, 1, 0, &cancelled)?;
    assert_eq!(first["scope_basis"], "parser_sample");
    assert_eq!(first["sample_origin"], "live_original");
    assert_eq!(first["indexed_revision_verified"], false);
    assert_eq!(first["sampled_parsed_records"], 2);
    assert_eq!(first["sampled_unknown_timestamps"], 2);
    assert_eq!(first["sampled_parse_failures"], 1);
    assert_eq!(first["next_offset"], SOURCE_SCHEMA_PAGE_SIZE);
    let state = State::open(&fixture.path().join("case.sqlite"))?;
    let session = "fixture";
    let mut evidence = EvidencePager::default();
    let both = execute(
        &conn,
        &state,
        session,
        "sources",
        &json!({"source":1,"schema":true,"timeline":true}),
        &cancelled,
        &mut evidence,
    )?;
    assert_eq!(both["fields"], first["fields"]);
    assert_eq!(both["timeline"], query::source_clock_stats(&conn, 1)?);
    let choices = execute(
        &conn,
        &state,
        session,
        "sources",
        &json!({"schema":true,"timeline":true}),
        &cancelled,
        &mut evidence,
    )?;
    assert_eq!(choices["select_source"], true);
    assert_eq!(
        execute(
            &conn,
            &state,
            session,
            "sources",
            &choices["items"][0]["detail_args"],
            &cancelled,
            &mut evidence
        )?,
        both
    );
    let following = execute(
        &conn,
        &state,
        session,
        "sources",
        &json!({"source":1,"schema":true,"timeline":true,"offset":SOURCE_SCHEMA_PAGE_SIZE}),
        &cancelled,
        &mut evidence,
    )?;
    assert!(following.get("timeline").is_none());
    let second = source_schema(&conn, 1, SOURCE_SCHEMA_PAGE_SIZE, &cancelled)?;
    assert_eq!(second["next_offset"], Value::Null);
    assert_eq!(following, second);
    let fields: Vec<_> = [first, second]
        .into_iter()
        .flat_map(|page| page["fields"].as_array().cloned().unwrap_or_default())
        .collect();
    let nested = fields
        .iter()
        .find(|field| field["path"] == "/event/a~1b")
        .context("Nested field sample missing")?;
    assert_eq!(nested["types"], json!(["integer"]));
    assert_eq!(nested["sampled_present"], 1);
    assert_eq!(nested["sampled_missing"], 1);
    assert_eq!(nested["sample_values"][0]["value"], Value::Null);
    assert_eq!(nested["sample_values"][0]["value_json"], "9007199254740993");
    let nullable = fields
        .iter()
        .find(|field| field["path"] == "/event/~0key")
        .context("Nullable field sample missing")?;
    assert_eq!(nullable["types"], json!(["null"]));
    assert_eq!(nullable["sampled_present"], 1);

    fs::write(&original, "{\"replacement\":true}\n")?;
    let updated = source_schema(&conn, 1, 0, &cancelled)?;
    assert_eq!(updated["fields"][0]["path"], "/replacement");
    assert_eq!(updated["indexed_revision_verified"], false);
    fs::remove_file(&original)?;
    let unavailable = source_schema(&conn, 1, 0, &cancelled).unwrap_err();
    assert!(format!("{unavailable:#}").contains("Original is missing"));
    Ok(())
}

#[test]
fn broad_classification_binds_review_to_exact_members_and_requires_sample_evidence() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("events.log");
    let original = "match marker\nother\n".repeat(5);
    fs::write(&source, &original)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    let options = ImportOptions::default();
    ingest::import_with_cancel(
        &mut conn,
        std::slice::from_ref(&source),
        &options,
        &cancelled,
    )?;
    let state = State::open(&fixture.path().join("investigation.sqlite"))?;
    let files = CaseFiles::new(fixture.path(), None)?;
    let mut pager = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let selector = json!({"source":1,"text":"marker"});
    let mut set = json!({
        "action":"set","status":"undetermined","selector":selector,
        "reason":"Representative fixture records need follow-up", "evidence":[1,5,9],
    });
    assert!(
        context
            .execute("classify", &set)
            .unwrap_err()
            .to_string()
            .contains("Preview")
    );
    let preview_args = json!({"action":"preview","selector":selector});
    let preview = context.execute("classify", &preview_args)?;
    assert_eq!(preview["records"], 5);
    assert_eq!(preview["required_evidence_ids"], json!([1, 5, 9]));
    let representatives = preview["representatives"].as_array().unwrap();
    assert_eq!(
        representatives
            .iter()
            .map(|item| item["id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 5, 9]
    );
    assert_eq!(representatives[1]["excerpt"], "match marker");
    set["review"] = preview["review"].clone();
    set["evidence"] = json!([1, 9]);
    assert!(
        context
            .execute("classify", &set)
            .unwrap_err()
            .to_string()
            .contains("representative IDs [1, 5, 9]")
    );
    set["evidence"] = json!([1, 5, 9]);
    set["selector"]["text"] = json!("match marker");
    assert!(
        context
            .execute("classify", &set)
            .unwrap_err()
            .to_string()
            .contains("Preview")
    );
    assert!(state.classifications()?.is_empty());
    set["selector"] = selector;
    assert_eq!(context.execute("classify", &set)?["records"], 5);
    assert_eq!(state.classifications()?.len(), 1);
    fs::write(&source, format!("{original}match marker\n"))?;
    ingest::import_with_cancel(
        &mut conn,
        std::slice::from_ref(&source),
        &options,
        &cancelled,
    )?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    assert!(
        context
            .execute("classify", &set)
            .unwrap_err()
            .to_string()
            .contains("Preview")
    );
    assert_eq!(context.execute("classify", &preview_args)?["records"], 6);
    assert_eq!(state.classifications()?.len(), 1);
    Ok(())
}

#[test]
fn saved_query_evidence_is_idempotent_paged_and_stable_after_import() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("events.jsonl");
    let label = "가".repeat(61);
    let contents = (0..45)
        .map(|code| {
            let event = json!({"event":{"code":code},"message":"RAW_LOG_SENTINEL",
                "a":format!("{label}{code}"),"b":label,"c":label,"d":label});
            format!("{event}\n")
        })
        .collect::<String>();
    fs::write(&source, &contents)?;
    let path = root.join("investigation.sqlite");
    let state = State::open(&path)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
    )?;
    let cancelled = AtomicBool::new(false);
    let files = CaseFiles::new(&root, None)?;
    let session = "fixture";
    let group = json!({"source":1,"paths":["/event/code"]});
    let catalog = tools();
    for name in ["count", "group", "query"] {
        let tool = catalog.iter().find(|tool| tool.name == name).unwrap();
        assert_eq!(tool.mutates(&json!({})), name != "query");
        assert!(tool.mutates(&json!({"save":true})));
        assert!(!tool.mutates(&json!({"save":false})));
    }
    let group_tool = catalog.iter().find(|tool| tool.name == "group").unwrap();
    assert!(!group_tool.mutates(&json!({"snapshot":"token","offset":10})));
    {
        let mut evidence = EvidencePager::default();
        let mut groups = GroupPager::default();
        let mut context = Context {
            conn: &conn,
            state: &state,
            session,
            cancelled: &cancelled,
            evidence: &mut evidence,
            groups: &mut groups,
            reviews: &mut Reviews::default(),
            files: &files,
            case_id: "case",
        };
        let saved = state.run_operation(
            "fixture-group-save",
            "group",
            &group,
            crate::state::OperationKind::Sqlite,
            || context.execute("group", &group),
        )?;
        let repeated = state.run_operation(
            "fixture-group-save",
            "group",
            &group,
            crate::state::OperationKind::Sqlite,
            || panic!("The saved aggregate must not rerun"),
        )?;
        let receipt = saved
            .result
            .as_ref()
            .with_context(|| format!("Saved group receipt failed: {:?}", saved.error))?;
        assert_eq!(receipt["query_id"], 1);
        assert_eq!(repeated.result, saved.result);
        assert_eq!(
            state.activity_page(5, None)?["items"][0]["result"]["query_id"],
            1
        );
        let continuation = context.execute(
            "group",
            &json!({"snapshot":receipt["snapshot"],"offset":receipt["next_offset"]}),
        )?;
        assert_eq!(continuation["query_id"], receipt["query_id"]);
        assert_eq!(
            continuation["saved_captured_at"],
            receipt["saved_captured_at"]
        );
        assert_eq!(continuation["items"][0]["representative_id"], 11);
        assert_eq!(context.execute("group", &group)?["query_id"], 1);
        assert!(
            context.execute(
                "group",
                &json!({"source":1,"paths":["/event/code"],"save":false})
            )?["query_id"]
                .is_null()
        );
        let count = json!({"source":1,"patterns":["CODE","absent-fixture"]});
        assert_eq!(context.execute("count", &count)?["query_id"], 2);
        let repeat_count =
            json!({"source":1,"patterns":count["patterns"],"details":true,"save":true});
        assert_eq!(context.execute("count", &repeat_count)?["query_id"], 2);
        assert!(context.execute("count", &json!({"source":1,"save":false}))?["query_id"].is_null());
        assert!(context.execute("query", &json!({"source":1,"limit":2}))?["query_id"].is_null());
        assert_eq!(
            context.execute("query", &json!({"source":1,"save":true,"limit":2}))?["query_id"],
            3
        );
        let status = context.execute("case_state", &json!({"query_id":1}))?;
        let saved_args = &status["saved_query"]["measurement"]["next_args"];
        assert_eq!(&receipt["saved_page"]["args"], saved_args);
        assert_eq!(saved_args, &json!({"query_id":1,"query_offset":10}));
        let saved_next = context.execute("case_state", saved_args)?;
        assert_eq!(
            saved_next["saved_query"]["measurement"]["items"][0]["representative_id"],
            11
        );
        assert_eq!(
            status["saved_query"]["freshness"]["indexed_state"],
            "unchanged"
        );
        assert_eq!(
            context.execute("case_state", &json!({"limit":4}))?["recent_queries"][0]["id"],
            3
        );
        let list = context.execute("case_state", &json!({"queries":true,"limit":2}))?;
        assert_eq!(list["next_before"], 2);
        assert_eq!(
            context.execute("case_state", &json!({"queries":true,"before":2}))?["items"][0]["id"],
            1
        );
        assert!(
            context
                .execute("case_state", &json!({"query_id":2,"query_offset":2}))
                .is_err()
        );

        let large_capture = context.execute(
            "group",
            &json!({"source":1,"fields":["a","b","c","d"],"save":true}),
        )?;
        let group_id = large_capture["query_id"]
            .as_i64()
            .context("Missing group capture ID")?;
        let capture = state.saved_query(group_id)?;
        let mut direct_queries = vec![1, 3, group_id];
        for _ in 0..7 {
            direct_queries.push(state.save_query(
                "group",
                Utc::now(),
                40,
                true,
                &capture["payload"],
            )?);
        }
        let linked = context.execute(
            "finding",
            &json!({"kind":"fact","title":"Synthetic count",
            "body":"A count was captured.","query_ids":[2]}),
        )?;
        let q_refs = direct_queries
            .iter()
            .map(|id| format!("[Q{id}]"))
            .collect::<Vec<_>>()
            .join(", ");
        let body = format!(
            "# Capture proof\n\nCaptured groups and query {q_refs}. Finding [F{}].",
            linked["id"]
        );
        fs::remove_file(&source)?;
        context.execute("work_write", &json!({"path":"capture.md","content":body}))?;
        let review = complete_report_review(&mut context, "capture.md")?;
        let published = context.execute(
            "finalize_report",
            &json!({"path":"capture.md","title":"Capture proof","expected_sha256":review["draft_sha256"]}),
        )?;
        assert_eq!(published["query_count"], direct_queries.len() + 1);
        let report_id = published["id"].as_i64().context("Missing report ID")?;
        let stored = state.report_markdown(report_id)?;
        let markdown = fs::read_to_string(root.join("reports/capture.md"))?;
        assert_eq!(markdown, report::published_markdown(&stored));
        assert!(!stored.contains("\"measurement\":"));
        assert!(stored.len() < 16 * 1024);
        let bytes = fs::read(root.join("reports/capture.evidence.json"))?;
        assert!(bytes.len() > MAX_REPORT_BYTES);
        let sidecar: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(sidecar["direct_queries"], json!(direct_queries));
        assert_eq!(sidecar["findings"][0]["query_ids"], json!([2]));
        assert_eq!(report::report_evidence(&state, &stored)?.unwrap(), sidecar);
        for query in sidecar["queries"].as_array().unwrap() {
            let saved = state.saved_query(query["query_id"].as_i64().unwrap())?;
            assert_eq!(query["revision"], saved["payload"]["revision"]);
            assert_eq!(query["measurement"], saved["payload"]["measurement"]);
        }
        assert_eq!(
            sidecar["queries"][0]["measurement"]["items"]
                .as_array()
                .unwrap()
                .len(),
            40
        );
        assert_eq!(
            sidecar["queries"][1]["measurement"]["patterns"][0]["ref"],
            "E1"
        );
        assert_eq!(sidecar["queries"][2]["measurement"]["items"][1]["id"], 2);

        let sqlite = rusqlite::Connection::open(&path)?;
        sqlite.execute(
            "INSERT INTO saved_queries(kind,captured_at,result_count,complete,payload,payload_bytes)
             VALUES ('count','2026-12-01T00:00:00Z',0,1,'{}',32*1024*1024)",
            [],
        )?;
        let capacity = context.execute("count", &json!({"id":1}))?;
        assert_eq!(capacity["records"], 1);
        assert!(capacity.get("query_id").is_none());
        assert_eq!(
            capacity["persistence"],
            json!({"status":"unsaved","reason":"case_storage_full"})
        );
    }
    drop(state);
    let state = State::open_read_only(&path)?;
    let result = state.saved_query(3)?;
    assert_eq!(result["payload"]["measurement"]["items"][1]["id"], 2);
    assert!(!result.to_string().contains("RAW_LOG_SENTINEL"));
    assert_eq!(
        state.saved_query(2)?["payload"]["measurement"]["records"],
        45
    );
    assert_eq!(
        state.saved_query(2)?["payload"]["measurement"]["patterns"][0],
        json!({"pattern":"CODE","records":45,"representative_id":1,"ref":"E1"})
    );
    fs::write(
        &source,
        format!("{contents}{{\"event\":{{\"code\":47}}}}\n"),
    )?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
    )?;
    fs::remove_file(&source)?;
    let captured = saved_query(&conn, &state, 1, Some(30))?;
    let group = &captured["saved_query"];
    assert_eq!(group["result_count"], 40);
    assert_eq!(
        group["freshness"],
        json!({"indexed_state":"changed","originals_revalidated":false})
    );
    let measurement = &group["measurement"];
    assert_eq!(measurement["items"][0]["representative_id"], 31);
    assert_eq!(measurement["items"][0]["key_fields"][0]["label"], "30");
    assert_eq!(measurement["labels"], "bounded_typed_previews");
    assert_eq!(measurement["more_uncaptured_buckets"], true);
    assert_eq!(measurement["next_offset"], Value::Null);
    assert_eq!(
        saved_query(&conn, &state, 2, None)?["saved_query"]["measurement"]["records"],
        45
    );
    Ok(())
}

#[test]
fn access_parser_is_optional_and_shared_by_queries_and_verified_reads() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("gateway.txt");
    let raw = r#"node - staff [03/Jan/2025:01:23:45 -0330] "GET /news HTTP/2" 304 -"#;
    fs::write(
        &source,
        format!("\"{raw}\"\r\n{raw} \"-\" \"Browser\"\n\"{raw}"),
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancel = AtomicBool::new(false);
    inventory::refresh(
        &conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
        &cancel,
    )?;
    let call = |name, args| import_tool(&conn, name, &args, "case", None, &cancel);
    let preview = call("preview_import", json!({"id":1}))?;
    assert!(
        preview.get("suggested_parser").is_none(),
        "A malformed wrapper must not be accepted"
    );
    fs::write(&source, format!("\"{raw}\"\r\n{raw} \"-\" \"Browser\""))?;
    inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancel)?;
    let preview = call("preview_import", json!({"id":1}))?;
    assert_eq!(preview["parser_rule"], "native");
    assert_eq!(preview["suggested_parser"], json!({"type":"web_access"}));
    assert!(preview.get("index_args").is_none());
    let args = json!({"id":1,"options":{"parser":preview["suggested_parser"]}});
    let parsed = call("preview_import", args.clone())?;
    assert_eq!(parsed["index_args"], args);
    assert_eq!(parsed["sampled_parse_failures"], 0);
    assert_eq!(parsed["timestamp_status_counts"]["normalized"], 2);
    assert_eq!(parsed["samples"][0]["fields"]["user"], "staff");
    assert!(
        call(
            "preview_import",
            json!({"id":1,"options":{"parser":{"type":"web_access","timestamp_field":"other"}}})
        )
        .is_err()
    );
    let indexed = call("index_source", args)?;
    assert_eq!(indexed["timestamp_status_counts"]["normalized"], 2);
    let groups = query::groups(
        &conn,
        &Search::default(),
        &GroupMode::Field {
            field: "status".into(),
        },
        10,
        0,
    )?;
    assert_eq!(groups["items"][0]["key"], "304");
    assert_eq!(groups["items"][0]["count"], 2);
    let selected = read_records(
        &conn,
        tool_arguments(json!({"id":"E2","fields":["user_agent","method"],"context":0}))?,
        &mut EvidencePager::default(),
        &cancel,
    )?;
    assert_eq!(selected["original_status"], "verified");
    assert_eq!(selected["parsed_fields"]["user_agent"], "Browser");
    Ok(())
}

#[test]
fn group_limit_only_restricts_new_live_rankings() {
    let page = json!({"truncated":true,"next_offset":query::MAX_OFFSET+1});
    let snapshot = model_group_page(page.clone(), &json!({}), true, Some("token"));
    assert_eq!(snapshot["next_args"]["offset"], query::MAX_OFFSET + 1);
    let live = model_group_page(page, &json!({}), true, None);
    assert_eq!(live["truncated"], true);
    assert!(live["next_offset"].is_null() && live.get("next_args").is_none());
    assert!(live["pagination_limit"].is_string());
}

#[test]
fn field_overview_limits_single_record_examples_to_a_complete_distribution() {
    let mut rows =
        vec![json!({"key":"common","key_type":"VARCHAR","count":5,"representative_id":1})];
    for id in 6..16 {
        rows.push(json!({"key_fields":[{"label":format!("value-{id}"),"field_type":"VARCHAR"}],"count":1,"representative_id":id}));
    }
    let mut measurement =
        json!({"capture_range":{"groups_before":0,"groups_after":0},"items":rows});
    let mut first = json!({});
    add_field_overview(&measurement, 10, &mut first);
    assert_eq!(first["remaining_buckets"][0]["ref"], "E15");
    let sample = &first["single_record_groups"];
    assert_eq!(sample["in_grouped_scope"], 10);
    assert_eq!(sample["omitted"], 2);
    assert_eq!(
        sample["read_args"],
        json!({"ids":["E6","E7","E8","E9","E10","E11","E12","E13"]})
    );
    measurement["capture_range"]["groups_after"] = json!(1);
    let mut partial = json!({});
    add_field_overview(&measurement, 1, &mut partial);
    assert_eq!(partial, json!({}));
}

#[test]
fn field_group_tail_preview_stays_outside_saved_pages_even_across_ties() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let source = root.join("groups.jsonl");
    let mut content = String::new();
    for n in 1..=75 {
        let row = json!({
            "key":format!("g{n}"),
            "typed":match n { 74 => json!(1), 75 => json!("1"), _ => json!(format!("g{n}")) },
            "nested":{"key":format!("g{}", if n <= 45 { n } else { 1 })},
            "long":format!("{}{n}", "\u{1}".repeat(80))
        });
        let copies = if n <= 39 {
            3
        } else if n <= 43 {
            2
        } else {
            1
        };
        content.push_str(&format!("{row}\n").repeat(copies));
    }
    fs::write(&source, content)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("case.sqlite"))?;
    let files = CaseFiles::new(root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };

    let first = context.execute("group", &json!({"field":"key","limit":17}))?;
    assert_eq!(first["total_groups"], 75);
    assert_eq!(first["matching_records"], 157);
    let tail = &first["tail_preview"];
    assert_eq!(tail["saved"], false);
    assert_eq!(tail["groups_outside_capture"], 35);
    assert_eq!(tail["shown"], 32);
    assert_eq!(tail["omitted"], 3);
    for (i, item) in tail["items"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            *item,
            json!({"key":format!("g{}",75-i),"key_type":"VARCHAR","count":1,"ref":format!("E{}",157-i)})
        );
    }
    let stored = state.saved_query(first["query_id"].as_i64().unwrap())?;
    let measurement = &stored["payload"]["measurement"];
    assert!(measurement.get("tail_preview").is_none());
    assert_eq!(measurement["items"].as_array().unwrap().len(), 40);
    assert_eq!(measurement["items"][39]["key"], "g40");
    assert_eq!(measurement["capture_range"], first["capture_range"]);
    let second = context.execute("group", &first["next_args"])?;
    let last = context.execute("group", &second["next_args"])?;
    let live = context.execute("group", &last["next_args"])?;
    assert_eq!(last["next_offset"], 40);
    assert_eq!(live["items"][0]["key"], "g41");
    for page in [
        second,
        last,
        live,
        context.execute("group", &json!({"field":"key","capture":true,"save":false}))?,
        context.execute("group", &json!({"paths":["/key","/nested/key"]}))?,
    ] {
        assert!(page.get("tail_preview").is_none());
    }

    let path = context.execute("group", &json!({"paths":["/nested/key"]}))?;
    assert_eq!(path["tail_preview"]["omitted"], 0);
    assert_eq!(
        path["tail_preview"]["items"],
        json!([
            {"key":"g45","key_type":"VARCHAR","count":1,"ref":"E127"}, {"key":"g44","key_type":"VARCHAR","count":1,"ref":"E126"},
            {"key":"g43","key_type":"VARCHAR","count":2,"ref":"E124"}, {"key":"g42","key_type":"VARCHAR","count":2,"ref":"E122"},
            {"key":"g41","key_type":"VARCHAR","count":2,"ref":"E120"}
        ])
    );
    let mixed = context.execute("group", &json!({"field":"typed"}))?;
    let typed = &mixed["tail_preview"]["items"];
    assert_eq!(typed[0]["key"], typed[1]["key"]);
    assert_eq!(typed[0]["key_type"], "VARCHAR");
    assert_eq!(typed[1]["key_type"], "UBIGINT");

    let escaped = context.execute("group", &json!({"field":"long"}))?;
    let tail = &escaped["tail_preview"];
    assert!(serde_json::to_vec(tail)?.len() <= 3 * 1024);
    let shown = tail["shown"].as_u64().unwrap();
    assert!((1..32).contains(&shown));
    assert_eq!(tail["omitted"], 35 - shown);
    Ok(())
}

#[test]
fn group_capture_pages_reuse_ranks_and_disclose_live_preview_loss() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("events.jsonl");
    let content = (0..45)
        .map(|index| format!("{{\"action\":\"event-{index}\"}}\n"))
        .collect::<String>();
    fs::write(&source, &content)?;
    let inputs = std::slice::from_ref(&source);
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    inventory::refresh(&conn, inputs, &ImportOptions::default(), &cancelled)?;
    ingest::import_with_cancel(&mut conn, inputs, &ImportOptions::default(), &cancelled)?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut evidence = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut evidence,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let full_query = context.execute("query", &json!({"source":1,"limit":10,"details":true}))?;
    let compact_query = context.execute("query", &json!({"source":1,"limit":10}))?;
    assert_eq!(
        compact_query["items"][0]["id"],
        full_query["items"][0]["id"]
    );
    assert_eq!(compact_query["next_after_id"], full_query["next_after_id"]);
    assert_eq!(
        compact_query["items"][0]["parsed_fields"],
        full_query["items"][0]["parsed_fields"]
    );
    assert!(compact_query["items"][0].get("path").is_none());
    let full_bytes = serde_json::to_vec(&full_query)?.len();
    let compact_bytes = serde_json::to_vec(&compact_query)?.len();
    eprintln!("Pi query/10 rows: {full_bytes} bytes with details, {compact_bytes} bytes compact");
    assert!(compact_bytes * 2 < full_bytes);
    let default_query = context.execute("query", &json!({}))?;
    assert_eq!(default_query["items"].as_array().unwrap().len(), 5);
    assert_eq!(default_query["next_after_id"], 5);
    let after = context.execute("query", &json!({"after_id":default_query["next_after_id"]}))?;
    assert_eq!(after["items"][0]["id"], 6);
    let full_group = context.execute(
        "group",
        &json!({"field":"action","source":1,"details":true}),
    )?;
    let first = context.execute(
        "group",
        &json!({"field":"action","source":1,"capture":true}),
    )?;
    let token = first["snapshot"].as_str().context("first capture token")?;
    assert_eq!(first["captured_buckets"], 40);
    assert_eq!(first["more_uncaptured_buckets"], true);
    assert_eq!(first["total_groups"], 45);
    assert!(first.get("tail_preview").is_none()); // All counts are identical.
    assert_eq!(first["matching_records"], 45);
    assert_eq!(first["grouped_records"], 45);
    assert_eq!(first["excluded_records"], 0);
    assert_eq!(
        first["capture_range"],
        json!({"start_offset":0,"end_offset":40,
        "captured_buckets":40,"groups_before":0,"groups_after":5})
    );
    assert_eq!(first["next_offset"], 10);
    assert_eq!(first["next_page_scope"], "snapshot");
    assert_eq!(first["next_args"], json!({"snapshot":token,"offset":10}));
    assert_eq!(first["query_id"], full_group["query_id"]);
    assert_eq!(full_group["bucket_scope"]["scope"]["source"], 1);
    assert_eq!(
        full_group["bucket_scope"]["grouping"],
        json!({"mode":"field","field":"action"})
    );
    assert_eq!(first["complete"], true);
    assert_eq!(
        first["items"][0]["key_sha256"],
        full_group["items"][0]["key_sha256"]
    );
    let full_bytes = serde_json::to_vec(&full_group)?.len();
    let compact_bytes = serde_json::to_vec(&first)?.len();
    eprintln!(
        "Pi group/10 buckets: {full_bytes} bytes with details, {compact_bytes} bytes compact with snapshot"
    );
    assert!(compact_bytes * 4 < full_bytes * 3);
    let paged = context.execute("group", &json!({"field":"action","source":1,"limit":17}))?;
    assert_eq!(paged["query_id"], first["query_id"]);
    assert_eq!(paged["items"].as_array().unwrap().len(), 17);
    let middle = context.execute("group", &paged["next_args"])?;
    let end = context.execute("group", &middle["next_args"])?;
    assert_eq!(end["items"].as_array().unwrap().len(), 6);
    assert_eq!(end["next_args"]["offset"], 40);
    assert_eq!(end["next_args"]["limit"], 17);
    assert!(end["next_args"].get("snapshot").is_none());
    assert!(
        context
            .execute("group", &json!({"source":1,"limit":0}))
            .is_err()
    );
    assert!(
        context
            .execute("group", &json!({"source":1,"limit":41}))
            .is_err()
    );
    let repeated = context.execute(
        "group",
        &json!({"source":1,"field":"action","capture":true,"save":true,
        "limit":10,"offset":10,"snapshot":token}),
    )?;
    assert_eq!(repeated["query_id"], first["query_id"]);
    assert!(
        context
            .execute(
                "group",
                &json!({"source":1,"field":"different","offset":10,"snapshot":token})
            )
            .is_err()
    );
    let subset = context.execute("group", &json!({"field":"action","text":"event-1"}))?;
    assert_eq!(subset["total_groups"], 11);
    let last_bucket = context.execute("group", &subset["next_args"])?;
    let summary = &subset["remaining_buckets"][0];
    assert_eq!(summary["key"], last_bucket["items"][0]["key"]);
    assert_eq!(summary["count"], last_bucket["items"][0]["count"]);
    assert!(first.get("remaining_buckets").is_none());
    let wrong_session = context
        .groups
        .page(&conn, "different-session", token, 10)
        .unwrap_err();
    assert!(wrong_session.to_string().contains("another session"));
    assert!(
        context
            .execute("group", &json!({"snapshot":token}))
            .unwrap_err()
            .to_string()
            .contains("next_offset")
    );
    assert!(
        context
            .execute("group", &json!({"snapshot":token,"offset":10,"source":1}))
            .is_err()
    );
    assert!(
        context
            .execute("group", &json!({"snapshot":token,"offset":40}))
            .is_err()
    );
    assert!(context.execute("index_source", &json!({"id":999})).is_err());

    fs::remove_file(&source)?;
    let next = context.execute("group", &first["next_args"])?;
    assert_eq!(next["captured_at"], first["captured_at"]);
    assert_eq!(next["query_id"], first["query_id"]);
    assert_eq!(next["capture_range"], first["capture_range"]);
    assert_eq!(next["inventory_scope"], first["inventory_scope"]);
    assert_eq!(next["bucket_scope"], first["bucket_scope"]);
    assert_eq!(next["items"][0]["representative_id"], 11);
    assert_eq!(next["items"][0]["count"], 1);
    assert_eq!(next["items"][0]["key_available"], false);
    assert_eq!(next["preview_coverage"]["available"], 0);
    let live = context.execute("group", &json!({"field":"action","source":1,"offset":10}))?;
    assert_eq!(live["items"], json!([]));
    assert_eq!(live["complete"], false);
    let count = context.execute("count", &json!({"source":1,"text":"event"}))?;
    assert_eq!(count["records"], 0);
    assert_eq!(count["complete"], false);
    assert_eq!(count["omitted"]["unavailable_records"], 45);
    assert_eq!(count["inventory_scope"]["missing"], 1);
    let coverage = context.execute("coverage", &json!({}))?;
    assert_eq!(coverage["unreviewed"], 45);
    assert_eq!(coverage["complete"], false);
    assert_eq!(coverage["inventory_scope"]["missing"], 1);
    let last = context.execute("group", &json!({"snapshot":token,"offset":30}))?;
    assert_eq!(last["items"].as_array().unwrap().len(), 10);
    assert_eq!(last["next_offset"], 40);
    assert_eq!(last["next_page_scope"], "current_index");
    assert_eq!(
        last["next_args"],
        json!({"field":"action","source":1,"capture":true,"offset":40})
    );
    assert!(last.get("snapshot").is_none());
    assert_eq!(last["query_id"], first["query_id"]);

    fs::write(&source, &content)?;
    context.execute("index_source", &json!({"id":1}))?;
    let changed = context
        .execute("group", &json!({"snapshot":token,"offset":10}))
        .unwrap_err();
    assert!(changed.to_string().contains("state changed"));
    assert!(changed.to_string().contains("Recover Q"));
    let tail = context.execute("group", &last["next_args"])?;
    assert_eq!(tail["items"].as_array().unwrap().len(), 5);
    assert!(tail["next_offset"].is_null());
    assert!(tail.get("next_args").is_none());
    let mut live = json!({"field":"action","source":1,"save":false,"details":true});
    let page = context.execute("group", &live)?;
    live["offset"] = json!(10);
    assert_eq!(page["next_args"], live);
    assert_eq!(page["next_page_scope"], "current_index");
    assert!(context.execute("group", &live)?["query_id"].is_null());
    assert_ne!(tail["query_id"], first["query_id"]);
    let tail_id = tail["query_id"].as_i64().context("Missing tail Q")?;
    let saved = context.execute("case_state", &json!({"query_id":tail_id}))?;
    let saved = &saved["saved_query"]["measurement"];
    assert_eq!(saved["total_groups"], 45);
    assert_eq!(saved["more_uncaptured_buckets"], false);
    assert_eq!(
        saved["capture_range"],
        json!({"start_offset":40,"end_offset":45,
        "captured_buckets":5,"groups_before":40,"groups_after":0})
    );
    assert_eq!(saved["capture_range"], tail["capture_range"]);

    let first = context.execute("group", &json!({"field":"action","capture":true}))?;
    for capture in &mut context.groups.captures {
        capture.expires_at = Instant::now();
    }
    let expired = context
        .execute("group", &json!({"snapshot":first["snapshot"],"offset":10}))
        .unwrap_err();
    assert!(expired.to_string().contains("expired"));
    assert!(expired.to_string().contains("Recover Q"));
    Ok(())
}

#[test]
fn checkpoint_prioritizes_measurements_linked_through_open_tasks() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let state = State::open(&fixture.path().join("case.sqlite"))?;
    let checked = state.save_query("count", Utc::now(), 6, true, &json!({
        "selector":{"source":1,"text":"scoped sample"},"revision":{},"measurement":{"records":6},
    }))?;
    let prior_finding = state.record_model_finding(
        "fact",
        "Saved measurement",
        "Uses a scoped result.",
        NodeCitations {
            records: &[],
            queries: &[checked],
        },
        "fixture",
    )?;
    let todo = state.record_todo(
        "Revisit the saved scope",
        "Inspect the linked count.",
        Some(prior_finding),
    )?;
    let recent = state.save_query("query", Utc::now(), 3, true, &json!({
        "selector":{"source":2},"revision":{},"measurement":{"items":[{},{},{}],"offset":10,"truncated":true},
    }))?;
    let case =
        json!({"findings":{"items":[]},"open_todos":[{"finding_id":prior_finding,"id":todo}]});
    let items = checkpoint_query_previews(&state, &case)?;
    assert_eq!(items[0]["id"], checked);
    assert_eq!(items[0]["related_findings"], json!([prior_finding]));
    assert_eq!(items[0]["related_todos"], json!([todo]));
    assert_eq!(items[0]["measurement_basis"], "matching_records");
    assert!(
        items[0]["selector_preview"]
            .as_str()
            .unwrap()
            .contains("scoped sample")
    );
    assert_eq!(items[1]["id"], recent);
    assert_eq!(items[1]["measurement_basis"], "page_rows");
    assert!(
        items[1]["scope_preview"]
            .as_str()
            .unwrap()
            .contains("offset 10")
    );
    let newer_todo = state.record_todo("Another task", "Check the source.", None)?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    let session = "fixture";
    let cancelled = AtomicBool::new(false);
    let mut evidence = EvidencePager::default();
    let mut case_state = |args| {
        execute(
            &conn,
            &state,
            session,
            "case_state",
            &args,
            &cancelled,
            &mut evidence,
        )
    };
    let queries = case_state(json!({"queries":true,"limit":1}))?;
    assert!(queries.get("open_todos").is_none());
    assert_eq!(
        case_state(json!({"queries":true,"query_id":checked}))?,
        case_state(json!({"query_id":checked}))?
    );
    let combined = case_state(json!({"queries":true,"todo_offset":0,"limit":1}))?;
    assert_eq!(combined["items"], queries["items"]);
    assert_eq!(combined["open_todos"][0]["id"], newer_todo);
    assert_eq!(combined["open_todos_next_offset"], 1);
    let next = case_state(json!({"queries":true,"todo_offset":1,"limit":1}))?;
    assert_eq!(next["open_todos"][0]["id"], todo);
    assert!(next["open_todos_next_offset"].is_null());
    Ok(())
}

#[test]
fn work_edits_recover_through_verified_lines_without_guessing_a_write() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    let mut context = Context {
        conn: &conn,
        state: &State::open(&root.join("case.sqlite"))?,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(root, None)?,
        case_id: "fixture",
    };
    let path = "revision.md";
    let draft = format!(
        "{}Métrique région Δ: 7\r\ncommon entry\r\ncommon entry",
        "heading\r\n".repeat(40)
    );
    let saved = context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let edit = |old: &str| {
        json!({"path":path,"expected_sha256":saved["sha256"],
        "replace":{"old":old,"new":"new text"}})
    };
    let mut mixed = edit("région");
    mixed["content"] = json!("unrelated text");
    let error = context
        .execute("work_write", &mixed)
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("Invalid arguments: ") && error.contains("Remove content"));
    assert!(!error.contains("unrelated text"));
    let read = context
        .execute(
            "work_read",
            &json!({"path":path,"offset":41,"line_count":1}),
        )
        .unwrap_err();
    assert!(read.to_string().contains("start_line"));

    for (old, code, line) in [
        ("common entry", "work_replace_ambiguous", 42),
        ("common missing entry", "work_replace_not_found", 1),
        ("Métrique région Δ: 8", "work_replace_not_found", 41),
    ] {
        let error = context.execute("work_write", &edit(old)).unwrap_err();
        let reply = error.downcast_ref::<WorkEditError>().unwrap().response();
        assert_eq!(reply["code"], code);
        let args = &reply["restart_args"];
        assert_eq!(args["start_line"], line);
        assert_eq!(args["expected_sha256"], saved["sha256"]);
        let page = context.execute("work_read", args)?;
        assert_eq!(page["lines"][0]["line"], line);
        assert_eq!(page["sha256"], saved["sha256"]);
    }
    assert_eq!(
        context.files.read_report_draft(path, &|_, _| Ok(false))?,
        draft
    );
    Ok(())
}

#[test]
fn repair_warning_pages_map_to_work_lines_after_expanding_a_measurement() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let source = root.join("events.log");
    fs::write(&source, "2024-01-01T00:00:00Z fixture observation\n")?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("case.sqlite"))?;
    let files = CaseFiles::new(root, None)?;
    let cancelled = AtomicBool::new(false);
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let group = context.execute("group", &json!({"source":1}))?;
    let query = group["query_id"].as_i64().context("Missing saved group")?;
    let path = "warning-pages.md";
    let labels = (100..117)
        .map(|id| format!("E{id} is a label."))
        .collect::<Vec<_>>()
        .join(" ");
    let draft = format!(
        "# Investigation\n\n{{{{lia:table Q{query} rows=1}}}}\n\n{labels}\n\nEvidence — [E1–E8] and [E1/Q{query}]. \\path\\F2 and `Q7`.\n"
    );
    let initial = context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let first = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(first["review_state"], "citations_pending", "{first}");
    assert_eq!(first["citation_warning_summary"]["total"], 19);
    assert_eq!(first["citation_warning_summary"]["shown"], 16);
    assert_eq!(first["citation_warning_summary"]["omitted"], 3);
    let tail = context.execute("report_review", &first["citation_warning_next_args"])?;
    let issue = &tail["citation_warnings"][1];
    assert_eq!(issue["kind"], "range", "{tail}");
    assert_eq!(issue["draft_line"], 7, "{issue}");
    assert!(issue["line"].as_u64().unwrap() > 7, "{issue}");
    let byte_offset = issue["byte_offset"].as_u64().unwrap();
    let group = &tail["citation_warnings"][2];
    assert_eq!(group["kind"], "group", "{group}");
    let group_offset = group["byte_offset"].as_u64().unwrap();
    assert_eq!(
        &draft.as_bytes()[byte_offset as usize..][.."[E1–E8]".len()],
        "[E1–E8]".as_bytes()
    );

    let request = |hash: &Value, references: Value| {
        json!({
            "path":path,"expected_sha256":hash,"citation_fixes":[
                {"byte_offset":byte_offset,"references":["E1"]},
                {"byte_offset":group_offset,"references":references},
            ],
        })
    };
    assert!(
        context
            .execute("work_write", &request(&initial["sha256"], json!(["E8"])))
            .is_err()
    );
    assert_eq!(fs::read_to_string(root.join("work").join(path))?, draft);
    assert!(
        context
            .execute(
                "work_write",
                &request(&json!("0".repeat(64)), json!(["E1"]))
            )
            .unwrap_err()
            .is::<WorkEditError>()
    );
    let fixed = context.execute(
        "work_write",
        &request(&initial["sha256"], json!(["E1", format!("Q{query}")])),
    )?;
    assert_eq!(fixed["citation_fixes_applied"], 2);
    assert!(
        context
            .execute("report_review", &first["citation_warning_next_args"])
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(root.join("work").join(path))?,
        draft
            .replace("[E1–E8]", "[E1]")
            .replace(&format!("[E1/Q{query}]"), &format!("[E1] [Q{query}]"))
    );
    let reviewed = complete_report_review(&mut context, path)?;
    let published = context.execute(
        "finalize_report",
        &json!({
            "path":path,"title":"Warnings retained","expected_sha256":reviewed["draft_sha256"],
        }),
    )?;
    let saved = state.report_markdown(published["id"].as_i64().unwrap())?;
    let evidence = report::report_evidence(&state, &saved)?.unwrap();
    assert_eq!(
        evidence["mechanical_review"]["citation_warnings"]["total"], 17,
        "{evidence}"
    );
    Ok(())
}

#[test]
fn review_and_publish_all_citations_beyond_the_first_metadata_batch() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let first = fixture.path().join("first.jsonl");
    let last = fixture.path().join("last.jsonl");
    let timestamp = "2026-04-01T12:00:04.123456789+02:00";
    let row = format!("{{\"timestamp\":\"{timestamp}\",\"status\":\"observed\"}}\n");
    let middle = fixture.path().join("intermediate.jsonl");
    fs::write(&first, row.repeat(101))?;
    fs::write(&middle, &row)?;
    fs::write(&last, &row)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        &[first, middle, last.clone()],
        &ImportOptions::default(),
    )?;
    conn.execute(
        "UPDATE records SET original_timestamp=repeat('x', 5000) WHERE id=2",
        [],
    )?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let mut draft = String::from("# Observations\n\n");
    for id in 1..=103 {
        let query = state.save_query(
            "count",
            Utc::now(),
            1,
            true,
            &json!({"selector":{"id":id},"measurement":{"records":1}}),
        )?;
        let finding = state.record_model_finding(
            "fact",
            &format!("Observation {id}"),
            "",
            NodeCitations {
                records: &[id],
                queries: &[query],
            },
            "fixture",
        )?;
        draft.push_str(&format!("[E{id}] [F{finding}] [Q{query}]\n"));
    }
    let path = "bulk.md";
    let publish = json!({"path":path,"title":"Observations"});
    let file = context.execute(
        "work_write",
        &json!({"path":path,"content":format!("{draft}[E999]")}),
    )?;
    let missing = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(missing["missing_citations"], json!(["E999"]));
    assert!(context.execute("finalize_report", &publish).is_err());
    context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":file["sha256"],
        "replace":{"old":"[E999]","new":"[E103]"}}),
    )?;
    let review = complete_report_review(&mut context, path)?;
    assert_eq!(review["references"], 309);
    assert_eq!(review["review_progress"]["all_pages_read"], false);
    let saved = &review["investigation_review"]["saved_scope"];
    for kind in ["findings", "aggregates"] {
        assert_eq!(saved[kind]["saved"], 103);
        assert_eq!(saved[kind]["uncited"], 0);
    }
    assert_eq!(saved["aggregates"]["via_findings_only"], 0);
    let coverage = &review["review_progress"]["coverage"];
    let indexed = &coverage["indexed_sources_at_review"];
    assert_eq!(indexed["items"].as_array().unwrap().len(), 2);
    assert_eq!(indexed["omitted_sources"], 1);
    assert!(serde_json::to_vec(&review["review_progress"])?.len() < 4096);
    assert_eq!(coverage["evidence_records_located"], 103);
    assert_eq!(coverage["verified_original_records"], 103);
    assert_eq!(coverage["preview_items_total"], review["review_items"]);
    assert_eq!(
        coverage["preview_items_returned"],
        review["items"].as_array().unwrap().len()
    );
    for kind in ["evidence", "findings", "queries"] {
        let shown = review["direct_citations"][kind].as_array().unwrap().len();
        assert!(shown < 103);
        assert_eq!(review["direct_citations_omitted"][kind], 103 - shown);
    }
    let index = &review["citation_index"]["entries"];
    assert_eq!(index["E1"]["original_timestamp"], timestamp);
    assert_eq!(index["E2"]["start_line"], 2);
    assert!(index["E2"].get("original_timestamp").is_none());

    state.edit_node(
        103,
        "finding",
        NodeEdit {
            body: Some("Corrected"),
            ..Default::default()
        },
        "fixture",
        |_| Ok(()),
    )?;
    assert!(context.execute("finalize_report", &publish).is_err());
    complete_report_review(&mut context, path)?;
    fs::remove_file(last)?;
    let receipt = context.execute("finalize_report", &publish)?;
    assert_eq!(receipt["verified_evidence"], 102);
    assert_eq!(receipt["changed_evidence_ids"], json!([103]));
    let stored = state.report_markdown(receipt["id"].as_i64().unwrap())?;
    let restored = report::report_evidence(&state, &stored)?.unwrap();
    let sidecar: Value =
        serde_json::from_slice(&fs::read(root.join("reports/bulk.evidence.json"))?)?;
    assert_eq!(restored, sidecar);
    assert_eq!(
        restored["mechanical_review"]["coverage"]["verified_original_records"],
        103
    );
    assert_eq!(
        restored["mechanical_review"]["narrative_assessed_by_core"],
        false
    );
    assert_eq!(restored["queries"][102]["query_id"], 103);
    assert_eq!(restored["findings"][102]["body"], "Corrected");
    assert_eq!(
        restored["evidence"][102]["original_state_changed_since_review"],
        true
    );
    Ok(())
}

#[test]
fn mechanical_review_covers_hidden_references_without_preview_pages_or_tokens() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("decisions.jsonl");
    let records = (1..=20)
        .map(|id| format!("{{\"sequence\":{id},\"decision\":\"denied\"}}\n"))
        .collect::<String>();
    fs::write(&source, records)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let cancelled = AtomicBool::new(false);
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let finding = context.execute(
        "finding",
        &json!({
            "kind":"fact","title":"Indexed decisions","body":"The previewed decisions were denied.",
            "evidence":[1,20],
        }),
    )?;
    let query = context.execute("count", &json!({"source":1,"text":"denied"}))?;
    let refs = (1..=19)
        .map(|id| format!("[E{id}]"))
        .collect::<Vec<_>>()
        .join(" ");
    let path = "scope.md";
    let draft = format!(
        "# Undetermined outcome\n\nThe investigation remains undetermined in this scope [F{}] [Q{}].\n\n{refs} [E99]",
        finding["id"], query["query_id"]
    );
    let saved = context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let missing = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(missing["review_state"], "citations_pending");
    assert_eq!(missing["missing_citations"], json!(["E99"]));
    let index = &missing["citation_index"];
    assert_eq!(index["omitted"], 0);
    assert_eq!(index["entries"]["E20"]["file"], "decisions.jsonl");
    assert_eq!(index["entries"]["E20"]["start_line"], 20);
    assert!(index["entries"].get("E99").is_none());
    let count = &index["entries"]["Q1"];
    assert_eq!(count["matching_records"], 20);
    let selector: Value = serde_json::from_str(count["selector_json"].as_str().unwrap())?;
    assert_eq!(selector["text"], "denied");
    assert_eq!(missing["unresolved_citations"], 1);
    assert!(missing["preview_next_args"].is_object());
    assert!(
        missing["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["citation"] != "E99")
    );
    let revised = context.execute(
        "work_write",
        &json!({
            "path":path,"expected_sha256":saved["sha256"],"replace":{"old":"[E99]","new":"[E20]"}
        }),
    )?;
    let restart = context.execute(
        "report_review",
        &json!({"path":path,"expected_sha256":revised["sha256"],"add_checks":true,"checks":[
            {"evidence_id":20,"field":"decision","equals":"allowed"}
        ]}),
    )?;
    assert_eq!(restart["review_state"], "restart_required");
    assert_eq!(restart["publishable"], false);
    assert_eq!(restart["next_args"]["expected_sha256"], revised["sha256"]);
    assert!(restart["next_args"].get("add_checks").is_none());
    let checked = context.execute("report_review", &restart["next_args"])?;
    assert_eq!(checked["review_state"], "checks_pending", "{checked}");
    assert_eq!(checked["failed_checks"][0]["record_id"], 20);
    assert_eq!(checked["unpassed_checks"], 1);
    assert!(
        checked["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["citation"] != "E20")
    );
    let id = checked["failed_checks"][0]["check_id"].as_u64().unwrap();
    let ready = context.execute(
        "report_review",
        &json!({"path":path,"add_checks":true,"checks":[
            {"check_id":id,"evidence_id":20,"field":"decision","equals":"denied"}
        ]}),
    )?;
    assert_eq!(ready["review_state"], "publishable", "{ready}");
    assert_eq!(ready["review_progress"]["all_pages_read"], false);
    assert_eq!(ready["review_progress"]["mechanical_review_complete"], true);
    assert_eq!(ready["narrative_assessed_by_core"], false);
    // The replacement returned a check card, not the missing previews.
    assert_eq!(ready["preview_next_args"], checked["preview_next_args"]);
    let limits = &ready["before_publish"];
    assert_eq!(
        limits["remaining_citation_cards"],
        22 - checked["next_offset"].as_u64().unwrap()
    );
    assert_eq!(limits["remaining_repeat_previews"], 0);
    assert_eq!(limits["cross_record_comparisons"], 0);
    assert_eq!(
        limits["fields_except_original_time"],
        json!({"single_field_records":1,"unchecked_records":19,"only_field":"decision"})
    );
    assert!(
        context
            .execute(
                "finalize_report",
                &json!({
                    "path":path,"title":"Undetermined outcome","no_findings":true
                })
            )
            .unwrap_err()
            .to_string()
            .contains("cannot be combined with Finding citations")
    );
    let published = context.execute(
        "finalize_report",
        &json!({"path":path,"title":"Undetermined outcome"}),
    )?;
    assert_eq!(published["cited_finding_count"], 1);
    assert_eq!(published["verified_evidence"], 20);
    let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
    let audit = report::report_evidence(&state, &stored)?.unwrap()["mechanical_review"].clone();
    assert_eq!(audit["current_passed_checks_at_publication"], 1);
    let attempt = &audit["checks"][0]["attempts"][0];
    assert_eq!(attempt["result"]["status"], "mismatch");
    assert_eq!(attempt["result"]["record_id"], 20);
    assert_eq!(attempt["scope_sha256"], ready["review_scope_sha256"]);
    assert_eq!(
        attempt["rendered_sha256"],
        ready["reviewed_markdown_sha256"]
    );
    let path = "batch.md";
    let saved = context.execute("work_write", &json!({"path":path,"content":refs}))?;
    for selector in [json!({"anchor":"[E1]"}), json!({"offset":0})] {
        let mut args = json!({"path":path,"limit":7000});
        args.as_object_mut()
            .unwrap()
            .extend(selector.as_object().unwrap().clone());
        assert_eq!(
            context.execute("work_read", &args)?["sha256"],
            saved["sha256"]
        );
    }
    let opened = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(opened["review_state"], "field_review_needed");
    let checks = (1..=8)
        .map(|id| json!({"evidence_id":id,"field":"decision","equals":"denied"}))
        .collect::<Vec<_>>();
    let mut args = json!({"path":path,"expected_sha256":saved["sha256"],"checks":checks});
    args["detail"] = json!("F1");
    let error = context.execute("report_review", &args).unwrap_err();
    assert!(error.to_string().contains("remove detail"));
    args.as_object_mut().unwrap().remove("detail");
    for _ in 0..2 {
        let reviewed = context.execute("report_review", &args)?;
        assert_eq!(reviewed["review_state"], "publishable");
        assert_eq!(reviewed["review_progress"]["current_check_count"], 8);
        assert_eq!(reviewed["snapshot"], opened["snapshot"]);
    }
    args["add_checks"] = json!(true);
    args["warning_offset"] = json!(0);
    let replay = context.execute("report_review", &args)?;
    assert_eq!(replay["review_progress"]["current_check_count"], 8);
    args["checks"]
        .as_array_mut()
        .unwrap()
        .push(json!({"evidence_id":9,"field":"decision","equals":"denied"}));
    assert!(context.execute("report_review", &args).is_err());
    args["checks"].as_array_mut().unwrap().pop();
    args["expected_sha256"] = json!("0".repeat(64));
    assert!(context.execute("report_review", &args).is_err());
    Ok(())
}

#[test]
fn standalone_review_recovers_current_failures_and_archives_revised_claims() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("review.jsonl");
    fs::write(&source, "{\"status\":200,\"phase\":\"complete\"}\n")?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
    )?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let cancelled = AtomicBool::new(false);
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let path = "retry.md";
    let args = json!({"path":path});
    let staged = context.execute(
        "work_write",
        &json!({"path":path,"content":"Observed status 200 in [E1].\n"}),
    )?;
    let first = context.execute(
        "report_review",
        &json!({"path":path,"expected_sha256":staged["sha256"]}),
    )?;
    assert_eq!(first["review_state"], "field_review_needed", "{first}");
    assert_ne!(first["draft_sha256"], first["reviewed_markdown_sha256"]);
    let initial_journal = state.report_review_checks(path)?;
    let checks = json!([
        {"evidence_id":1,"field":"status","equals":500},
    ]);
    let missing_mode = context
        .execute(
            "report_review",
            &json!({"path":path,"snapshot":first["snapshot"],"checks":checks}),
        )
        .unwrap_err();
    assert!(missing_mode.to_string().contains("add_checks: true"));
    let mut update = json!({"path":path,"add_checks":true,"checks":checks,
        "expected_sha256":first["reviewed_markdown_sha256"]});
    let bad_hash = context.execute("report_review", &update).unwrap_err();
    assert!(bad_hash.to_string().contains("The draft changed"));
    assert_eq!(state.report_review_checks(path)?, initial_journal);
    let unchanged = context.execute("report_review", &args)?;
    assert_eq!(unchanged["draft_sha256"], first["draft_sha256"]);
    assert_eq!(unchanged["review_state"], "field_review_needed");
    update.as_object_mut().unwrap().remove("expected_sha256");
    let result = context.execute("report_review", &update)?;
    assert_eq!(result["review_state"], "checks_pending", "{result}");
    assert_eq!(result["review_progress"]["all_pages_read"], true);
    let id = result["failed_checks"][0]["check_id"]
        .as_u64()
        .context("Missing failed check ID")?;
    let extra = json!({"path":path,"restart":true,"add_checks":true,
        "checks":[{"evidence_id":1,"field":"phase","equals":"complete"}]});
    let fresh = context.execute("report_review", &extra)?;
    assert_ne!(fresh["snapshot"], result["snapshot"]);
    assert_eq!(fresh["review_progress"]["current_check_count"], 2);
    assert_eq!(fresh["failed_checks"][0]["check_id"], id);
    let mut replacement = extra.clone();
    replacement["checks"][0]["check_id"] = json!(id);
    assert!(context.execute("report_review", &replacement).is_err());
    let mut stale = extra;
    stale["snapshot"] = fresh["snapshot"].clone();
    assert!(context.execute("report_review", &stale).is_err());
    let denied = json!({"path":path,"title":"Audit"});
    assert!(context.execute("finalize_report", &denied).is_err());
    let same = context.execute("report_review", &args)?;
    assert_eq!(same["snapshot"], fresh["snapshot"]);
    assert_eq!(same["failed_checks"][0]["check_id"], id);

    *context.reviews = Reviews::default();
    let reopened = context.execute("report_review", &args)?;
    assert_eq!(reopened["review_state"], "checks_pending", "{reopened}");
    assert_eq!(reopened["failed_checks"][0]["check_id"], id);
    let repaired = context.execute(
        "report_review",
        &json!({"path":path,"add_checks":true,"checks":[
            {"check_id":id,"evidence_id":1,"field":"status","equals":200},
        ]}),
    )?;
    assert_eq!(repaired["review_state"], "publishable", "{repaired}");
    assert!(
        repaired["failed_checks"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
    let receipt = context.execute("finalize_report", &json!({"path":path,"title":"Audit"}))?;
    let report = state.report_markdown(receipt["id"].as_i64().unwrap())?;
    let sidecar = report::report_evidence(&state, &report)?.unwrap();
    let audit = &sidecar["mechanical_review"];
    assert_eq!(audit["check_count"], 2);
    assert_eq!(audit["current_passed_checks_at_publication"], 2);
    assert!(audit.to_string().contains("\"mismatch\""), "{audit}");

    // A successful label check is independent of a missing check on a
    // substantive claim. Reject a mixed repair batch without partial success.
    let path = "operands.md";
    context.execute(
        "work_write",
        &json!({"path":path,"content":"Status 200, phase complete [E1]."}),
    )?;
    let missing = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"old_status","equals":200},
            {"evidence_id":1,"field":"old_phase","equals":"complete"}
        ]}),
    )?;
    assert_eq!(missing["unpassed_checks"], 2);
    let ledger = state.report_review_checks(path)?;
    let mut batch = json!({"path":path,"add_checks":true,"checks":[
        {"check_id":1,"evidence_id":1,"field":"status","equals":200},
        {"check_id":2,"evidence_id":1,"field":"status","equals":200}
    ]});
    let error = context.execute("report_review", &batch).unwrap_err();
    assert!(error.to_string().contains("Checks [2]"), "{error}");
    assert_eq!(state.report_review_checks(path)?, ledger);
    let separate = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"status","equals":200}
        ]}),
    )?;
    assert_eq!(separate["unpassed_checks"], 2);
    assert_eq!(
        separate["verification_scope"]["matched_selectors"],
        json!(["/status"])
    );
    assert!(
        context
            .execute("finalize_report", &json!({"path":path,"title":"Pending"}))
            .is_err()
    );
    batch["checks"][1] = json!({"check_id":2,"evidence_id":1,"field":"/phase","equals":"complete"});
    let repaired = context.execute("report_review", &batch)?;
    assert_eq!(repaired["publishable"], true);
    assert_eq!(
        repaired["verification_scope"]["matched_selectors"],
        json!(["/phase", "/status"])
    );
    assert_eq!(
        repaired["verification_scope"]["records_with_field_matches"],
        1
    );

    let path = "uncertain.md";
    let draft = context.execute(
        "work_write",
        &json!({"path":path,"content":"Status 500 was reported [E1]."}),
    )?;
    let blocked = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"status","equals":500},
        ]}),
    )?;
    let reasons = json!([{"check_id":blocked["failed_checks"][0]["check_id"],
        "evidence_id":1,"field":"status",
        "reason":"The revised text discloses that the observed status is unconfirmed."}]);
    assert!(
        context
            .execute(
                "report_review",
                &json!({"path":path,"snapshot":blocked["snapshot"],"resolve_checks":reasons})
            )
            .is_err()
    );
    let draft = context.execute("work_write", &json!({
        "path":path, "expected_sha256":draft["sha256"],"content":"Status 500 was reported [E1].\n"
    }))?;
    *context.reviews = Reviews::default();
    let unchanged = context.execute("report_review", &json!({"path":path}))?;
    assert_ne!(unchanged["draft_sha256"], blocked["draft_sha256"]);
    assert_eq!(
        unchanged["reviewed_markdown_sha256"],
        blocked["reviewed_markdown_sha256"]
    );
    assert_eq!(unchanged["review_state"], "checks_pending");
    assert!(
        context
            .execute(
                "report_review",
                &json!({"path":path,"resolve_checks":reasons})
            )
            .is_err()
    );
    assert!(
        context
            .execute("finalize_report", &json!({"path":path,"title":"Unchanged"}))
            .is_err()
    );
    context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":draft["sha256"],
        "replace":{"old":"Status 500 was reported","new":"Status 500 remains unverified"}}),
    )?;
    let stale = context
        .execute(
            "report_review",
            &json!({"path":path,"snapshot":blocked["snapshot"],
        "expected_sha256":draft["sha256"],"resolve_checks":reasons}),
        )
        .unwrap_err();
    assert!(stale.to_string().contains("The draft changed"));
    let changed = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(changed["review_state"], "checks_pending", "{changed}");
    assert_eq!(changed["failed_checks"][0]["status"], "mismatch");
    assert_eq!(changed["review_progress"]["historical_check_count"], 1);
    assert_eq!(changed["review_progress"]["current_check_count"], 0);
    let before = state.report_review_checks(path)?;
    for (key, bad) in [
        ("evidence_id", json!(2)),
        ("field", json!("phase")),
        ("clock", json!("local_timestamp")),
        ("reason", json!("The revised claim concerns [E2].")),
    ] {
        let mut wrong = reasons.clone();
        wrong[0][key] = bad;
        assert!(
            context
                .execute(
                    "report_review",
                    &json!({"path":path,"resolve_checks":wrong})
                )
                .is_err()
        );
        assert_eq!(state.report_review_checks(path)?, before);
    }
    let resolved = context.execute(
        "report_review",
        &json!({"path":path,"resolve_checks":reasons}),
    )?;
    assert_eq!(
        resolved["review_state"], "field_review_needed",
        "{resolved}"
    );
    let explanation = "The report leaves the reported value unverified.";
    let limited = context.execute(
        "report_review",
        &json!({"path":path, "no_field_checks_reason":explanation}),
    )?;
    assert_eq!(limited["review_state"], "publishable");
    let receipt = context.execute(
        "finalize_report",
        &json!({"path":path,"title":"Limited audit"}),
    )?;
    let saved = state.report_markdown(receipt["id"].as_i64().unwrap())?;
    let sidecar = report::report_evidence(&state, &saved)?.unwrap();
    assert_eq!(
        sidecar["mechanical_review"]["no_field_checks_reason"],
        explanation
    );
    assert_eq!(
        sidecar["mechanical_review"]["resolved_unverified_checks"],
        1
    );
    assert_eq!(
        fs::read_to_string(source)?,
        "{\"status\":200,\"phase\":\"complete\"}\n"
    );
    Ok(())
}

#[test]
fn publication_rechecks_both_sources_of_a_field_comparison() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let left = fixture.path().join("first.jsonl");
    let right = fixture.path().join("second.jsonl");
    fs::write(
        &left,
        json!({"timestamp":"2026-12-10T12:11:00Z","request":"abc","body":"X".repeat(1500)})
            .to_string(),
    )?;
    fs::write(&right, json!({"parent":"abc"}).to_string())?;
    for path in [&left, &right] {
        ingest::import(
            &mut conn,
            std::slice::from_ref(path),
            &ImportOptions::default(),
        )?;
    }
    let state = State::open(&root.join("investigation.sqlite"))?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "test",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(&root, None)?,
        case_id: "test",
    };
    let page = context.execute("read", &json!({"id":"E1"}))?;
    assert_eq!(page["next_args"]["id"], "E1");
    assert_eq!(
        context.execute("read", &page["next_args"])?["verification_mode"],
        "snapshot"
    );
    let path = "audit.md";
    let bad = context.execute("work_write",&json!({"path":path,"content":"# Title\n\n| Field | Value |\n|---|---|\n| State | A |\n| State | B |"}))?;
    for tool in ["report_review", "finalize_report"] {
        let mut args = json!({"path":path});
        if tool == "finalize_report" {
            args["title"] = json!("Title");
        }
        assert!(
            context
                .execute(tool, &args)
                .unwrap_err()
                .to_string()
                .contains("Duplicate summary fields")
        );
    }
    context.execute("work_write",&json!({"path":path,"content":"[E1] and [E2] share a key.","expected_sha256":bad["sha256"]}))?;
    // While the original is available the cache must never decide the comparison.
    conn.execute(
        "UPDATE records SET raw_message = ? WHERE id = 1",
        [r#"{"request":"cached"}"#],
    )?;
    let review = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"request","equals":{"evidence_id":2,"field":"parent"}},
            {"evidence_id":1,"clock":"original_timestamp","equals":"2026-12-10T12:11:00Z"}
        ]}),
    )?;
    assert_eq!(review["publishable"], true, "{review}");
    assert_eq!(
        review["verification_scope"],
        json!({
            "cited_records":2,"originals_verified":2,"matched_field_checks":1,
            "records_with_field_matches":2,"matched_selectors":["/parent","/request"],
            "claims":{"supported":0,"contradicted":0,"unresolved":0,"not_assessed":1,"omitted":0},
            "selectors_omitted":0,"narrative_assessed_by_core":false
        })
    );
    fs::remove_file(right)?;
    let receipt = context.execute(
        "finalize_report",
        &json!({"path":path,"title":"Audit","expected_sha256":review["draft_sha256"]}),
    )?;
    assert_eq!(receipt["changed_evidence_ids"], json!([2]));
    let sidecar: Value =
        serde_json::from_slice(&fs::read(root.join("reports/audit.evidence.json"))?)?;
    assert_eq!(sidecar["verification_scope"], receipt["verification_scope"]);
    assert_eq!(sidecar["verification_scope"]["originals_verified"], 1);
    assert_eq!(
        sidecar["verification_scope"]["records_with_field_matches"],
        0
    );
    assert_eq!(
        sidecar["verification_scope"]["matched_selectors"],
        json!([])
    );
    let audit = &sidecar["mechanical_review"];
    assert_eq!(audit["current_passed_checks"], 2);
    assert_eq!(audit["current_indexed_clock_matches"], 1);
    assert_eq!(
        audit["checks"][1]["checked_current_original_at_publication"],
        false
    );
    assert_eq!(audit["checks"][0]["compared_actual"], "abc");
    assert_eq!(audit["current_passed_checks_at_publication"], 0);
    assert_eq!(audit["checks"][0]["content_origin"], "verified_original");

    // A matching cached field remains useful, but the absence of the original
    // at both review and publication must not produce an authenticated match.
    fs::remove_file(left)?;
    let path = "cached.md";
    context.execute(
        "work_write",
        &json!({"path":path,"content":"The cached excerpt contains a value [E1]."}),
    )?;
    let review = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"request","equals":"cached"}
        ]}),
    )?;
    assert_eq!(review["publishable"], true, "{review}");
    let receipt = context.execute(
        "finalize_report",
        &json!({"path":path,"title":"Cached excerpt"}),
    )?;
    assert_eq!(receipt["verified_evidence"], 0);
    assert_eq!(
        receipt["verification_scope"]["records_with_field_matches"],
        0
    );
    assert_eq!(receipt["unverified_evidence_ids"], json!([1]));
    assert_eq!(receipt["changed_evidence_ids"], json!([]));
    let sidecar: Value =
        serde_json::from_slice(&fs::read(root.join("reports/cached.evidence.json"))?)?;
    let audit = &sidecar["mechanical_review"];
    assert_eq!(audit["current_passed_checks"], 1);
    assert_eq!(audit["current_cached_matches"], 1);
    assert_eq!(audit["current_check_count_at_publication"], 0);
    assert_eq!(audit["current_passed_checks_at_publication"], 0);
    assert_eq!(
        audit["checks"][0]["checked_current_original_at_publication"],
        false
    );
    assert_eq!(audit["unverified_at_publication"], 1);
    Ok(())
}

#[test]
fn partial_review_surfaces_shared_records_query_scope_and_stale_clocks() -> Result<()> {
    let root = tempfile::tempdir()?;
    let input = root.path().join("dispatch.jsonl");
    let raw = json!({"sender":"west","destination":"east"}).to_string();
    let events = (1..=3)
        .map(|id| {
            json!({
                "timestamp":format!("2025-01-02T10:00:0{id}"),"category":"dispatch",
                "label":"east","detail":raw
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&input, events)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[input], &Default::default())?;
    let mut context = Context {
        conn: &conn,
        state: &State::open(&root.path().join("investigation.sqlite"))?,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(root.path(), None)?,
        case_id: "fixture",
    };
    context.execute("count", &json!({"source":1,"text":"east"}))?;
    context.execute("count", &json!({"source":1,"text":"north"}))?;
    context.execute("query", &json!({"source":1,"text":"north","save":true}))?;
    context.execute(
        "group",
        &json!({
            "source":1,"field":"category","local_to":"2025-01-02T10:00:03","save":true
        }),
    )?;
    let saved = context.execute(
        "finding",
        &json!({"kind":"hypothesis","title":"Origin",
        "body":"Check the origin at 10:00:09 [E2] against [Q1].","evidence":[1,2]}),
    )?;
    assert_eq!(saved["evidence"], json!([1, 2]));
    assert_eq!(saved["narrative_assessed_by_core"], false);
    assert!(saved["check_guidance"].is_string());
    context.execute(
        "finding",
        &json!({"kind":"fact","title":"Dispatch",
        "body":"The first and third entries mention a dispatch.","evidence":[1,3]}),
    )?;
    let path = "dispatch.md";
    let body = concat!(
        "# Dispatch\n\n| Field | Value |\n| --- | --- |\n",
        "| Investigation time range | 2025-01-02 10:00:01 through 2025-01-02 10:00:10 |\n\n",
        "Origin pending [F1]. Dispatches [F2]. A saved page [Q3]. A time window [Q4].\n\n",
        "{{lia:zero Q2}}\n\n",
        "An entry at 10:00:04 [E3].\n\n",
        "0 dispatches on 2025-01-01 [Q3].\n",
        "Unconfirmed identifier `d9a4232c-7099-444f-94fb-609ca3ef1bc9`.\n"
    );
    context.execute("work_write", &json!({"path":path,"content":body}))?;
    let review = context.execute(
        "report_review",
        &json!({"path":path,"warning_offset":0,"checks":[
            {"evidence_id":1,"field":"category","equals":"dispatch"},
            {"evidence_id":2,"field":"timestamp","equals":"2025-01-02T10:00:02"}
        ]}),
    )?;
    let scope = &review["query_scope"];
    assert_eq!(scope["period_warnings"]["items"][0]["draft_line"], 13);
    assert_eq!(review["before_publish"]["query_period_warnings"], 1);
    assert_eq!(
        review["before_publish"]["source_period_warning"]["draft_line"],
        5
    );
    assert_eq!(review["before_publish"]["identifiers"]["not_found"], 1);
    let literal = &review["identifier_review"]["items"][0];
    assert_eq!(literal["draft_line"], 14);
    assert_eq!(literal["checked"], 3);
    assert_eq!(literal["status"], "not_found_in_cited_records");
    // Q1 is linked by F1, Q2 is rendered from a zero-count marker,
    // Q3 is a search page and Q4 is a directly cited aggregation.
    assert_eq!(
        review["investigation_review"]["saved_scope"]["aggregates"],
        json!({"saved":3,"uncited":0,"uncited_examples":[],"via_findings_only":1})
    );
    assert_eq!(scope["complete_zero_counts"], 1);
    assert_eq!(scope["queries"]["Q1"]["findings"], json!(["F1"]));
    assert_eq!(scope["queries"]["Q1"]["selector"]["text"], "east");
    assert_eq!(scope["queries"]["Q1"]["zero_for_selector"], false);
    assert_eq!(scope["queries"]["Q2"]["zero_for_selector"], true);
    assert_eq!(scope["queries"]["Q3"]["page_rows"], 0);
    assert_eq!(scope["queries"]["Q3"]["zero_for_selector"], false);
    assert_eq!(scope["time_bounded_queries"], 1);
    assert_eq!(scope["queries"]["Q4"]["time_bounded"], true);
    assert_eq!(scope["queries"]["Q4"]["matching_records"], 2);
    assert_eq!(scope["queries"]["Q4"]["total_groups"], 1);
    assert!(
        context
            .execute(
                "report_review",
                &json!({"path":path,"warning_offset":1,"checks":[
                    {"evidence_id":1,"field":"category","equals":"dispatch"}
                ]})
            )
            .is_err()
    );
    let progress = &review["review_progress"];
    let coverage = &progress["coverage"];
    assert!(progress["check_scope_note"].is_string());
    assert_eq!(coverage["records_with_verified_field_matches"], 2);
    let fields = &coverage["fields_except_original_time"];
    assert_eq!(fields["verified_records_checked"], 1);
    assert_eq!(fields["unchecked_examples"], json!(["E2", "E3"]));
    assert_eq!(fields["findings_with_gaps"], 2);
    assert_eq!(fields["selector_examples"], json!(["category"]));
    assert_eq!(fields["single_selector_records"], 1);
    assert_eq!(
        review["before_publish"]["fields_except_original_time"],
        json!({"single_field_records":1,"unchecked_records":2,"only_field":"category"})
    );
    assert_eq!(
        fields["single_selector_examples"],
        json!([{"ref":"E1","field":"category"}])
    );
    assert_eq!(
        coverage["indexed_sources_at_review"]["period_warning"]["draft_line"],
        5
    );
    let warnings = review["timeline"]["timestamp_warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["citation"] == "E2"
            && w["finding"] == "F1"
            && w.get("draft_line").is_none())
    );
    assert!(
        warnings
            .iter()
            .any(|w| w["citation"] == "E3" && w["draft_line"] == 11)
    );
    let update = |field: &str| {
        json!({"path":path,"add_checks":true,"decode_json":["/detail"],
        "checks":[{"evidence_id":2,"field":"label","equals":{"evidence_id":2,"field":field}}]})
    };
    let failed = context.execute("report_review", &update("/detail/sender"))?;
    assert_eq!(failed["review_state"], "checks_pending");
    assert!(failed.get("before_publish").is_none());
    assert_eq!(failed["failed_checks"][0]["actual"], "east");
    assert_eq!(failed["failed_checks"][0]["compared_actual"], "west");
    let mut repair = update("/detail/destination");
    repair["checks"][0]["check_id"] = failed["failed_checks"][0]["check_id"].clone();
    let checked = context.execute("report_review", &repair)?;
    assert_eq!(checked["publishable"], true);
    assert_eq!(checked["query_scope"], *scope);
    assert_eq!(checked["timeline"], review["timeline"]);
    let coverage = &checked["review_progress"]["coverage"];
    assert_eq!(
        coverage["fields_except_original_time"]["findings_with_gaps"],
        1
    );
    assert_eq!(coverage["matches_at_review"]["cross_record_comparisons"], 0);
    // Both sides of the repaired comparison apply to the same record.
    assert_eq!(
        coverage["fields_except_original_time"]["single_selector_records"],
        1
    );
    assert!(context.execute("report_review",&json!({"path":path,"add_checks":true,"checks":[
        {"evidence_id":1,"field":"category","equals":{"evidence_id":1,"field":"/category"}}
    ]})).is_err());
    context.execute("finalize_report", &json!({"path":path,"title":"Dispatch"}))?;
    let saved: Value = serde_json::from_slice(&fs::read(
        root.path().join("reports/dispatch.evidence.json"),
    )?)?;
    let audit = &saved["mechanical_review"];
    assert_eq!(audit["coverage"], *coverage);
    assert_eq!(audit["query_scope"], *scope);
    assert_eq!(audit["identifier_review"], review["identifier_review"]);
    assert_eq!(audit["identifier_review"], checked["identifier_review"]);
    assert_eq!(audit["timeline"], checked["timeline"]);
    assert_eq!(audit["narrative_assessed_by_core"], false);
    Ok(())
}

#[test]
fn timeline_and_original_fields_gate_publication_independently() -> Result<()> {
    let root = tempfile::tempdir()?;
    let input = root.path().join("status.jsonl");
    fs::write(
        &input,
        concat!(
            "{\"timestamp\":\"2025-05-10T02:04:05.123456787\",\"phase\":\"held\"}\n",
            "{\"timestamp\":\"2025-05-10T02:04:07.000000001\",\"phase\":\"ready\"}\n",
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[input], &Default::default())?;
    let mut context = Context {
        conn: &conn,
        state: &State::open(&root.path().join("investigation.sqlite"))?,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(root.path(), None)?,
        case_id: "fixture",
    };
    context.execute("group", &json!({"source":1,"field":"phase"}))?;
    let path = "table.md";
    let draft = concat!(
        "# Status\n\n{{lia:table Q1 rows=1}}\n\n",
        "| Timestamp | Phase | Ref |\n| --- | --- | --- |\n",
        "| 2025-05-10 02:04:05.123456788 | held | [E1](#details) |\n",
        "| 2025-05-10 02:04:07 | ready | [E2] |\n",
    );
    let written = context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let publish = json!({"path":path,"title":"Status"});
    let review = context.execute(
        "report_review",
        &json!({"path":path,
        "checks":[{"evidence_id":2,"field":"phase","equals":"ready"}]}),
    )?;
    assert_eq!(review["review_state"], "timeline_pending", "{review}");
    assert_eq!(review["timeline"]["matched"], 1);
    let mismatch = &review["timeline"]["issues"][0];
    assert_eq!(mismatch["citation"], "E1");
    assert_eq!(mismatch["draft_line"], 7);
    assert_ne!(mismatch["line"], mismatch["draft_line"]);
    assert_eq!(mismatch["draft_row"], draft.lines().nth(6).unwrap());
    assert_eq!(mismatch["draft_row_truncated"], false);
    assert_eq!(review["next_tool"], "lia_read");
    let record = context.execute("read", &review["next_args"])?;
    assert_eq!(record["items"][0]["ref"], "E1");
    assert!(context.execute("finalize_report", &publish).is_err());
    let retry = context.execute(
        "report_review",
        &json!({"path":path,
        "no_field_checks_reason":"The report only quotes records."}),
    )?;
    assert_eq!(retry["review_state"], "timeline_pending");
    assert!(context.execute("finalize_report", &publish).is_err());

    context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":written["sha256"],
        "replace":{"old":"123456788","new":"123456787"}}),
    )?;
    let reviewed = context.execute("report_review", &json!({"path":path,
        "checks":[{"evidence_id":2,"clock":"local_timestamp","equals":"2025-05-10T02:04:07.000000001"}]}))?;
    assert_eq!(reviewed["timeline"]["matched"], 2);
    assert_eq!(reviewed["review_state"], "field_review_needed");
    assert!(context.execute("finalize_report", &publish).is_err());
    for reason in ["   ", &"x".repeat(513)] {
        assert!(
            context
                .execute(
                    "report_review",
                    &json!({"path":path,"no_field_checks_reason":reason})
                )
                .is_err()
        );
    }
    // Reopening with an explanation must not leave a stale exception after
    // a new check against the same draft succeeds.
    let explained = context.execute(
        "report_review",
        &json!({"path":path,"no_field_checks_reason":"The time references were examined first."}),
    )?;
    assert!(explained["no_field_checks_reason"].is_string());
    let mut checks = reviewed["field_check_args"].clone();
    checks["checks"] = json!([{"evidence_id":1,"field":"phase","equals":"held"}]);
    let ready = context.execute("report_review", &checks)?;
    assert_eq!(ready["review_state"], "publishable");
    assert_eq!(ready["timeline"], reviewed["timeline"]);
    assert!(ready.get("no_field_checks_reason").is_none());
    context.execute("finalize_report", &publish)?;
    let receipt: Value =
        serde_json::from_slice(&fs::read(root.path().join("reports/table.evidence.json"))?)?;
    let audit = &receipt["mechanical_review"];
    assert_eq!(audit["timeline"], ready["timeline"]);
    assert_eq!(audit["coverage"]["records_with_verified_field_matches"], 1);
    assert!(audit.get("no_field_checks_reason").is_none());
    assert_eq!(audit["narrative_assessed_by_core"], false);

    // A clipped claim needs the exact draft line before it can be revised.
    // Reserve room for this row even with many other timestamp advisories.
    let long =
        draft.replace("held", &"\"é🌒".repeat(100)) + "\n" + &"At 01:00:00 [E1].\n".repeat(50);
    let written = context.execute("work_write", &json!({"path":"long.md","content":long}))?;
    let review = context.execute("report_review", &json!({"path":"long.md"}))?;
    assert_eq!(review["review_state"], "timeline_pending");
    assert!(serde_json::to_vec(&review["timeline"])?.len() < 4096);
    let issue = &review["timeline"]["issues"][0];
    assert_eq!(issue["draft_row_truncated"], true);
    let preview = issue["draft_row"].as_str().unwrap();
    assert!(!preview.is_empty() && long.lines().nth(6).unwrap().starts_with(preview));
    assert_eq!(review["next_tool"], "lia_work_read");
    assert_eq!(review["next_args"]["expected_sha256"], written["sha256"]);
    assert_eq!(review["next_args"]["line_count"], 1);
    let page = context.execute("work_read", &review["next_args"])?;
    assert_eq!(page["start_line"], 7);
    Ok(())
}

#[test]
fn report_range_uses_scoped_extrema_and_audits_role_literals() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let input = fixture.path().join("readings.csv");
    fs::write(
        &input,
        concat!(
            "timestamp,stage,unit\n",
            "2025-04-01T10:00:04.000000009,scheduled,river\n",
            "2025-04-01T10:00:04.000000001,open,hill\n",
            "2025-04-01T10:00:04.000000019,processed,river\n",
            "2025-04-01T10:00:04.000000016,open,cave\n",
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[input], &Default::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let count = context.execute("count", &json!({"source":1, "text":"river"}))?;
    let draft = concat!(
        "# Draft\r\n\r\n| Field | Value |\r\n|---|---|\r\n",
        "| Investigation time range | {{lia:range}} |\r\n\r\n",
        "Dispatch recorded [E1].\n\n",
        "Unit hill [E2].\n\n",
        "The word scheduled only appears here [E3].\n\n",
        "{{lia:count Q1}}\n"
    );
    let full = report_measurement::render_case(&conn, &state, draft)?;
    let rendered = &full.markdown;
    assert!(
        rendered.contains(
            "04.000000001 through 2025-04-01T10:00:04.000000019 (source-local, 4/4 dated) [E2] [E3]"
        ),
        "{rendered}"
    );
    assert!(!rendered.contains("{{lia:"));
    let at = rendered.find("Dispatch").unwrap();
    let map = serde_json::to_value(full.position(at..at + 8))?;
    assert_eq!(map["byte_start"], draft.find("Dispatch").unwrap());
    let at = rendered.find("[E2]").unwrap();
    assert_eq!(
        serde_json::to_value(full.position(at..at + 4))?["directive_line"],
        5
    );
    let subset = draft.replace("{{lia:range}}", "{{lia:range Q1}}");
    let selected = report_measurement::render_case(&conn, &state, &subset)?;
    assert!(selected.markdown.contains("Matches in [Q1]"));
    assert!(
        selected
            .markdown
            .contains(count["time_bounds"]["local"]["min"].as_str().unwrap())
    );
    assert!(selected.markdown.contains("2/2 dated) [E1] [E3]"));
    let manual = draft.replace("{{lia:range}}", "Selected interval unknown");
    assert!(
        report_measurement::render_case(&conn, &state, &manual)?
            .markdown
            .contains("Selected interval unknown")
    );
    let code = format!("~~~\n{draft}~~~");
    assert_eq!(
        report_measurement::render_case(&conn, &state, &code)?.markdown,
        code
    );
    let path = "period.md";
    context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let first = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"stage","role":"outcome","equals":"scheduled"},
            {"evidence_id":2,"field":"unit","role":"target","equals":"hill"}
        ]}),
    )?;
    assert_eq!(first["publishable"], true, "{first}");
    assert!(
        first["investigation_review"]["rendered_opening"]
            .as_str()
            .unwrap()
            .contains("4/4 dated")
    );
    let period = first["rendered_changes"]["investigation_time_range"]
        .as_str()
        .unwrap();
    assert!(period.contains("[E2] [E3]") && rendered.contains(period));
    let gaps = &first["before_publish"]["role_literals_not_in_cited_lines"];
    assert_eq!(gaps["total"], 1, "{first}");
    assert_eq!(gaps["examples"][0]["record_id"], 1);
    let publish = json!({"path":path,"title":"Period","expected_sha256":first["draft_sha256"]});
    // The same draft bytes must not authorize different rendered endpoints.
    conn.execute("UPDATE records SET local_submicro_ns=2 WHERE id=2", [])?;
    assert!(context.execute("finalize_report", &publish).is_err());
    conn.execute("UPDATE records SET local_submicro_ns=1 WHERE id=2", [])?;
    let published = context.execute("finalize_report", &publish)?;
    assert_eq!(published["verified_evidence"], 3);
    let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
    assert_eq!(
        stored.rsplit_once(FOOTER_PREFIX).unwrap().0,
        rendered.as_ref()
    );
    assert_eq!(fs::read_to_string(root.join("work/period.md"))?, draft);
    let evidence = report::report_evidence(&state, &stored)?.unwrap();
    let receipt = &evidence["mechanical_review"];
    assert_eq!(
        receipt["coverage"]["claim_checks_at_review"]["role_literals_not_in_cited_lines"],
        *gaps
    );
    assert_eq!(receipt["current_passed_checks_at_publication"], 2);
    assert_eq!(
        first["reviewed_markdown_sha256"],
        format!("{:x}", Sha256::digest(rendered.as_bytes()))
    );
    Ok(())
}

#[test]
fn review_distinguishes_source_edges_matched_bounds_and_finding_times() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let input = fixture.path().join("readings.csv");
    fs::write(
        &input,
        concat!(
            "timestamp,stage,unit\n",
            "2025-04-01T10:00:04.000000009,scheduled,river\n",
            "2025-04-01T10:00:04.000000001,open,hill\n",
            "2025-04-01T10:00:04.000000019,processed,river\n",
            "2025-04-01T10:00:04.000000016,open,cave\n",
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[input], &Default::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let count = context.execute("count", &json!({"source":1, "text":"river"}))?;
    assert_eq!(count["time_bounds"]["local"]["min_ref"], "E1");
    assert_eq!(count["time_bounds"]["local"]["max_ref"], "E3");
    context.execute(
        "finding",
        &json!({"kind":"hypothesis","title":"Result",
        "body":"Delivery succeeded.","evidence":[1,3]}),
    )?;
    context.execute("work_write", &json!({"path":"test.md",
        "content":"# Review\n\nTwo matching records [Q1]. Processing observed. Delivery unknown [F1]."}))?;
    let review = context.execute(
        "report_review",
        &json!({"path":"test.md", "checks":[
            {"evidence_id":1,"field":"stage","equals":"scheduled"},
            {"evidence_id":3,"field":"stage","equals":"processed"},
        ]}),
    )?;
    let progress = &review["review_progress"];
    assert!(progress["check_scope_note"].is_string());
    assert_eq!(
        progress["coverage"]["matches_at_review"],
        json!({
            "records":2,"distinct_field_selectors":1,"timestamp_checks":0,"cross_record_comparisons":0
        })
    );
    let clocks = &progress["coverage"]["indexed_sources_at_review"];
    let source = &clocks["items"][0];
    assert_eq!(source["records"], 4);
    assert_eq!(source["local"]["min_ref"], "E2");
    let edges = &review["before_publish"]["file_order_warnings"];
    assert_eq!(edges["total"], 2);
    assert_eq!(edges["items"][0]["first_record_ref"], "E1");
    assert_eq!(edges["items"][0]["min_ref"], "E2");
    assert_eq!(edges["items"][1]["last_record_ref"], "E4");
    assert_eq!(edges["items"][1]["max_ref"], "E3");
    assert_eq!(
        source["file_order_warnings"]["local"],
        json!({
            "first_record_timestamp":"earlier_records_exist","last_record_timestamp":"later_records_exist"
        })
    );
    let finding = &review["items"][0];
    assert_eq!(finding["citation"], "F1");
    assert_eq!(
        finding["linked_original_times"]["E3"]["time"],
        "2025-04-01T10:00:04.000000019"
    );
    assert_eq!(finding["linked_times_not_shown"], 0);
    assert_eq!(finding["review_status"], "unreviewed");
    let q = review["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["citation"] == "Q1")
        .unwrap();
    assert_eq!(q["time_bounds"], count["time_bounds"]);
    // Correct the earlier Finding without altering the already accurate draft.
    context.execute(
        "edit_node",
        &json!({"id":1,"kind":"fact","body":"Processing observed [Q1]. Delivery unknown."}),
    )?;
    let publish = json!({"path":"test.md","title":"Review"});
    assert!(context.execute("finalize_report", &publish).is_err());
    let fresh = context.execute("report_review", &json!({"path":"test.md"}))?;
    assert_eq!(fresh["review_state"], "field_review_needed");
    assert_eq!(
        fresh["review_progress"]["coverage"]["findings_without_linked_field_matches"]["examples"],
        json!(["F1"])
    );
    assert!(context.execute("finalize_report", &publish).is_err());
    assert_eq!(fresh["review_progress"]["historical_check_count"], 2);
    assert_eq!(
        fresh["review_progress"]["coverage"]["matches_at_review"]["records"],
        0
    );
    assert!(fresh["review_progress"].get("check_scope_note").is_none());
    let updated = context.execute(
        "report_review",
        &json!({"path":"test.md","add_checks":true,"checks":[
            {"evidence_id":1,"field":"unit","equals":{"evidence_id":3,"field":"unit"}},
            {"evidence_id":3,"clock":"local_timestamp","equals":"2025-04-01T10:00:04.000000019"},
        ]}),
    )?;
    let coverage = &updated["review_progress"]["coverage"];
    assert_eq!(coverage["records_with_verified_field_matches"], 2);
    assert_eq!(
        coverage["findings_without_linked_field_matches"]["count"],
        0
    );
    assert_eq!(
        coverage["matches_at_review"],
        json!({
            "records":2,"distinct_field_selectors":1,"timestamp_checks":1,"cross_record_comparisons":1
        })
    );
    assert_eq!(&coverage["indexed_sources_at_review"], clocks);
    assert_eq!(&updated["before_publish"]["file_order_warnings"], edges);
    context.execute("finalize_report", &publish)?;
    let saved: Value = serde_json::from_slice(&fs::read(root.join("reports/test.evidence.json"))?)?;
    assert_eq!(&saved["mechanical_review"]["coverage"], coverage);
    assert_eq!(
        saved["mechanical_review"]["narrative_assessed_by_core"],
        false
    );
    assert_eq!(saved["findings"][0]["query_ids"], json!([1]));
    assert_eq!(
        saved["queries"][0]["measurement"]["time_bounds"],
        count["time_bounds"]
    );
    Ok(())
}

#[test]
fn recheck_verifies_current_claims_and_preserves_previous_attempts() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("samples.jsonl");
    let row =
        |data: Value| json!({"bundle":data.to_string(),"origin":"a.service.test","code":"red"});
    let first = row(json!({"from":"lake","to":"ridge","tag":"t42","n":3,"ok":true}));
    let second = row(json!({"id":"t42","stage":"arrived","n":3,"ok":true}));
    fs::write(&source, format!("{first}\n{second}\n"))?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "audit",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let path = "check.md";
    context.execute(
        "finding",
        &json!({"kind":"fact","title":"Origin","body":"Red at source.","evidence":[1]}),
    )?;
    let text = "| Origin | Record |\n|---|---|\n| b.service.test | [E1] |\n\nVerified a.service.test red [E1].\n\nArrived [F1] [E2].";
    let draft = context.execute("work_write", &json!({"path":path,"content":text}))?;
    let checks = json!([
        {"evidence_id":1,"field":"origin","equals":"a.service.test"},
        {"evidence_id":1,"field":"code","equals":"red"}
    ]);
    let initial = context.execute("report_review", &json!({"path":path,"checks":checks}))?;
    // A match in a later paragraph must not hide the conflicting table row.
    let gap = &initial["field_literal_review"]["items"][0];
    assert_eq!(gap["draft_line"], 3);
    assert_eq!(gap["expected"], "a.service.test");
    assert_eq!(initial["finding_link_review"]["items"][0]["finding"], "F1");
    let other = context.execute(
        "report_review",
        &json!({"path":path,"add_checks":true,"decode_json":["/bundle"],"checks":[
            {"evidence_id":1,"field":"/bundle/from","role":"actor","equals":"lake"},
            {"evidence_id":1,"field":"/bundle/to","role":"target","equals":"ridge"},
            {"evidence_id":1,"field":"/bundle/tag","equals":{"evidence_id":2,"field":"/bundle/id"}},
            {"evidence_id":1,"field":"/bundle/n","equals":3},
            {"evidence_id":1,"field":"/bundle/ok","equals":true},
            {"evidence_id":2,"field":"/bundle/stage","role":"outcome","equals":"arrived"},
            {"evidence_id":2,"field":"/bundle/ok","equals":true},
            {"evidence_id":2,"field":"/bundle/n","equals":3}
        ]}),
    )?;
    assert_eq!(other["unpassed_checks"], 0);
    let updated = "lake to ridge at a.service.test red [F1] [E1].\n\narrived [E2].";
    let draft = context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":draft["sha256"],"content":updated}),
    )?;
    *context.reviews = Reviews::default();
    let fresh = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(fresh["recheck_summary"]["available"], 10);
    let args = &fresh["recheck_args"];
    assert_eq!(args["expected_sha256"], draft["sha256"]);
    let mut mixed = args.clone();
    mixed["checks"] = checks;
    assert!(context.execute("report_review", &mixed).is_err());
    let replay = context.execute("report_review", args)?;
    assert_eq!(
        replay["recheck_summary"],
        json!({"rechecked":10,"failed":0})
    );
    assert_eq!(
        replay["review_progress"]["coverage"]["matches_at_review"]["cross_record_comparisons"],
        1
    );
    for key in [
        "field_literal_review",
        "finding_link_review",
        "recheck_args",
    ] {
        assert!(replay.get(key).is_none(), "{key}");
    }
    let repeated = context.execute("report_review", args)?;
    assert_eq!(repeated["recheck_summary"]["rechecked"], 0);
    context.execute("edit_node", &json!({"id":1,"title":"Confirmed origin"}))?;
    let stale = context.execute("report_review", args)?;
    assert_eq!(stale["review_state"], "restart_required");
    let fresh = context.execute("report_review", &json!({"path":path}))?;
    let replay = context.execute("report_review", &fresh["recheck_args"])?;
    assert_eq!(replay["recheck_summary"]["rechecked"], 10);
    context.execute("finalize_report", &json!({"path":path,"title":"Review"}))?;
    let audit: Value =
        serde_json::from_slice(&fs::read(root.join("reports/check.evidence.json"))?)?;
    let journal = audit["mechanical_review"]["checks"].as_array().unwrap();
    assert_eq!(journal.len(), 10);
    assert!(
        journal
            .iter()
            .all(|check| check["attempts"].as_array().unwrap().len() == 3)
    );
    Ok(())
}

#[test]
fn retry_only_authorized_decoders_and_keep_unmatched_claims_blocking() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("samples.jsonl");
    let row = |data: Value| json!({"bundle":data.to_string()});
    let first = row(json!({"from":"lake","to":"ridge","tag":"t42","n":3,"ok":true}));
    let second = row(json!({"id":"t42","stage":"arrived","n":3,"ok":true}));
    fs::write(&source, format!("{first}\n{second}\n"))?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "audit",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let path = "check.md";
    let draft = context.execute(
        "work_write",
        &json!({"path":path,"content":"Sent [E1]. Four arrived [E2]."}),
    )?;
    let first = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"/bundle/from","role":"actor","equals":"lake"},
            {"evidence_id":1,"field":"/bundle/to","role":"target","equals":"ridge"},
            {"evidence_id":1,"field":"/bundle/tag","equals":{"evidence_id":2,"field":"/bundle/id"}},
            {"evidence_id":1,"field":"/bundle/n","equals":3},
            {"evidence_id":1,"field":"/bundle/ok","equals":true},
            {"evidence_id":2,"field":"/bundle/stage","role":"outcome","equals":"arrived"},
            {"evidence_id":2,"field":"/bundle/ok","equals":true},
            {"evidence_id":2,"field":"/bundle/n","equals":4}
        ]}),
    )?;
    assert_eq!(first["unpassed_checks"], 8);
    assert_eq!(first["failed_checks"][0]["recovery"], "retry_decode");
    assert_eq!(
        first["next_args"]["retry_decode"],
        json!([1, 2, 3, 4, 5, 6, 7, 8])
    );
    let reasons = json!({"path":path,"resolve_checks":[{"check_id":8,"evidence_id":2,
        "field":"/bundle/n","reason":"The quantity is now identified as uncertain [E2]."}]});
    let cited = context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":draft["sha256"],
        "content":"Sent [E1] [E2]. Four arrived [E2]."}),
    )?;
    assert!(
        context
            .execute("report_review", &first["next_args"])
            .is_err()
    );
    *context.reviews = Reviews::default();
    let reopened = context.execute("report_review", &json!({"path":path}))?;
    assert!(
        context
            .execute("report_review", &reasons)
            .unwrap_err()
            .to_string()
            .contains("Citation or whitespace")
    );
    let draft = context.execute(
        "work_write",
        &json!({"path":path,"expected_sha256":cited["sha256"],
        "content":"Sent [E1]. Quantity uncertain [E2]."}),
    )?;
    assert!(
        context
            .execute("report_review", &reopened["next_args"])
            .is_err()
    );
    let fresh = context.execute("report_review", &json!({"path":path}))?;
    assert!(
        context
            .execute("report_review", &reasons)
            .unwrap_err()
            .to_string()
            .contains("retry_decode")
    );
    let retry = &fresh["next_args"];
    assert_eq!(retry["decode_json"], json!(["/bundle"]));
    let mut bad = retry.clone();
    bad["decode_json"] = json!(["/wrong"]);
    assert!(context.execute("report_review", &bad).is_err());
    bad = retry.clone();
    bad["expected_detail_sha256"] = draft["sha256"].clone();
    assert!(
        context
            .execute("report_review", &bad)
            .unwrap_err()
            .to_string()
            .contains("expected_detail_sha256")
    );
    let retried = context.execute("report_review", retry)?;
    assert_eq!(retried["updated_checks"], 8);
    assert_eq!(retried["added_checks"], 0);
    assert_eq!(retried["unpassed_checks"], 1);
    assert_eq!(retried["failed_checks"][0]["status"], "mismatch");
    assert_eq!(retried["failed_checks"][0]["check_id"], 8);
    assert_eq!(retried["failed_checks"][0]["expected"], 4);
    assert_eq!(retried["failed_checks"][0]["actual"], 3);
    assert_eq!(
        retried["review_progress"]["coverage"]["matches_at_review"]["cross_record_comparisons"],
        1
    );
    assert!(retried["next_args"].get("retry_decode").is_none());
    assert!(context.execute("report_review", retry).is_err());
    assert!(
        context
            .execute("finalize_report", &json!({"path":path,"title":"Audit"}))
            .is_err()
    );
    let history = state.report_review_checks(path)?.unwrap();
    for check in history["checks"].as_array().unwrap() {
        let attempts = check["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0]["result"]["reason"], "decode_json_required");
        for key in ["record_id", "field", "expected", "role"] {
            assert_eq!(attempts[0]["result"][key], attempts[1]["result"][key]);
        }
    }
    Ok(())
}

#[test]
fn role_checks_guard_observations_and_review_links_independently() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("handoffs.jsonl");
    let event = |entries: Value| json!({"type":"handoff", "description":"transfer", "attributes":entries.to_string()});
    let first = event(json!([
        {"key":"sender","v":"east"}, {"key":"recipient","v":"west"}, {"key":"package","v":"P03"}
    ]));
    let next = event(json!([
        {"key":"inbound","v":"P03"}, {"key":"state","v":"received"}, {"key":"sender","v":"west"}
    ]));
    let duplicate = event(json!([{"key":"inbound","v":"P03"},{"key":"inbound","v":"P04"}]));
    fs::write(&source, format!("{first}\n{next}\n{duplicate}\n"))?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "roles",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "test",
    };
    let sender = "/attributes/key=sender/v";
    let recipient = "/attributes/key=recipient/v";
    let package = "/attributes/key=package/v";
    let inbound = "/attributes/key=inbound/v";
    let fields = json!({"fields":[sender,recipient],"decode_json":["/attributes"],"id":1});
    let read = context.execute("read", &fields)?;
    let query = context.execute("query", &fields)?;
    assert_eq!(query["items"][0]["parsed_fields"], read["parsed_fields"]);
    assert_eq!(read["parsed_fields"][sender], "east");
    let checks = json!([
        {"evidence_id":1,"field":sender,"role":"actor","equals":"east"},
        {"evidence_id":1,"field":recipient,"role":"target","equals":"west"},
        {"evidence_id":1,"field":package,"equals":{"evidence_id":2,"field":inbound}},
        {"evidence_id":2,"field":"/attributes/key=state/v","role":"outcome","equals":"received"}
    ]);
    let observation = json!({"kind":"fact","title":"Transfer","evidence":[1,2],
        "body":"East sent a package to west [E1]. Its receipt is recorded [E2].",
        "checks":checks,"decode_json":["/attributes"]});
    let mut reversed = observation.clone();
    reversed["checks"][0]["equals"] = json!("west");
    reversed["checks"][1]["equals"] = json!("east");
    let error = context
        .execute("finding", &reversed)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("2 of 4") && error.contains("actor") && error.contains("target"),
        "{error}"
    );
    let mut unlinked = observation.clone();
    unlinked["evidence"] = json!([1]);
    assert!(context.execute("finding", &unlinked).is_err());
    let saved = context.execute("finding", &observation)?;
    assert_eq!(saved["id"], 1);
    assert_eq!(saved["review_status"], "unreviewed");
    assert_eq!(saved["verified_fields_at_save"]["checks"], checks);
    assert!(saved.get("check_guidance").is_none());
    let edit =
        json!({"id":1,"body":"Reversed","checks":reversed["checks"],"decode_json":["/attributes"]});
    assert!(context.execute("edit_node", &edit).is_err());
    let mut corrected = edit;
    corrected["checks"] = checks.clone();
    corrected["body"] = observation["body"].clone();
    let updated = context.execute("edit_node", &corrected)?;
    assert_eq!(updated["changed"], false);

    let path = "transfer.md";
    let publish = json!({"path":path,"title":"Transfer"});
    context.execute(
        "work_write",
        &json!({"path":path,"content":"# Transfer\n\nEast to west [F1] [E1] [E2]."}),
    )?;
    let labels = context.execute(
        "report_review",
        &json!({"path":path,"checks":[
            {"evidence_id":1,"field":"type","equals":"handoff"},
            {"evidence_id":2,"field":"type","equals":"handoff"},
            {"evidence_id":1,"field":"description","equals":"transfer"},
            {"evidence_id":2,"field":"description","equals":"transfer"}
        ]}),
    )?;
    // Even two labels per record cannot count as checking roles or links.
    assert_eq!(
        labels["before_publish"]["claim_checks"],
        json!({"actor":0,"target":0,"outcome":0,"compared_pairs":0})
    );
    let mut additional = labels["before_publish"]["additional_check_args"].clone();
    assert_eq!(additional["add_checks"], true);
    additional["checks"] = json!([reversed["checks"][0]]);
    additional["decode_json"] = json!(["/attributes"]);
    let failed = context.execute("report_review", &additional)?;
    assert_eq!(failed["publishable"], false);
    assert!(context.execute("finalize_report", &publish).is_err());
    let mut repair = failed["failed_checks"][0]["replace_check"].clone();
    assert_eq!(repair["checks"][0]["role"], "actor");
    repair["checks"][0]["equals"] = json!("east");
    let mut dropped = repair.clone();
    dropped["checks"][0].as_object_mut().unwrap().remove("role");
    assert!(context.execute("report_review", &dropped).is_err());
    context.execute("report_review", &repair)?;
    let reviewed = context.execute(
        "report_review",
        &json!({"path":path,
        "checks":checks, "decode_json":["/attributes"]}),
    )?;
    let coverage = &reviewed["review_progress"]["coverage"]["claim_checks_at_review"];
    assert_eq!(
        coverage["totals"],
        json!({"actor":1,"target":1,"outcome":1,"compared_pairs":1})
    );
    assert_eq!(coverage["finding_examples"][0]["compared_pairs"], 1);
    assert_eq!(coverage["role_meaning_assessed_by_core"], false);
    let published = context.execute("finalize_report", &publish)?;
    assert_eq!(published["claim_checks_at_review"], coverage["totals"]);
    let companion: Value =
        serde_json::from_slice(&fs::read(root.join("reports/transfer.evidence.json"))?)?;
    let audit = &companion["mechanical_review"];
    assert_eq!(audit["coverage"]["claim_checks_at_review"], *coverage);
    assert!(
        audit["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["role"] == "actor"
                && v["resolved_field"] == "/attributes/0/v"
                && v["attempts"][0]["result"]["status"] == "mismatch")
    );

    let path = "ambiguous.md";
    context.execute(
        "work_write",
        &json!({"path":path,"content":"# Other\n\n[E1] [E3]"}),
    )?;
    let blocked = context.execute(
        "report_review",
        &json!({"path":path,"decode_json":["/attributes"],"checks":[
            {"evidence_id":1,"field":sender,"equals":{"evidence_id":1,"field":"/attributes/0/v"}},
            {"evidence_id":1,"field":package,"equals":{"evidence_id":3,"field":inbound}},
            {"evidence_id":3,"field":inbound,"role":"target","equals":"P03"}
        ]}),
    )?;
    assert_eq!(blocked["unpassed_checks"], 3);
    let failures = blocked["failed_checks"].as_array().unwrap();
    assert_eq!(
        failures
            .iter()
            .filter(|v| v["reason"] == "ambiguous_field")
            .count(),
        2
    );
    assert!(failures.iter().any(|v| v["reason"] == "same_field"));
    Ok(())
}

#[test]
fn published_report_retains_checks_evidence_state_and_original_finding() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("records.jsonl");
    let record = json!({"detail":"{\"count\":12,\"note\":null}"});
    fs::write(&source, format!("{record}\n"))?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
    )?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let cancelled = AtomicBool::new(false);
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let original_body = "Unconfirmed finding — ".repeat(200);
    let finding = context.execute(
        "finding",
        &json!({"kind":"hypothesis","title":"Possible issue",
        "body":original_body,"evidence":[1]}),
    )?["id"]
        .as_i64()
        .unwrap();
    let draft = format!("# Report\n\n[F{finding}] cites [E1]. Error E123 and F1 key are labels.");
    context.execute("work_write", &json!({"path":"audit.md","content":draft}))?;
    let reviewed = context.execute(
        "report_review",
        &json!({
            "path":"audit.md","decode_json":["/detail"],"checks":[
                {"evidence_id":1,"field":"/detail/count","equals":12},
                {"evidence_id":1,"field":"/detail/note","equals":null},
            ]
        }),
    )?;
    assert_eq!(reviewed["publishable"], true, "{reviewed}");
    assert_eq!(reviewed["review_progress"]["check_count"], 2);
    assert_eq!(reviewed["citation_warnings"].as_array().unwrap().len(), 2);
    fs::remove_file(&source)?;
    let published = context.execute(
        "finalize_report",
        &json!({"path":"audit.md","title":"Archived audit",
        "expected_sha256":reviewed["draft_sha256"]}),
    )?;
    assert_eq!(published["changed_evidence_ids"], json!([1]));
    assert_eq!(published["unverified_at_review"], 0);
    assert_eq!(published["unverified_at_publication"], 1);

    context.execute(
        "edit_node",
        &json!({"id":finding,"kind":"fact","title":"Revised finding",
        "body":"The action was authorized."}),
    )?;
    let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
    let archived = report::report_evidence(&state, &stored)?.unwrap();
    let companion: Value =
        serde_json::from_slice(&fs::read(root.join("reports/audit.evidence.json"))?)?;
    assert_eq!(archived, companion);
    assert_eq!(archived["findings"][0]["body"], original_body);
    assert_eq!(archived["findings"][0]["kind"], "hypothesis");
    assert_eq!(archived["evidence"][0]["original_status"], "missing");
    assert!(archived["evidence"][0]["verified_sha256"].is_null());
    assert_eq!(
        archived["evidence"][0]["reviewed_original"]["original_status"],
        "verified"
    );
    assert_eq!(
        archived["evidence"][0]["original_state_changed_since_review"],
        true
    );
    let audit = &archived["mechanical_review"];
    assert_eq!(audit["decode_json"], json!(["/detail"]));
    assert_eq!(audit["check_count"], 2);
    assert_eq!(audit["evidence_state_changes"], 1);
    assert_eq!(audit["current_passed_checks"], 2);
    assert_eq!(audit["current_passed_checks_at_publication"], 0);
    assert_eq!(audit["narrative_assessed_by_core"], false);
    assert_eq!(audit["checks"][0]["record_id"], 1);
    assert_eq!(audit["checks"][0]["field"], "/detail/count");
    assert_eq!(audit["checks"][0]["expected"], 12);
    assert_eq!(audit["checks"][0]["actual"], 12);
    assert_eq!(audit["checks"][0]["status"], "match");
    assert_eq!(
        audit["checks"][0]["checked_current_original_at_publication"],
        false
    );
    assert_eq!(audit["checks"][1].get("actual"), Some(&Value::Null));

    context.execute(
        "work_write",
        &json!({"path":"missing.md","content":"The index references [E1]."}),
    )?;
    let review = complete_report_review(&mut context, "missing.md")?;
    let published = context.execute(
        "finalize_report",
        &json!({"path":"missing.md","title":"Missing original",
        "expected_sha256":review["draft_sha256"]}),
    )?;
    let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
    let evidence = report::report_evidence(&state, &stored)?.unwrap();
    assert_eq!(evidence["mechanical_review"]["checks"], json!([]));
    assert_eq!(evidence["mechanical_review"]["check_count"], 0);
    assert_eq!(evidence["mechanical_review"]["unverified_at_review"], 1);
    assert_eq!(published["evidence_state_changes"], 0);
    assert_eq!(published["unverified_evidence_ids"], json!([1]));

    // Correcting the citation syntax cannot turn an unavailable field into
    // verified evidence or remove its outstanding check from the ledger.
    let path = "still-unverified.md";
    context.execute(
        "work_write",
        &json!({"path":path,"content":"Count reported in [E1]. See also E1."}),
    )?;
    let missing = context.execute(
        "report_review",
        &json!({"path":path,"checks":[{"evidence_id":1,"field":"detail","equals":"sample"}]}),
    )?;
    assert_eq!(
        missing["failed_checks"][0]["status"],
        "original_unavailable"
    );
    context.execute("work_write", &json!({"path":path,"expected_sha256":missing["draft_sha256"],
        "citation_fixes":[{"byte_offset":missing["citation_warnings"][0]["byte_offset"],"references":["E1"]}]}))?;
    let reviewed = context.execute("report_review", &json!({"path":path}))?;
    assert_eq!(reviewed["review_state"], "checks_pending");
    assert_eq!(reviewed["unpassed_checks"], 1);
    assert_eq!(
        reviewed["failed_checks"][0]["check_id"],
        missing["failed_checks"][0]["check_id"]
    );
    assert!(
        context
            .execute(
                "finalize_report",
                &json!({"path":path,"title":"Unverified"})
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn core_tools_preview_import_classify_and_export_verified_citations() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    let inputs = fixture.path().join("inputs");
    fs::create_dir(&root)?;
    fs::create_dir(&inputs)?;
    let source = inputs.join("events.jsonl");
    let original = concat!(
        "{\"clock\":\"2026-10-01 01:00:01 +0000\",\"action\":\"sample action\",\"user\":\"alex\"}\n",
        "{\"clock\":\"2026-10-01 01:00:02 +0000\",\"action\":\"unrelated\",\"user\":\"alex\"}\n",
        "{\"action\":\"sample action\",\"user\":\"jamie\"}\n"
    );
    fs::write(&source, original)?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    let base_options = ImportOptions::default();
    inventory::refresh(
        &conn,
        std::slice::from_ref(&inputs),
        &base_options,
        &cancelled,
    )?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut pager = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture-id",
    };

    let prefix = "Review the full operator objective. ".repeat(24);
    let first_objective = format!("{prefix}Check the fixture for the first hypothesis");
    let second_objective = format!("{prefix}Check the fixture for a different hypothesis");
    let inspected = context.execute(
        "inspect_source",
        &json!({"id":1,"objective":first_objective}),
    )?;
    let sha256 = &inspected["sha256"];
    assert!(context.execute("source_no_finding", &json!({"id":1,"sha256":sha256,
        "objective":second_objective,"note":"An inspection for a different objective is insufficient."})).is_err());
    let review = context.execute("source_no_finding", &json!({"id":1,"sha256":sha256,
        "objective":first_objective,"note":"First hypothesis has no support in the small fixture."}))?;
    assert_eq!(review["outcome"], "reviewed_no_finding");
    let first = context.execute("overview", &json!({"objective":first_objective}))?;
    let second = context.execute("overview", &json!({"objective":second_objective}))?;
    let automatic = context.execute("overview", &json!({}))?;
    assert_eq!(first["inventory"]["reviewed_no_finding"], 1);
    assert_eq!(second["inventory"]["reviewed_no_finding"], 0);
    assert_ne!(automatic["inventory"]["reviewed_no_finding"], 1);

    let request = json!({"id":1,"options":{
        "contains":"sample action", "since":"2026-10-01T00:00:00Z",
        "parser":{"type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S %z"}
    }});
    let preview = context.execute("preview_import", &request)?;
    assert_eq!(preview["scope_basis"], "parser_sample");
    assert_eq!(preview["sampled_records"], 3);
    assert_eq!(preview["sampled_matching_records"], 1);
    assert_eq!(preview["sampled_unknown_timestamps"], 1);
    assert_eq!(query::overview(&conn)?["records"], 0);
    let import = context.execute("index_source", &request)?;
    assert_eq!(import["records"], 1);
    assert_eq!(import["filtered"], 2);
    assert_eq!(import["unknown_timestamps"], 1);

    // Rediscovery of the same path must preserve the selected parser/filter configuration.
    inventory::refresh(
        &conn,
        std::slice::from_ref(&inputs),
        &base_options,
        &cancelled,
    )?;
    assert_eq!(
        context.execute("index_source", &json!({"id":1}))?["skipped_sources"],
        1
    );
    let query = context.execute(
        "query",
        &json!({"where":{"op":"field","field":"user","value":"alex"},"sort":"timestamp","limit":1}),
    )?;
    for (args, hint) in [
        (json!({"timeline":"2026-10-01T01:00:00Z"}), "RFC3339 bounds"),
        (json!({"sort":"timestamp","timeline":false}), "Use sort"),
        (json!({"term":"sample action"}), "Use text"),
    ] {
        assert!(
            context
                .execute("query", &args)
                .unwrap_err()
                .to_string()
                .contains(hint)
        );
    }
    assert_eq!(query["items"][0]["id"], 1);
    assert_eq!(
        query["items"][0]["timestamp"],
        "2026-10-01T01:00:01.000000Z"
    );
    assert_eq!(query["complete"], false);
    let count = context.execute("count", &json!({"text":"sample action"}))?;
    assert_eq!(count["records"], 1);
    assert_eq!(count["with_utc_timestamp"], 1);
    assert_eq!(count["complete"], false);
    let decision_args = json!({"action":"set","status":"undetermined","reason":"Synthetic indexed scope check","evidence":[1]});
    let missing_selector = context.execute("classify", &decision_args).unwrap_err();
    assert!(
        missing_selector
            .to_string()
            .contains("Supply a selector with the reviewed filters")
    );
    assert!(state.classifications()?.is_empty());
    let whole_case = context.execute(
        "classify",
        &json!({"action":"set","status":"undetermined",
        "reason":"Synthetic review of every indexed fixture record","evidence":[1],"all":true}),
    )?;
    assert_eq!(whole_case["records"], 1);

    let group = context.execute(
        "group",
        &json!({"field":"action","source":1,"details":true}),
    )?;
    let mut within = group["bucket_scope"].clone();
    within["key_sha256"] = group["items"][0]["key_sha256"].clone();
    let decision = context.execute("classify", &json!({"action":"set","status":"undetermined","reason":"Fixture hypothesis needs more evidence",
        "evidence":[1],"selector":{"within":within}}))?;
    assert_eq!(decision["records"], 1);
    let findings = context.execute("finding", &json!({"kind":"hypothesis","title":"Fixture hypothesis","body":"Synthetic record","evidence":[1]}))?;
    let finding_edit = context.execute(
        "edit_node",
        &json!({"id":findings["id"],"title":"Revised fixture hypothesis"}),
    )?;
    assert_eq!(finding_edit["id"], findings["id"]);
    assert!(
        context
            .execute(
                "edit_node",
                &json!({"id":findings["id"],"category":"entity",
        "title":"Mismatched category"})
            )
            .is_err()
    );
    let confirmed = context.execute("case_state", &json!({"finding_id":findings["id"]}))?;
    assert_eq!(
        confirmed["findings"]["items"][0]["title"],
        "Revised fixture hypothesis"
    );
    assert_eq!(confirmed["findings"]["items"][0]["evidence"], json!([1]));
    let entity = context.execute(
        "entity",
        &json!({"kind":"user","title":"Fixture user","evidence":[1]}),
    )?;
    assert_eq!(
        context.execute(
            "edit_node",
            &json!({"id":entity["id"],"body":"Synthetic context"})
        )?["changed"],
        true
    );
    let saved_entity =
        context.execute("graph", &json!({"category":"entities","id":entity["id"]}))?;
    assert_eq!(saved_entity["items"][0]["provenance"], "model");
    assert_eq!(saved_entity["items"][0]["review_status"], "unreviewed");
    assert_eq!(saved_entity["items"][0]["model_session"], session);
    let relation = context.execute(
        "relate",
        &json!({"from_id":entity["id"],"to_id":findings["id"],
        "kind":"related_to","basis":"observed","evidence":[1]}),
    )?;
    context.execute(
        "edit_relation",
        &json!({"id":relation["id"],"note":"The fixture shows the relationship."}),
    )?;
    let revised = context.execute(
        "graph",
        &json!({"category":"relations","id":relation["id"]}),
    )?;
    assert_eq!(
        revised["items"][0]["note"],
        "The fixture shows the relationship."
    );
    assert_eq!(revised["items"][0]["evidence"], json!([1]));
    assert_eq!(revised["items"][0]["provenance"], "model");
    assert_eq!(revised["items"][0]["model_session"], session);
    let task = context.execute(
        "todo",
        &json!({"action":"add","title":"Follow fixture","finding_id":findings["id"]}),
    )?;
    assert_eq!(
        context.execute("overview", &json!({}))?["case"]["open_todos"][0]["id"],
        task["id"]
    );
    let saved_task = context.execute("case_state", &json!({"todo_id":task["id"]}))?;
    assert_eq!(saved_task["todo"]["provenance"], "model");
    assert_eq!(saved_task["todo"]["model_session"], session);
    let edit = |id: Value| json!({"action":"edit","id":task["id"],"finding_id":id,"description":"Reviewed fixture"});
    assert!(context.execute("todo", &edit(json!(999))).is_err());
    assert_eq!(
        context.execute("case_state", &json!({"todo_id":task["id"]}))?,
        saved_task
    );
    assert_eq!(
        context.execute("todo", &edit(findings["id"].clone()))?["changed"],
        true
    );
    let evidence = context.execute("read", &json!({"id":1,"context":1}))?;
    assert_eq!(evidence["original_status"], "verified");
    assert_eq!(evidence["start_line"], 1);
    let finding_id = findings["id"].as_i64().unwrap();
    context.execute(
        "work_write",
        &json!({"path":"rejected.md",
        "content":format!("Finding [F{finding_id}] cites [E99].")}),
    )?;
    let rejected = context.execute("report_review", &json!({"path":"rejected.md"}))?;
    assert!(
        rejected["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["citation"] == "E99" && item["status"] == "not_found")
    );
    assert_ne!(rejected["publishable"], true);
    assert!(!root.join("reports/rejected.md").exists());
    context.execute(
        "work_write",
        &json!({"path":"fixture.md",
        "content":format!("# Synthetic report\n\nFinding [F{finding_id}] cites [E1].")}),
    )?;
    let review = complete_report_review(&mut context, "fixture.md")?;
    let report = context.execute(
        "finalize_report",
        &json!({"title":"Fixture report",
        "path":"fixture.md","expected_sha256":review["draft_sha256"]}),
    )?;
    assert_eq!(report["evidence_count"], 1);
    assert_eq!(report["verified_originals"], 1);
    let written = fs::read_to_string(root.join("reports/fixture.md"))?;
    let stored = state.report_markdown(report["id"].as_i64().unwrap())?;
    assert_eq!(written, crate::report::published_markdown(&stored));
    let companion: Value = serde_json::from_str(&fs::read_to_string(
        root.join("reports/fixture.evidence.json"),
    )?)?;
    assert_eq!(
        companion,
        crate::report::evidence_metadata(&stored).unwrap()
    );
    assert_eq!(companion["case_id"], "fixture-id");
    assert_eq!(
        companion["evidence"][0]["verified_sha256"],
        evidence["sha256"]
    );
    assert!(!written.contains(evidence["sha256"].as_str().unwrap()));
    assert_eq!(crate::report::view_links(&written).len(), 2);
    context.execute(
        "work_write",
        &json!({"path":"no-findings.md",
        "content":"# No finding\n\nThe selected interval contained no matching records."}),
    )?;
    let empty_review = complete_report_review(&mut context, "no-findings.md")?;
    let empty_report = context.execute(
        "finalize_report",
        &json!({"title":"No finding in this filter",
        "path":"no-findings.md","no_findings":true,"expected_sha256":empty_review["draft_sha256"]}),
    )?;
    assert_eq!(empty_report["no_findings"], true);
    assert_eq!(empty_report["evidence_count"], 0);
    assert_eq!(fs::read_to_string(&source)?, original);

    let draft_path = "notes/staged.md";
    let draft = format!("# Staged\n\nFinding [F{finding_id}] cites (E99).");
    let staged = context.execute("work_write", &json!({"path":draft_path,"content":draft}))?;
    let args = json!({"path":draft_path,"title":"Staged report"});
    let error = context.execute("finalize_report", &args).unwrap_err();
    assert!(
        error
            .downcast_ref::<crate::report::InvalidCitation>()
            .is_some()
    );
    assert_eq!(
        fs::read_to_string(root.join("work").join(draft_path))?,
        draft
    );
    assert!(!root.join("reports").join(draft_path).exists());
    assert_eq!(
        state.report_page(10, None)?["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let corrected =
        format!("# Staged\n\nFinding [F{finding_id}] cites [E1]. `[E99]` is an example.");
    context.execute(
        "work_write",
        &json!({"path":draft_path,"content":corrected,"expected_sha256":staged["sha256"]}),
    )?;
    let review = complete_report_review(&mut context, draft_path)?;
    assert_eq!(review["items"][0]["citation"], format!("F{finding_id}"));
    let mut verified_args = args.clone();
    verified_args["expected_sha256"] = json!("not-the-reviewed-draft");
    assert!(
        context
            .execute("finalize_report", &verified_args)
            .unwrap_err()
            .to_string()
            .contains("changed since review")
    );
    assert!(!root.join("reports").join(draft_path).exists());
    let updated = context.execute(
        "work_write",
        &json!({"path":draft_path,"content":"\n\nFollow-up remains open — investigation continues.","append":true,
            "expected_sha256":review["draft_sha256"]}),
    )?;
    verified_args["expected_sha256"] = updated["sha256"].clone();
    assert!(context.execute("finalize_report", &verified_args).is_err());
    let review = complete_report_review(&mut context, draft_path)?;
    verified_args["expected_sha256"] = review["draft_sha256"].clone();
    context.execute(
        "edit_node",
        &json!({"id":finding_id,"title":"Finding revised after draft review"}),
    )?;
    assert!(
        context
            .execute("finalize_report", &verified_args)
            .unwrap_err()
            .to_string()
            .contains("cited Findings changed")
    );
    let review = complete_report_review(&mut context, draft_path)?;
    verified_args["expected_sha256"] = review["draft_sha256"].clone();
    let published = context.execute("finalize_report", &verified_args)?;
    let exported = fs::read_to_string(root.join("reports").join(draft_path))?;
    assert_eq!(published["evidence_count"], 1);
    assert_eq!(published["verified_evidence"], 1);
    assert_eq!(crate::report::view_links(&exported).len(), 2);
    let stored = state.report_markdown(published["id"].as_i64().unwrap())?;
    assert_eq!(crate::report::published_markdown(&stored), exported);
    assert_eq!(
        fs::read_to_string(root.join("work").join(draft_path))?,
        format!("{corrected}\n\nFollow-up remains open — investigation continues.")
    );
    assert_eq!(
        crate::report::evidence_metadata(&stored).unwrap()["mechanical_review"]["draft_sha256"],
        updated["sha256"]
    );
    assert!(context.execute("finalize_report", &args).is_err());
    assert_eq!(
        state.report_page(10, None)?["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    context.execute("work_write", &json!({"path":"blocked.md","content":"# No"}))?;
    let blocked_review = complete_report_review(&mut context, "blocked.md")?;
    let external = CaseFiles::new(&root, Some(&inputs))?;
    context.files = &external;
    assert!(
        context
            .execute(
                "finalize_report",
                &json!({"title":"Under originals","path":"blocked.md",
        "expected_sha256":blocked_review["draft_sha256"], "no_findings":true})
            )
            .is_err()
    );
    assert!(!inputs.join("blocked.md").exists());

    let saved = context.execute("count", &json!({"text":"sample action","save":true}))?;
    let query_id = saved["query_id"]
        .as_i64()
        .context("Missing saved query ID")?;
    let before = state.findings(None, 10, 0, None)?;
    let invalid = json!({"kind":"fact","title":"Unknown query","body":"Synthetic citation","query_ids":[999]});
    assert!(matches!(
        context
            .execute("finding", &invalid)
            .unwrap_err()
            .downcast_ref::<crate::state::StateItemNotFound>(),
        Some(crate::state::StateItemNotFound::SavedQuery(999))
    ));
    assert_eq!(state.findings(None, 10, 0, None)?, before);
    let query_only = context.execute(
        "finding",
        &json!({"kind":"fact","title":"Saved result supports a count",
        "body":"A synthetic test produced a saved count.","query_ids":[query_id,query_id]}),
    )?;
    let exact = context.execute("case_state", &json!({"finding_id":query_only["id"]}))?;
    let found = &exact["findings"]["items"][0];
    assert_eq!(found["query_ids"], json!([query_id]));
    assert_eq!(found["evidence"], json!([]));
    let preview = context.execute("case_state", &json!({}))?;
    assert_eq!(
        preview["findings"]["items"][0]["query_ids"],
        json!([query_id])
    );

    let original_id = findings["id"].as_i64().unwrap();
    state.review_finding(original_id, "confirm", "analyst", "Checked the fixture")?;
    let edited = context.execute(
        "edit_node",
        &json!({"id":original_id,"query_ids":[query_id]}),
    )?;
    assert_eq!(edited["review_status"], "unreviewed");
    let exact = context.execute("case_state", &json!({"finding_id":original_id}))?;
    assert_eq!(
        exact["findings"]["items"][0]["query_ids"],
        json!([query_id])
    );
    assert_eq!(exact["findings"]["items"][0]["evidence"], json!([1]));

    let inferred = context.execute(
        "finding",
        &json!({"kind":"hypothesis","title":"Count linked from text",
                "body":format!("The comparison uses [Q{query_id}]. `[Q999]` is literal.")}),
    )?;
    let inferred_id = inferred["id"].as_i64().unwrap();
    let exact = state.finding_page_by_id(inferred_id)?;
    assert_eq!(exact["items"][0]["query_ids"], json!([query_id]));
    assert!(
        context
            .execute(
                "edit_node",
                &json!({"id":inferred_id,"replace_query_ids":[],"replace_evidence":[999],
                "body":"The corrected record was indexed."}),
            )
            .unwrap_err()
            .to_string()
            .contains("evidence record 999 does not exist")
    );
    assert_eq!(state.finding_page_by_id(inferred_id)?, exact);
    assert!(
        context
            .execute(
                "edit_node",
                &json!({"id":inferred_id,"replace_query_ids":[],"replace_evidence":[1]}),
            )
            .unwrap_err()
            .to_string()
            .contains("Finding body still cites")
    );
    let corrected = context.execute(
        "edit_node",
        &json!({"id":inferred_id,"kind":"fact","replace_query_ids":[],"replace_evidence":[1],
                "body":"The corrected observation is in [E1]."}),
    )?;
    assert_eq!(corrected["id"], inferred_id);
    assert_eq!(corrected["kind"], "fact");
    assert_eq!(corrected["evidence"], json!([1]));
    assert_eq!(corrected["query_ids"], json!([]));
    let stale = state.record_finding("finding", "Old stale link", "Original body.", &[999])?;
    assert!(
        context
            .execute(
                "edit_node",
                &json!({"id":stale,"title":"An edit with stale evidence"})
            )
            .unwrap_err()
            .to_string()
            .contains("evidence record 999 does not exist")
    );
    let repaired = context.execute("edit_node", &json!({"id":stale,"replace_evidence":[1]}))?;
    assert_eq!(repaired["evidence"], json!([1]));
    Ok(())
}

#[test]
fn before_index_sampling_reads_bounded_ranges_in_a_large_original() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().canonicalize()?.join("large.log");
    let mut handle = fs::File::create(&source)?;
    let middle = 1024 * 1024 * 1024;
    handle.set_len(2 * middle)?;
    handle.write_all(b"2026-10-01T00:00:00Z synthetic start\n")?;
    handle.seek(SeekFrom::Start(middle))?;
    handle.write_all(b"middle\n")?;
    drop(handle);
    let cancelled = AtomicBool::new(false);
    let options = ImportOptions::default();
    let sample = ingest::sample_source(&source, &options, middle, 7, &cancelled)?;
    assert_eq!(sample["text"], "middle\n");
    assert_eq!(sample["byte_size"], 2 * middle);
    assert_eq!(sample["next_offset"], middle + 7);
    assert_eq!(sample["complete"], false);
    let preview = ingest::preview_import(&source, &options, &cancelled)?;
    assert_eq!(preview["sampled_bytes"], 65536);
    assert_eq!(preview["sampled_records"], 1);
    assert_eq!(preview["sample_partial_frame_omitted"], true);
    assert_eq!(preview["complete"], false);
    Ok(())
}

#[test]
fn raw_read_first_page_offers_replayable_paths_without_replacing_original() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("changes.csv");
    let padding = "x".repeat(7168);
    let row = format!(r#"{padding},"{{""from"":""west"",""to"":""east""}}",accepted"#);
    fs::write(
        &source,
        format!("padding,body/~,status\n{row}\nshort,plain,ok\n"),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let mut pager = EvidencePager::default();
    let mut read = |args| -> Result<Value> {
        let mut page = read_records(
            &conn,
            tool_arguments(args)?,
            &mut pager,
            &AtomicBool::new(false),
        )?;
        add_read_refs(&mut page);
        Ok(page)
    };
    let first = read(json!({"id":"E1"}))?;
    assert_eq!(first["raw_message"], &row[..1024]);
    assert_eq!(first["field_hint"]["ref"], "E1");
    let args = &first["field_hint"]["read_args"];
    assert_eq!(args["decode_json"], json!(["/body~1~0"]));
    let next = read(first["next_args"].clone())?;
    assert_eq!(next["raw_message"], &row[1024..2048]);
    assert_eq!(next["snapshot"], first["snapshot"]);
    assert!(next.get("field_hint").is_none());
    let selected = read(args.clone())?;
    assert_eq!(selected["original_status"], "verified");
    assert_eq!(selected["parsed_fields"]["/body~1~0"]["from"], "west");
    assert_eq!(selected["parsed_fields"]["/status"], "accepted");
    assert!(read(json!({"id":"E2"}))?.get("field_hint").is_none());
    for request in [json!({"ids":[2,1]}), json!({"id":1,"context":1})] {
        let result = read(request)?;
        assert_eq!(result["field_hint"], first["field_hint"]);
        assert_eq!(result.to_string().matches("\"field_hint\"").count(), 1);
    }
    Ok(())
}

#[test]
fn projected_query_and_evidence_use_complete_records_and_preserve_typed_values() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let case = fixture.path().join("case");
    fs::create_dir(&case)?;
    let original = fixture.path().join("source.jsonl");
    let content = format!(
        concat!(
            "{{\"timestamp\":\"2026-10-01T00:00:00Z\",\"padding\":\"{}\",",
            "\"exact\":9007199254740993,\"nested\":{{\"slash/~\":[null,\"seen\"]}},",
            "\"literal.dot\":true,\"payload\":\"{{\\\"status\\\":503}}\"}}\n",
            "{{\"timestamp\":\"2026-10-01T00:01:00Z\",\"exact\":42}}\n",
            "not valid JSON\n{{\"padding\":\"{}\"}}\n{{\"timestamp\":\"{}\"}}\n"
        ),
        "q".repeat(10_000),
        "z".repeat(13_000),
        "u".repeat(4096)
    );
    fs::write(&original, &content)?;
    let cancelled = AtomicBool::new(false);
    let options = ImportOptions {
        max_record_bytes: 12_000,
        ..ImportOptions::default()
    };
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let originals = std::slice::from_ref(&original);
    inventory::refresh(&conn, originals, &options, &cancelled)?;
    ingest::import_with_cancel(&mut conn, originals, &options, &cancelled)?;
    let state = State::open(&case.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&case, None)?;
    let mut pager = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let fields = json!([
        "exact",
        "/nested/slash~1~0/0",
        "/nested/slash~1~0/1",
        "literal.dot",
        "missing",
        "padding"
    ]);
    let page = context.execute("query", &json!({"text":"seen", "fields":fields}))?;
    let selected = &page["items"][0];
    let exact: Value = serde_json::from_str(selected["parsed_fields_json"].as_str().unwrap())?;
    assert_eq!(
        exact,
        json!({"exact":9_007_199_254_740_993u64, "/nested/slash~1~0/0":null,
        "/nested/slash~1~0/1":"seen", "literal.dot":true})
    );
    assert_eq!(selected["missing_fields"], json!(["missing"]));
    assert_eq!(selected["omitted_fields"], json!(["padding"]));
    assert!(selected.get("raw").is_none());
    assert_eq!(selected["id"], 1);
    assert_eq!(selected["ref"], "E1");

    let first = context.execute("read", &json!({"ids":["E1"]}))?;
    assert_eq!(
        first["field_hint"]["read_args"]["decode_json"],
        json!(["/payload"])
    );
    let partial = context.execute("read", &json!({"id":4}))?;
    assert!(partial.get("field_hint").is_none());

    let decoding = json!({"id":1,"fields":["/payload/status"],"decode_json":["/payload"]});
    let decoded = context.execute("query", &decoding)?;
    let decoded_read = context.execute("read", &decoding)?;
    for row in [&decoded["items"][0], &decoded_read] {
        assert_eq!(row["parsed_fields"], json!({"/payload/status":503}));
        assert_eq!(row["decode_json_status"], json!({"/payload":"decoded"}));
        assert!(row.get("raw").is_none());
    }
    for tool in ["query", "read"] {
        assert!(
            context
                .execute(tool, &json!({"id":1,"decode_json":["/payload"]}))
                .unwrap_err()
                .to_string()
                .contains("decode_json requires fields")
        );
    }
    assert!(context.execute("count", &decoding).is_err());

    let absent = json!({"fields":["/payload/unknown"],"decode_json":["/payload"]});
    let mut request = absent.clone();
    request["save"] = json!(true);
    let page = context.execute("query", &request)?;
    let mut request = absent;
    request["ids"] = json!(["E1", "E2"]);
    request["context"] = json!(1);
    let batch = context.execute("read", &request)?;
    for result in [&page, &batch] {
        assert_eq!(result["field_hint"]["ref"], "E1");
        assert_eq!(
            result["field_hint"]["available_paths"],
            json!(["/payload/status"])
        );
        assert_eq!(result.to_string().matches("\"field_hint\"").count(), 1);
        assert_eq!(
            result["items"][0]["missing_fields"],
            json!(["/payload/unknown"])
        );
    }
    let stored = state.saved_query(page["query_id"].as_i64().unwrap())?;
    assert!(!stored.to_string().contains("\"field_hint\""));

    let result = context.execute(
        "read",
        &json!({"ids":[selected["ref"]],"context":1,"fields":fields}),
    )?;
    let evidence = &result["items"][0];
    assert_eq!(evidence["record_id"], 1);
    assert_eq!(evidence["ref"], "E1");
    assert_eq!(evidence["verification_mode"], "fresh");
    assert_eq!(
        evidence["indexed_sha256"],
        format!("{:x}", Sha256::digest(content.as_bytes()))
    );
    assert_eq!(
        evidence["parsed_fields_json"],
        selected["parsed_fields_json"]
    );
    assert_eq!(evidence["neighbors"][0]["parsed_fields"]["exact"], 42);
    assert_eq!(evidence["neighbors"][0]["ref"], "E2");
    assert!(evidence.get("raw_message").is_none());
    assert!(evidence["neighbors"][0].get("raw_message").is_none());
    let unreadable = context.execute("read", &json!({"ids":[3,4],"fields":fields}))?;
    assert_eq!(unreadable["items"][0]["projection_status"], "parse_failed");
    assert_eq!(
        unreadable["items"][1]["projection_status"],
        "record_truncated"
    );
    assert!(
        context
            .execute("read", &json!({"id":1,"fields":fields,"offset":5}))
            .is_err()
    );
    assert!(
        context
            .execute("query", &json!({"fields":["/invalid~2escape"]}))
            .is_err()
    );
    assert!(
        context
            .execute("count", &json!({"fields":["exact"]}))
            .is_err()
    );
    let naive = context.execute("query", &json!({"id":5,"fields":["exact"]}))?;
    assert_eq!(naive["items"][0]["original_timestamp"], "u".repeat(256));
    assert_eq!(naive["items"][0]["original_timestamp_truncated"], true);

    context.execute("materialize", &json!({"source_id":1,"day":"2026-10-01"}))?;
    fs::remove_file(&original)?;
    let cached = context.execute("query", &json!({"id":1,"fields":fields}))?;
    assert_eq!(
        cached["items"][0]["parsed_fields_json"],
        selected["parsed_fields_json"]
    );
    let receipt = context.execute("read", &json!({"id":1,"fields":fields}))?;
    assert_eq!(
        context.execute("read", &decoding)?["parsed_fields"],
        decoded_read["parsed_fields"]
    );
    assert_eq!(receipt["original_status"], "missing");
    assert_eq!(receipt["verification_mode"], "unverified");
    assert_eq!(
        receipt["parsed_fields_json"],
        selected["parsed_fields_json"]
    );
    assert_eq!(
        context.execute("read", &json!({"id":3,"fields":fields}))?["projection_status"],
        "unavailable"
    );
    Ok(())
}

#[test]
fn batch_reads_return_complete_short_text_or_per_record_continuations() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let original = fixture.path().join("events.log");
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    let text = "a".repeat(320);
    let escaped = "\\".repeat(1700);
    let short = format!("{text}\n").repeat(16);
    fs::write(&original, format!("{short}{escaped}\n{escaped}\n"))?;
    ingest::import(&mut conn, &[original], &ImportOptions::default())?;
    let read = |ids: Vec<usize>| -> Result<Value> {
        let mut page = read_records(
            &conn,
            tool_arguments(json!({"ids":ids}))?,
            &mut EvidencePager::default(),
            &AtomicBool::new(false),
        )?;
        add_read_refs(&mut page);
        Ok(page)
    };
    let all = read((1..=16).collect())?;
    assert_eq!(all["items"].as_array().unwrap().len(), 16);
    assert_eq!(all["items"][15]["raw_message"], text);
    assert!(all.get("continuation_guidance").is_none());
    assert!(all["items"][0].get("next_args").is_none());
    let long = read(vec![17, 18])?;
    assert!(long["continuation_guidance"].is_string());
    assert_eq!(
        long["items"][1]["next_args"],
        json!({"id":"E18","offset":256})
    );
    assert!(read((1..=17).collect()).is_err());
    Ok(())
}

#[test]
fn exported_records_are_bounded_cited_and_resume_without_duplicate_rows() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let case = fixture.path().join("case");
    fs::create_dir(&case)?;
    let original = fixture.path().join("source.log");
    let record = format!("2026-10-01T00:00:00Z {}\n", "가".repeat(2200));
    let text = record.repeat(100);
    let sha256 = format!("{:x}", Sha256::digest(text.as_bytes()));
    fs::write(&original, &text)?;
    let cancelled = AtomicBool::new(false);
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let input = std::slice::from_ref(&original);
    inventory::refresh(&conn, input, &ImportOptions::default(), &cancelled)?;
    ingest::import_with_cancel(&mut conn, input, &ImportOptions::default(), &cancelled)?;
    let state = State::open(&case.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&case, None)?;
    let mut pager = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture-id",
    };
    let read = context.execute("read", &json!({"ids":[1]}))?;
    let first_page = &read["items"][0];
    assert_eq!(first_page["record_id"], 1);
    assert_eq!(first_page["offset_unit"], "unicode_scalars");
    assert_eq!(first_page["next_offset"], 1024);
    let next = context.execute(
        "read",
        &json!({"ids":[first_page["ref"]],"offset":first_page["next_offset"],
        "snapshot":first_page["snapshot"]}),
    )?;
    assert_eq!(next["items"][0]["record_id"], 1);
    assert_eq!(next["items"][0]["offset"], 1024);
    assert_eq!(next["items"][0]["verification_mode"], "snapshot");
    assert_eq!(
        next["items"][0]["raw_message"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        1024
    );
    let stale = context
        .execute(
            "read",
            &json!({"ids":[1],"offset":1024,"snapshot":"expired"}),
        )
        .unwrap_err();
    assert!(matches!(
        stale.downcast_ref::<crate::runtime::EvidencePageError>(),
        Some(crate::runtime::EvidencePageError::SnapshotExpired)
    ));
    assert_eq!(
        context.execute("read", &json!({"ids":[1,"E2"],"offset":0}))?["items"][1]["record_id"],
        2
    );
    assert!(
        context
            .execute("read", &json!({"ids":[1,2],"offset":1024}))
            .unwrap_err()
            .to_string()
            .contains("Use one ID")
    );
    let first_args =
        json!({"path":"first.jsonl","limit":100,"timeline":true,"selector":{"source":1}});
    let first = context.execute("export_records", &first_args)?;
    let first_text = fs::read_to_string(case.join("work/first.jsonl"))?;
    assert!(first_text.len() <= EXPORT_MAX_BYTES);
    assert_eq!(first["byte_limit_reached"], true);
    assert_eq!(first["file"]["bytes"], first_text.len());
    let excerpt: Value = serde_json::from_str(first_text.lines().next().unwrap())?;
    assert_eq!(excerpt["id"], 1);
    assert_eq!(excerpt["case_id"], "fixture-id");
    assert_eq!(excerpt["evidence"]["byte_offset"], 0);
    assert_eq!(excerpt["evidence"]["byte_length"], record.len());
    assert_eq!(excerpt["evidence"]["indexed_sha256"], sha256);
    assert_eq!(excerpt["evidence"]["original_record_truncated"], false);
    assert_eq!(excerpt["capture_status"], "original_excerpt");
    assert_eq!(excerpt["raw_truncated"], true);
    assert!(first.get("items").is_none());
    assert!(context.execute("export_records", &first_args).is_err());
    assert_eq!(
        fs::read_to_string(case.join("work/first.jsonl"))?,
        first_text
    );

    let after = first["next_after_id"]
        .as_i64()
        .context("Missing byte-bound continuation")?;
    let second = context.execute("export_records", &json!({"path":"second.jsonl","limit":100,"timeline":true,"selector":{"source":1},"after_id":after}))?;
    assert_eq!(second["first_record_id"], after + 1);
    assert_eq!(second["last_record_id"], 100);
    assert_eq!(second["next_after_id"], Value::Null);
    assert_eq!(
        first["records"].as_i64().unwrap() + second["records"].as_i64().unwrap(),
        100
    );
    assert_eq!(fs::read_to_string(&original)?, text);

    fs::remove_file(&original)?;
    let unavailable = context.execute(
        "export_records",
        &json!({"path":"missing.jsonl","limit":1,"selector":{"source":1}}),
    )?;
    assert_eq!(unavailable["capture"]["unavailable_excerpts"], 1);
    assert_eq!(unavailable["complete"], false);
    let excerpt: Value =
        serde_json::from_str(&fs::read_to_string(case.join("work/missing.jsonl"))?)?;
    assert_eq!(excerpt["evidence"]["indexed_sha256"], sha256);
    assert_eq!(excerpt["capture_status"], "unavailable");
    assert_eq!(excerpt["raw"], Value::Null);
    Ok(())
}

#[test]
fn materialization_tools_cache_verified_windows_and_keep_evidence_on_failed_eviction() -> Result<()>
{
    use crate::state::{OperationKind, OperationStatus};

    let fixture = tempfile::tempdir()?;
    let case = fixture.path().join("case");
    fs::create_dir(&case)?;
    let source = fixture.path().join("case.log");
    let original = concat!(
        "2026-10-01T00:00:00Z first event\n",
        "2026-10-01T00:00:01.000000001Z second event\n",
        "2026-10-02T00:00:00Z next day\n",
    );
    fs::write(&source, original)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    ingest::import_with_cancel(
        &mut conn,
        std::slice::from_ref(&source),
        &ImportOptions::default(),
        &cancelled,
    )?;
    let state = State::open(&case.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&case, None)?;
    let mut pager = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut pager,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture-id",
    };
    let tools = tools();
    for name in ["materialize", "unmaterialize"] {
        assert!(tools.iter().any(|tool| tool.name == name && tool.mutating));
        assert!(!sqlite_mutation(name));
    }
    assert!(
        context
            .execute(
                "materialize",
                &json!({"source_id":1,"day":"2026-10-01","from":"2026-10-01T00:00:00Z"})
            )
            .is_err()
    );
    assert!(
        context
            .execute(
                "materialize",
                &json!({"source_id":1,"day":"2026-10-01","max_bytes":1})
            )
            .is_err()
    );
    assert_eq!(
        context.execute("read", &json!({"id":1}))?["materialized"],
        false
    );

    let args = json!({"source_id":1,"day":"2026-10-01"});
    let cached = state.run_operation(
        "cache-utc-day",
        "materialize",
        &args,
        OperationKind::External,
        || context.execute("materialize", &args),
    )?;
    assert_eq!(cached.status, OperationStatus::Completed);
    let cached = cached.result.unwrap();
    assert_eq!(cached["cached_now"], 2);
    assert!(cached["verified_revision"]["sha256"].is_string());
    assert!(cached.get("raw_message").is_none());
    let replay = state.run_operation(
        "cache-utc-day",
        "materialize",
        &args,
        OperationKind::External,
        || panic!("A repeated operation ID must not execute another cache write"),
    )?;
    assert!(replay.replayed);
    assert_eq!(replay.result.unwrap()["cached_now"], 2);
    assert_eq!(
        context.execute("read", &json!({"id":3}))?["materialized"],
        false
    );

    fs::remove_file(&source)?;
    let failed = state.run_operation(
        "evict-missing-original",
        "unmaterialize",
        &args,
        OperationKind::External,
        || context.execute("unmaterialize", &args),
    )?;
    assert_eq!(failed.status, OperationStatus::Failed);
    let retained = context.execute("read", &json!({"id":1}))?;
    assert_eq!(retained["materialized"], true);
    assert_eq!(retained["payload_available"], true);

    fs::write(&source, original)?;
    let evicted = context.execute(
        "unmaterialize",
        &json!({
            "source_id":1,"from":"2026-10-01T09:00:00+09:00","to":"2026-10-01T09:00:01+09:00"
        }),
    )?;
    assert_eq!(evicted["evicted_now"], 1);
    assert_eq!(evicted["source_cached_records"], 1);
    let first = context.execute("read", &json!({"id":1}))?;
    assert_eq!(first["record_id"], 1);
    assert_eq!(first["materialized"], false);
    assert_eq!(first["original_status"], "verified");
    // The second record remains cached, but a verified original takes precedence.
    assert_eq!(
        conn.query_row(
            "SELECT id FROM records WHERE raw_message IS NOT NULL",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        2
    );
    let second = context.execute("read", &json!({"id":2}))?;
    assert_eq!(second["original_status"], "verified");
    assert_eq!(second["materialized"], false);
    assert_eq!(fs::read_to_string(&source)?, original);
    Ok(())
}

#[test]
fn import_options_reject_unknown_or_incompatible_parser_settings() -> Result<()> {
    for malformed in [
        json!({"parser":{"type":"regex","typo":"invalid"}}),
        json!({"parser":{"type":"native","pattern":"ignored"}}),
        json!({"parser":{"type":"delimited","delimiter":","}}),
    ] {
        let result = serde_json::from_value::<ImportConfig>(malformed)
            .map_err(anyhow::Error::from)
            .and_then(|config| config.into_options("fixture", None));
        assert!(result.is_err());
    }
    let valid: ImportConfig =
        serde_json::from_value(json!({"parser":{"type":"regex","pattern":"(?P<user>\\w+)"}}))?;
    assert!(valid.into_options("fixture", None).is_ok());
    Ok(())
}

#[test]
fn agent_import_keeps_unconfirmed_local_time_unknown() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("events.csv");
    fs::write(&source, "clock,event\n2026-12-10 12:00:00,synthetic\n")?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    let state = State::open(&fixture.path().join("investigation.sqlite"))?;
    let cancel = AtomicBool::new(false);
    let mut evidence = EvidencePager::default();
    let session = "fixture";
    let operator_options = json!({"parser":{
        "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S","timestamp_offset":"+09:00"
    }});
    inventory::refresh(
        &conn,
        &[source],
        &serde_json::from_value(operator_options.clone())?,
        &cancel,
    )?;
    let mut run =
        |tool, input: Value| execute(&conn, &state, session, tool, &input, &cancel, &mut evidence);
    let trusted = run("preview_import", json!({"id":1}))?;
    assert_eq!(trusted["sampled_unknown_timestamps"], 0);
    let attempted = json!({"id":1,"options":operator_options});
    for tool in ["preview_import", "index_source"] {
        assert!(
            run(tool, attempted.clone())
                .unwrap_err()
                .to_string()
                .contains("cannot set timestamp_offset")
        );
    }
    conn.execute(
        "UPDATE inventory_files SET options_overridden=TRUE WHERE id=1",
        [],
    )?;
    for tool in ["preview_import", "index_source"] {
        assert!(
            run(tool, json!({"id":1}))
                .unwrap_err()
                .to_string()
                .contains("earlier agent settings")
        );
    }
    let unconfirmed = run(
        "preview_import",
        json!({"id":1,"options":{"parser":{
            "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S"
        }}}),
    )?;
    assert_eq!(unconfirmed["sampled_unknown_timestamps"], 1);
    assert_eq!(
        unconfirmed["samples"][0]["fields"]["clock"],
        "2026-12-10 12:00:00"
    );
    assert!(unconfirmed["samples"][0]["timestamp"].is_null());
    Ok(())
}

#[test]
fn operator_clock_distinguishes_settings_from_search_times() -> Result<()> {
    let clock = |offset: &str, statement: &str| {
        operator_clock(
            Some(offset),
            Some(statement.into()),
            "session",
            Some("operator-entry"),
        )
    };
    let config = r#"{"type":"native","timestamp_field":"time","timestamp_offset":"UTC+09:00"}"#;
    assert!(clock("Z", config).is_err());
    assert_eq!(clock("+09:00", config)?.unwrap().0, "+09:00");
    assert_eq!(clock("UTC+09:00", config)?.unwrap().0, "+09:00");
    assert!(
        clock(
            "Z",
            r#"{"timestamp_offset":"UTC-08:00","timestamp_format":"%z"}"#
        )
        .is_err()
    );
    assert!(clock("Z", r#"{"timestamp_format":"%Y-%m-%d %H:%M:%S %z"}"#).is_err());
    assert!(clock("Z", "Investigate between 08:00 and 14:00 UTC.").is_err());
    assert!(clock("Z", "Investigate 08:00-14:00 UTC.").is_err());
    assert!(clock("Z", "Is this UTC? Use source-local time until confirmed.").is_err());
    assert!(clock("+09:00", "Filter after 14:00 UTC+09:00.").is_err());
    assert!(
        clock(
            "Z",
            "The file clock is UTC and the window ends at 14:00 UTC."
        )
        .is_ok()
    );
    assert!(clock("+09:00", "Offsets: +09:00,+08:00").is_err());
    assert!(clock("+09:00", "Offsets: +09:00 +08:00").is_err());
    assert!(clock("+09:00", "Source offset: +09:00.").is_ok());
    assert!(
        clock(
            "+09:00",
            r#"{"type":"regex","pattern":"(?P<time>.*)","timestamp_offset":"+09:00"}"#
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn operator_clock_preserves_embedded_offsets_and_old_evidence() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("events.csv");
    fs::write(
        &source,
        concat!(
            "clock,event\n",
            "2026-12-10 12:00:00,source local\n",
            "2026-12-10T12:00:00+02:00,source offset\n",
        ),
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancel = AtomicBool::new(false);
    inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancel)?;
    let state = State::open(&fixture.path().join("investigation.sqlite"))?;
    let session = "fixture";
    let mut evidence = EvidencePager::default();
    let mut call =
        |tool, args| execute(&conn, &state, session, tool, &args, &cancel, &mut evidence);
    let mut options = json!({"id":1,"options":{"parser":{
        "type":"native","timestamp_field":"clock","timestamp_format":"%Y-%m-%d %H:%M:%S"
    }}});
    let old = call("index_source", options.clone())?;
    assert_eq!(old["source_id"], 1);
    assert_eq!(old["unknown_timestamps"], 1);
    let page = call(
        "query",
        json!({"source":1,"sort":"local_timestamp","save":true}),
    )?;
    let saved = call("case_state", json!({"query_id":page["query_id"]}))?;
    let row = &saved["saved_query"]["measurement"]["items"][0];
    assert!(row["local_timestamp"].is_string());
    assert_eq!(row["local_timestamp"], page["items"][0]["local_timestamp"]);
    assert!(row["timestamp"].is_null());
    let zero = call(
        "count",
        json!({"from":"2026-12-10T03:00:00Z","to":"2026-12-10T03:01:00Z"}),
    )?;
    let query_id = zero["query_id"].as_i64().context("Expected saved count")?;
    let saved_before = state.saved_query(query_id)?;

    let parser = &mut options["options"]["parser"];
    parser["timestamp_offset"] = json!("+09:00");
    parser["timestamp_offset_quote"] = json!("The events.csv clock is UTC+09:00.");
    assert!(
        call("preview_import", options.clone())
            .unwrap_err()
            .to_string()
            .contains("operator message")
    );
    let proven = |tool: &str, args: &Value| {
        import_tool(&conn, tool, args, session, Some("operator-entry"), &cancel)
    };
    let preview = proven("preview_import", &options)?;
    let local = &preview["samples"][0];
    assert_eq!(local["timestamp"], "2026-12-10T03:00:00Z");
    assert_eq!(local["original_timestamp"], "2026-12-10 12:00:00");
    assert_eq!(local["timestamp_basis"], "operator_offset");
    let explicit = &preview["samples"][1];
    assert_eq!(explicit["timestamp"], "2026-12-10T10:00:00Z");
    assert_eq!(explicit["timestamp_basis"], "source");

    let replacement = proven("index_source", &options)?;
    assert_eq!(replacement["source_id"], 2);
    assert_eq!(
        replacement["scope_replacements"][0]["previous_source_id"],
        1
    );
    assert_eq!(
        replacement["scope_replacements"][0]["reason"],
        "parser_changed"
    );
    let receipt = call("sources", json!({"source":2}))?;
    assert_eq!(receipt["clock_override"]["offset"], "+09:00");
    assert_eq!(
        receipt["clock_override"]["provenance"],
        json!({
            "session":"fixture","message_id":"operator-entry","quote":"The events.csv clock is UTC+09:00."
        })
    );
    let reopened = call("preview_import", json!({"id":1}))?;
    assert_eq!(reopened["clock_override"], receipt["clock_override"]);
    options["options"]["parser"]["timestamp_offset_quote"] =
        json!("Use +09:00 for the events.csv clock.");
    let repeated = import_tool(
        &conn,
        "index_source",
        &options,
        "later-session",
        Some("later-entry"),
        &cancel,
    )?;
    assert_eq!(repeated["source_id"], 2);
    assert_eq!(repeated["skipped_sources"], 1);
    assert_eq!(
        repeated["options"]["parser"]["timestamp_offset_provenance"],
        receipt["clock_override"]["provenance"]
    );
    let old = call("read", json!({"id":"E1"}))?;
    assert_eq!(old["source_id"], 1);
    assert_eq!(old["original_status"], "verified");
    assert_eq!(state.saved_query(query_id)?, saved_before);

    for quote in [
        "The events.csv clock is not UTC.",
        "The UTC offset is unavailable.",
        "Is this UTC?",
    ] {
        assert!(
            operator_clock(
                Some("Z"),
                Some(quote.to_owned()),
                "fixture",
                Some("operator-entry")
            )
            .is_err()
        );
    }
    assert!(
        operator_clock(
            Some("Z"),
            Some("The events.csv clock is UTC+01:00.".into()),
            "fixture",
            Some("operator-entry")
        )
        .is_err()
    );
    assert!(
        operator_clock(
            Some("Z"),
            Some("The events.csv clock is UTC.".into()),
            "fixture",
            Some("operator-entry")
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn regrouping_capsules_preserve_ancestor_keys_and_filters() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let source = fixture.path().join("events.jsonl");
    fs::write(
        &source,
        concat!(
            "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
            "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
            "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.2\",\"environment\":\"test\"}\n",
            "{\"action\":\"login_ok\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"test\"}\n",
            "{\"action\":\"login_failed\",\"username\":\"alex\",\"src_ip\":\"192.0.2.1\",\"environment\":\"other\"}\n"
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    let input = std::slice::from_ref(&source);
    inventory::refresh(&conn, input, &ImportOptions::default(), &cancelled)?;
    ingest::import_with_cancel(&mut conn, input, &ImportOptions::default(), &cancelled)?;
    let state = State::open(&root.join("investigation.sqlite"))?;
    let files = CaseFiles::new(&root, None)?;
    let mut evidence = EvidencePager::default();
    let mut groups = GroupPager::default();
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut evidence,
        groups: &mut groups,
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture-id",
    };
    let by_action = context.execute(
        "group",
        &json!({"source":1,"field":"action","where":{"op":"field","field":"environment","value":"test"}}),
    )?;
    let mut action_bucket = by_action["bucket_scope"].clone();
    action_bucket["key_sha256"] = by_action["items"][0]["key_sha256"].clone();
    assert_eq!(by_action["items"][0]["key"], "login_failed");
    let group_args = json!({"within":action_bucket,"fields":["username","src_ip"]});
    let grouped = context.execute("group", &group_args)?;
    assert_eq!(grouped["items"][0]["count"], 2);
    assert_eq!(grouped["items"][1]["count"], 1);
    assert_eq!(grouped["items"][0]["key_fields"][1]["label"], "192.0.2.1");
    assert_eq!(grouped["membership_replayable"], true);
    let mut selected = grouped["bucket_scope"].clone();
    selected["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
    let count = context.execute("count", &json!({"within":selected}))?;
    assert_eq!(count["records"], 2);
    let selected_records = context.execute("query", &json!({"within":selected}))?;
    assert_eq!(selected_records["items"].as_array().unwrap().len(), 2);
    assert_eq!(selected_records["items"][0]["id"], 1);
    assert_eq!(selected_records["items"][1]["id"], 2);
    assert_eq!(
        context.execute("query", &json!({"source":1,"within":selected}))?,
        selected_records
    );
    let conflict = context
        .execute("query", &json!({"source":2,"within":selected}))
        .unwrap_err();
    assert!(
        conflict
            .to_string()
            .contains("source inherited from within")
    );
    let mut unscoped = selected.clone();
    unscoped["scope"].as_object_mut().unwrap().remove("source");
    assert!(
        context
            .execute("query", &json!({"source":1,"within":unscoped}))
            .is_err()
    );
    let preview = context.execute(
        "classify",
        &json!({"action":"preview","selector":{"within":selected}}),
    )?;
    assert_eq!(preview["records"], 2);
    Ok(())
}

#[test]
fn read_context_uses_original_order_after_extending_both_sides_of_an_index() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let original = root.join("context.jsonl");
    fs::write(
        &original,
        concat!(
            "{\"timestamp\":\"2026-12-05T00:00:00Z\",\"event\":\"first\"}\n",
            "{\"timestamp\":\"2026-12-03T00:00:00Z\",\"event\":\"previous\"}\n",
            "{\"timestamp\":\"2026-12-01T00:00:00Z\",\"event\":\"center\",\"band\":\"middle\"}\n",
            "{\"timestamp\":\"2026-12-06T00:00:00Z\",\"event\":\"next\",\"band\":\"middle\"}\n",
            "{\"timestamp\":\"2026-12-02T00:00:00Z\",\"event\":\"later\"}\n",
            "{\"timestamp\":\"2026-12-04T00:00:00Z\",\"event\":\"last\"}\n",
        ),
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    inventory::refresh(&conn, &[original], &ImportOptions::default(), &cancelled)?;
    let state = State::open(&root.join("case.sqlite"))?;
    let files = CaseFiles::new(root, None)?;
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    let middle = context.execute(
        "index_source",
        &json!({"id":1,"options":{"contains":"middle"}}),
    )?;
    assert_eq!(middle["records"], 2);
    assert_eq!(middle["filtered"], 4);
    let read = json!({"id":"E1","context":2});
    let partial = context.execute("read", &read)?;
    assert_eq!(partial["record_id"], 1);
    assert_eq!(partial["start_line"], 3);
    assert_eq!(partial["neighbors"].as_array().unwrap().len(), 1);
    assert_eq!(partial["neighbors"][0]["record_id"], 2);
    let scope = json!({"records":"indexed_only","order":"source_byte_offset"});
    assert_eq!(partial["neighbor_scope"], scope);

    let widened = context.execute("index_source", &json!({"id":1,"options":{}}))?;
    assert_eq!(widened["source_id"], middle["source_id"]);
    assert_eq!(widened["extended_sources"], 1);
    assert_eq!(widened["records"], 4);

    let raw = context.execute("read", &read)?;
    let projected = context.execute("read", &json!({"id":"E1","context":2,"fields":["event"]}))?;
    assert_eq!(raw["raw_message"], partial["raw_message"]);
    for result in [&raw, &projected] {
        assert_eq!(result["record_id"], 1);
        assert_eq!(result["neighbor_scope"], scope);
        let neighbors = result["neighbors"].as_array().unwrap();
        let positions: Vec<_> = neighbors
            .iter()
            .map(|neighbor| (&neighbor["record_id"], &neighbor["start_line"]))
            .collect();
        assert_eq!(json!(positions), json!([[3, 1], [4, 2], [2, 4], [5, 5]]));
    }
    assert_eq!(projected["neighbors"][0]["parsed_fields"]["event"], "first");
    for input in [
        json!({"ids":["E2","E1"],"context":1}),
        json!({"ids":["E2","E1"],"context":1,"fields":["event"]}),
    ] {
        let batch = context.execute("read", &input)?;
        let items = batch["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        for (item, center, left, right) in [(&items[0], 2, 1, 5), (&items[1], 1, 4, 2)] {
            assert_eq!(item["record_id"], center);
            assert_eq!(item["neighbor_scope"], scope);
            assert_eq!(item["neighbors"][0]["record_id"], left);
            assert_eq!(item["neighbors"][1]["record_id"], right);
            assert_eq!(
                item["neighbors"][0]["original_status"],
                raw["original_status"]
            );
        }
    }
    let many = context.execute("read", &json!({"ids":[1,2,3,4],"context":4}))?;
    for item in many["items"].as_array().unwrap() {
        let neighbors = item["neighbors"].as_array().unwrap();
        assert_eq!(neighbors.len(), if item["start_line"] == 1 { 4 } else { 5 });
        assert!(neighbors.iter().all(|n| n.get("neighbors").is_none()));
    }
    let too_many = context
        .execute("read", &json!({"ids":[1,2,3,4,5,1,2],"context":4}))
        .unwrap_err();
    assert!(too_many.to_string().contains("reduce context"));
    assert_eq!(projected["neighbors"][3]["parsed_fields"]["event"], "later");
    Ok(())
}

#[test]
fn nested_path_selector_is_shared_by_tools_and_kept_in_durable_captures() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let source = fixture.path().join("nested.jsonl");
    fs::write(
        &source,
        concat!(
            "{\"event\":{\"id\":9007199254740993,\"action\":\"open\"}}\n",
            "{\"event\":{\"id\":9007199254740992,\"action\":\"open\"}}\n",
            "{\"event\":{\"id\":\"9007199254740993\",\"action\":\"open\"}}\n",
            "{\"event\":{\"id\":9007199254740993,\"action\":\"close\"}}\n",
        ),
    )?;
    let conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    let cancelled = AtomicBool::new(false);
    inventory::refresh(&conn, &[source], &ImportOptions::default(), &cancelled)?;
    let state = State::open(&fixture.path().join("case.sqlite"))?;
    let files = CaseFiles::new(fixture.path(), None)?;
    let session = "fixture";
    let mut context = Context {
        conn: &conn,
        state: &state,
        session,
        cancelled: &cancelled,
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &files,
        case_id: "fixture",
    };
    context.execute("index_source", &json!({"id":1}))?;
    let predicate = json!({"op":"field","path":"/event/id","value_json":"9007199254740993"});
    let filtered = json!({"source":1,"where":predicate});
    let query = context.execute(
        "query",
        &json!({"source":1,"where":predicate,"save":true,"fields":["/event/action"]}),
    )?;
    assert_eq!(query["items"].as_array().unwrap().len(), 2);
    assert_eq!(query["items"][0]["id"], 1);
    assert_eq!(query["items"][1]["id"], 4);
    let count = context.execute("count", &filtered)?;
    assert_eq!(count["records"], 2);
    let group = context.execute(
        "group",
        &json!({"source":1,"where":predicate,"paths":["/event/action"]}),
    )?;
    assert_eq!(group["items"].as_array().unwrap().len(), 2);
    assert_eq!(group["items"][0]["count"], 1);
    let mut within = group["bucket_scope"].clone();
    assert_eq!(within["canonical_where"]["path"], "/event/id");
    within["key_sha256"] = group["items"][0]["key_sha256"].clone();
    assert_eq!(
        context.execute("count", &json!({"within":within,"save":false}))?["records"],
        1
    );
    let preview = context.execute("classify", &json!({"action":"preview","selector":filtered}))?;
    assert_eq!(preview["required_evidence_ids"], json!([1, 4]));
    let decision = context.execute("classify", &json!({"action":"set","selector":filtered,"status":"benign",
        "reason":"The selected fixture events were expected.","evidence":preview["required_evidence_ids"],"review":preview["review"]}))?;
    assert_eq!(decision["records"], 2);
    for (tool, measured, count) in [
        ("query", &query, 2),
        ("count", &count, 2),
        ("group", &group, 2),
    ] {
        let saved = context.execute("case_state", &json!({"query_id":measured["query_id"]}))?;
        assert_eq!(saved["saved_query"]["result_count"], count);
        let mut replay = saved["saved_query"]["selector"].clone();
        assert_eq!(replay["where"], predicate);
        replay["save"] = json!(false);
        let replayed = context.execute(tool, &replay)?;
        assert_eq!(
            replayed.get("items").or_else(|| replayed.get("records")),
            measured.get("items").or_else(|| measured.get("records"))
        );
    }
    Ok(())
}

#[test]
fn bucket_replay_preserves_filters_and_rejects_conflicting_scope() -> Result<()> {
    let scope = json!({
        "text": "sample", "source": 3,
        "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z",
    });
    let digest = "b".repeat(64);
    let within =
        json!({"key_sha256":digest,"scope":scope,"grouping":{"mode":"field","field":"user"}});
    let request: QueryArgs = serde_json::from_value(json!({
        "within":within, "after_id": 7,
    }))?;
    assert_eq!(request.after_id, Some(7));
    let search = request.selector()?;
    assert_eq!(search.text.as_deref(), Some("sample"));
    assert_eq!(search.source, Some(3));
    assert_eq!(search.from.as_deref(), Some("2026-10-01T00:00:00Z"));
    assert_eq!(search.to.as_deref(), Some("2026-10-02T00:00:00Z"));
    let group = search.group.context("Group key was not preserved")?;
    assert_eq!(group.key_sha256, digest);
    assert!(matches!(group.mode, GroupMode::Field { field } if field == "user"));

    let regroup: GroupArgs = serde_json::from_value(json!({
        "within": within, "source": 3, "field": "outcome"
    }))?;
    let (search, mode) = regroup.selector()?;
    assert_eq!(search.source, Some(3));
    assert_eq!(search.group.unwrap().key_sha256, digest);
    assert!(matches!(mode, GroupMode::Field { field } if field == "outcome"));

    for args in [
        json!({"within":within,"source":4}),
        json!({"within":within,"text":"different"}),
        json!({"within":within,"from":"2026-10-01T01:00:00Z"}),
    ] {
        let regroup: GroupArgs = serde_json::from_value(args.clone())?;
        assert!(regroup.selector().is_err());
        let request: QueryArgs = serde_json::from_value(args)?;
        assert!(request.selector().is_err());
    }
    Ok(())
}

#[test]
fn saved_groups_keep_the_source_local_range_and_missing_count() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    let source = root.join("events.csv");
    fs::write(
        &source,
        "timestamp,phase\n2026-04-12T09:42:00,open\n2026-04-12T09:13:00,open\nunknown,open\n",
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &ImportOptions::default())?;
    let mut context = Context {
        conn: &conn,
        state: &State::open(&root.join("case.sqlite"))?,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(root, None)?,
        case_id: "fixture",
    };
    // Field captures resolve labels and pattern captures retain just the ranked rows.
    for args in [
        json!({"source":1,"field":"phase"}),
        json!({"pattern":"open"}),
    ] {
        let live = context.execute("group", &args)?;
        let saved = context.execute("case_state", &json!({"query_id":live["query_id"]}))?;
        let measurement = &saved["saved_query"]["measurement"];
        for row in [&live["items"][0], &measurement["items"][0]] {
            assert_eq!(row["count"], 3);
            assert_eq!(row["time_basis"], "source_local");
            assert_eq!(row["source_id"], 1);
            assert_eq!(row["undated_records"], 1);
            assert_eq!(row["first_seen"], "2026-04-12T09:13:00.000000");
            assert_eq!(row["last_seen"], "2026-04-12T09:42:00.000000");
        }
    }
    Ok(())
}

#[test]
fn claim_review_blocks_only_direct_contradictions_and_resamples_on_publication() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("case");
    fs::create_dir(&root)?;
    let input = fixture.path().join("observations.jsonl");
    fs::write(
        &input,
        concat!(
            "{\"timestamp\":\"2025-02-01T01:00:00Z\",\"user\":\"alice\",\"status\":\"denied\"}\n",
            "{\"timestamp\":\"2025-02-01T02:00:00Z\",\"event\":\"collector_offline\"}\n"
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&input),
        &ImportOptions::default(),
    )?;
    let state = State::open(&root.join("case.sqlite"))?;
    let mut context = Context {
        conn: &conn,
        state: &state,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(&root, None)?,
        case_id: "fixture",
    };
    let count = context.execute("count", &json!({"source":1,"text":"exported"}))?;
    assert_eq!(count["records"], 0);
    let path = "review.md";
    let draft = "# Review\n\n{{lia:zero Q1}}\n\nuser=bob [E1].\n";
    let file = context.execute("work_write", &json!({"path":path,"content":draft}))?;
    let args = json!({"path":path,"checks":[{"evidence_id":1,"field":"status","equals":"denied"}]});
    let page = context.execute("report_review", &args)?;
    assert_eq!(page["review_state"], "claims_pending", "{page}");
    assert_eq!(page["next_args"]["start_line"], 5);
    assert_eq!(page["claim_review"]["summary"]["supported"], 1, "{page}");
    let publish = json!({"path":path,"title":"Review"});
    assert!(context.execute("finalize_report", &publish).is_err());
    let changed = draft.replace("user=bob", "user=alice");
    let file = context.execute(
        "work_write",
        &json!({"path":path,"content":changed,"expected_sha256":file["sha256"]}),
    )?;
    let page = context.execute("report_review", &args)?;
    assert_eq!(page["claim_review"]["summary"]["supported"], 2, "{page}");
    let extended = format!("{changed}\nCollection interrupted [E2].\n\n[E1] before [E2].\n");
    context.execute(
        "work_write",
        &json!({"path":path,"content":extended,"expected_sha256":file["sha256"]}),
    )?;
    let page = context.execute("report_review", &args)?;
    assert_eq!(page["publishable"], true, "{page}");
    assert_eq!(page["claim_review"]["summary"]["supported"], 2, "{page}");
    assert_eq!(page["claim_review"]["summary"]["unresolved"], 1, "{page}");
    assert!(
        page["claim_review"]["issues"][0]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("collection gap")
    );
    fs::remove_file(&input)?;
    let receipt = context.execute("finalize_report", &publish)?;
    let details: Value =
        serde_json::from_slice(&fs::read(root.join("reports/review.evidence.json"))?)?;
    let ledger = &details["claim_ledger"];
    assert_eq!(ledger["summary"], receipt["verification_scope"]["claims"]);
    assert_eq!(ledger["summary"]["supported"], 0, "{ledger}");
    assert_eq!(ledger["summary"]["unresolved"], 3, "{ledger}");
    assert_eq!(
        ledger["claims"][0]["checks"][0]["inventory_complete"],
        false
    );
    let saved = state.report_by_id(receipt["id"].as_i64().unwrap())?;
    let recovered = report::report_evidence(&state, saved["markdown"].as_str().unwrap())?.unwrap();
    assert_eq!(recovered["claim_ledger"], *ledger);
    Ok(())
}

#[test]
fn bound_fields_require_verified_literals_and_survive_only_as_data() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let input = fixture.path().join("events.jsonl");
    fs::write(
        &input,
        concat!(
            r#"{"timestamp":"2025-01-01T00:00:00.0000001Z","id":"002","raw":{"x":"[E8] | `\n[E7]"},"list":[]}"#,
            "\n"
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(
        &mut conn,
        std::slice::from_ref(&input),
        &ImportOptions::default(),
    )?;
    let state = State::open(&fixture.path().join("state.db"))?;
    let render = |text: &str| {
        report_measurement::render_case(&conn, &state, text).map(|r| r.markdown.into_owned())
    };
    let insert = "{{lia:fields E1 /id /timestamp /raw/x}}";
    let bound = report_measurement::render_case(&conn, &state, insert)?;
    assert_eq!(
        bound.original_fields[0],
        json!({"record_id":1,"pointer":"/id","value":"002"})
    );
    let report = render(insert)?;
    assert!(report.contains("\"002\"") && report.contains(".0000001Z") && report.contains("[E8]"));
    assert_eq!(report.lines().count(), 1);
    assert_eq!(
        Citations::scan(&report).review_occurrences(&report).count(),
        1
    );
    assert_eq!(render(&format!("`{insert}`"))?, format!("`{insert}`"));
    for invalid in [
        "{{lia:fields E1 /none}}",
        "{{lia:fields E1 /list}}",
        "{{lia:fields E1 id}}",
        "{{lia:fields E1}}",
    ] {
        assert!(render(invalid).is_err());
    }
    fs::write(input, "{}\n")?;
    assert!(render(insert).is_err());
    Ok(())
}
