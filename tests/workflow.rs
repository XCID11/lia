use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn invoke(case: &Path, args: &[&str]) -> Result<Value> {
    let out = Command::new(env!("CARGO_BIN_EXE_lia"))
        .arg("--workspace")
        .arg(case)
        .args(args)
        .output()?;
    ensure!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn status_filters_handle_fragmented_membership_and_live_bucket_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let log = dir.path().join("events.jsonl");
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
    fs::write(&log, records)?;
    invoke(&case, &["import", log.to_str().context("log path")?])?;
    let routine = r#"{"op":"field","field":"action","value":"routine"}"#;
    let decided = invoke(
        &case,
        &[
            "classify",
            "set",
            "benign",
            "--evidence",
            "2",
            "--reason",
            "Known routine fixture",
            "--where",
            routine,
        ],
    )?;
    assert_eq!(decided["records"], 50);

    // Fifty disjoint runs exercise the staging path on ordinary read-only CLI connections.
    let remaining = invoke(
        &case,
        &["query", "--classification", "unreviewed", "--limit", "100"],
    )?;
    let ids = remaining["items"]
        .as_array()
        .context("matches")?
        .iter()
        .map(|item| item["id"].as_i64().context("record ID"))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(ids, (1..=100).step_by(2).collect::<Vec<_>>());
    let groups = invoke(
        &case,
        &[
            "group",
            "--field",
            "action",
            "--classification",
            "unreviewed,undetermined",
        ],
    )?;
    assert_eq!(groups["items"][0]["count"], 50);
    assert_eq!(groups["items"].as_array().context("buckets")?.len(), 1);
    let mut bucket = groups["bucket_scope"].clone();
    bucket["key_sha256"] = groups["items"][0]["key_sha256"].clone();

    let exception = invoke(
        &case,
        &[
            "classify",
            "set",
            "suspicious",
            "--id",
            "1",
            "--evidence",
            "1",
            "--reason",
            "Inspect one exception",
            "--classification",
            "unreviewed",
        ],
    )?;
    let narrowed = invoke(
        &case,
        &["query", "--within", &bucket.to_string(), "--limit", "100"],
    )?;
    assert_eq!(
        narrowed["items"]
            .as_array()
            .context("remaining bucket")?
            .len(),
        49
    );
    assert_eq!(narrowed["items"][0]["id"], 3);
    invoke(&case, &["classify", "undo", &exception["id"].to_string()])?;
    let recovered = invoke(&case, &["query", "--within", &bucket.to_string()])?;
    assert_eq!(recovered["items"][0]["id"], 1);

    let source = invoke(&case, &["sources", "--source", "1"])?;
    assert_eq!(source["indexed_records"], 100);
    assert_eq!(source["all_records_selected"], true);
    invoke(&case, &["source", "archive", "1"])?;
    let historical = invoke(&case, &["query", "--id", "2", "--classification", "benign"])?;
    assert_eq!(historical["items"][0]["id"], 2);
    let current = invoke(&case, &["query", "--classification", "benign"])?;
    assert_eq!(current["items"], serde_json::json!([]));
    Ok(())
}

#[test]
fn cli_regroups_a_typed_tuple_by_utc_hour_and_filters_its_members() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let source = dir.path().join("events.jsonl");
    fs::write(
        &source,
        concat!(
            "{\"timestamp\":\"2026-10-01T10:15:00+02:00\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"failed\"}\n",
            "{\"timestamp\":\"2026-10-01T08:30:00Z\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"expected\"}\n",
            "{\"timestamp\":\"2026-10-01T09:00:00Z\",\"user\":\"alex\",\"host\":\"east\",\"action\":\"failed\"}\n",
            "{\"timestamp\":\"2026-10-01T08:45:00Z\",\"user\":\"alex\",\"host\":\"west\",\"action\":\"failed\"}\n",
        ),
    )?;
    invoke(&case, &["import", source.to_str().context("source path")?])?;
    let tuples = invoke(&case, &["group", "--fields", "user,host"])?;
    assert_eq!(tuples["items"][0]["count"], 3);
    let mut tuple = tuples["bucket_scope"].clone();
    tuple["key_sha256"] = tuples["items"][0]["key_sha256"].clone();

    let hours = invoke(
        &case,
        &[
            "group",
            "--within",
            &tuple.to_string(),
            "--interval",
            "hour",
        ],
    )?;
    assert_eq!(hours["items"][0]["count"], 2);
    let mut hour = hours["bucket_scope"].clone();
    hour["key_sha256"] = hours["items"][0]["key_sha256"].clone();

    let exceptions = invoke(
        &case,
        &[
            "query",
            "--within",
            &hour.to_string(),
            "--where",
            r#"{"op":"not","term":{"op":"field","field":"action","value":"expected"}}"#,
        ],
    )?;
    assert_eq!(
        exceptions["items"].as_array().context("query items")?.len(),
        1
    );
    assert_eq!(exceptions["items"][0]["id"], 1);
    Ok(())
}

#[test]
fn offline_workspace_preserves_evidence_across_decisions_and_source_changes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let source = dir.path().join("events.jsonl");
    let source_arg = source.to_str().context("UTF-8 test path")?;
    let original = concat!(
        "{\"timestamp\":\"2026-10-01T10:00:00+02:00\",\"user\":\"bob\",\"message\":\"login failed\"}\n",
        "{\"timestamp\":\"2026-10-01T07:00:00Z\",\"user\":\"alice\",\"message\":\"login accepted\"}\n",
    );
    fs::write(&source, original)?;
    assert_eq!(invoke(&case, &["import", source_arg])?["records"], 2);
    invoke(&case, &["materialize", "1", "--day", "2026-10-01"])?;
    assert_eq!(
        invoke(&case, &["import", source_arg])?["skipped_sources"],
        1
    );
    let timeline = invoke(&case, &["query", "--timeline"])?;
    assert_eq!(timeline["items"][0]["id"], 2);
    assert_eq!(
        timeline["items"][1]["timestamp"],
        "2026-10-01T08:00:00.000000Z"
    );
    assert_eq!(timeline["items"][1]["parsed_fields"]["user"], "bob");
    let evidence_list = invoke(&case, &["read", "2", "1"])?;
    assert_eq!(evidence_list["items"][0]["record_id"], 2);
    assert_eq!(evidence_list["items"][1]["record_id"], 1);
    assert_eq!(evidence_list["items"][1]["original_status"], "verified");

    let groups = invoke(&case, &["group", "--field", "user"])?;
    assert_eq!(groups["items"][0]["key"], "bob");
    let digest = groups["items"][0]["key_sha256"]
        .as_str()
        .context("group digest")?;
    let classified = invoke(
        &case,
        &[
            "classify",
            "set",
            "suspicious",
            "--group",
            digest,
            "--field",
            "user",
            "--reason",
            "Needs review",
            "--evidence",
            "1",
        ],
    )?;
    assert_eq!(classified["records"], 1);
    assert_eq!(invoke(&case, &["coverage"])?["suspicious"], 1);

    fs::write(
        &source,
        format!("{original}{{\"message\":\"new event\",\"user\":\"bob\"}}\n"),
    )?;
    let evidence = invoke(&case, &["read", "1", "--context", "1"])?;
    assert_eq!(evidence["neighbors"][0]["id"], 2);
    if cfg!(unix) {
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
    let appended = invoke(&case, &["import", source_arg])?;
    assert_eq!(appended["records"], 1);
    assert_eq!(appended["appended_sources"], 1);
    let updated = invoke(&case, &["read", "1"])?;
    assert_eq!(updated["original_status"], "verified");
    assert_ne!(updated["sha256"], updated["indexed_sha256"]);
    let coverage = invoke(&case, &["coverage"])?;
    assert_eq!(coverage["suspicious"], 1);
    assert_eq!(coverage["unreviewed"], 2);
    invoke(&case, &["classify", "undo", "1"])?;
    assert_eq!(invoke(&case, &["coverage"])?["reviewed"], 0);
    assert!(
        invoke(&case, &["state"])?["activity"]
            .as_array()
            .unwrap()
            .len()
            >= 8
    );
    Ok(())
}

#[test]
fn references_resolve_originals_and_materialize_without_moving_evidence_ids() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let source = dir.path().join("events.jsonl");
    let unavailable = dir.path().join("temporarily-removed.jsonl");
    let source_arg = source.to_str().context("UTF-8 test source")?;
    let original = concat!(
        "{\"timestamp\":\"2026-10-01T10:00:00Z\",\"user\":\"bob\",\"message\":\"login failed\"}\n",
        "{\"timestamp\":\"2026-10-02T00:00:00Z\",\"user\":\"alice\",\"message\":\"login accepted\"}\n",
    );
    fs::write(&source, original)?;
    assert_eq!(
        invoke(&case, &["import", source_arg, "--group-index"])?["records"],
        2
    );
    assert_eq!(
        invoke(&case, &["sources"])?["items"][0]["materialized"],
        false
    );
    let page = invoke(&case, &["query", "--text", "login failed"])?;
    assert_eq!(page["items"][0]["parsed_fields"]["user"], "bob");
    assert_eq!(page["items"][0]["id"], 1);
    assert_eq!(invoke(&case, &["read", "1"])?["payload_available"], true);
    let digest = invoke(&case, &["group"])?["items"][0]["key_sha256"]
        .as_str()
        .context("normalized group digest")?
        .to_owned();
    let exact = invoke(&case, &["group", "--exact"])?;
    assert_eq!(exact["items"].as_array().context("group items")?.len(), 2);
    invoke(
        &case,
        &[
            "classify",
            "set",
            "suspicious",
            "--text",
            "login failed",
            "--from",
            "2026-10-01T00:00:00Z",
            "--to",
            "2026-10-02T00:00:00Z",
            "--reason",
            "Needs review",
            "--evidence",
            "1",
        ],
    )?;
    assert_eq!(invoke(&case, &["coverage"])?["suspicious"], 1);

    fs::rename(&source, &unavailable)?;
    let evidence = invoke(&case, &["read", "1"])?;
    assert_eq!(evidence["original_status"], "missing");
    assert_eq!(evidence["payload_available"], false);
    let metadata = invoke(&case, &["query", "--id", "1"])?;
    assert!(metadata["items"][0]["raw"].is_null());
    assert_eq!(metadata["items"][0]["id"], 1);
    assert_eq!(invoke(&case, &["group"])?["items"][0]["key_sha256"], digest);
    let coverage = invoke(&case, &["coverage"])?;
    assert_eq!(coverage["available"], true);
    assert_eq!(coverage["suspicious"], 1);
    let unavailable_search = invoke(&case, &["query", "--text", "login failed"])?;
    assert_eq!(unavailable_search["items"], serde_json::json!([]));
    assert_eq!(unavailable_search["complete"], false);
    assert_eq!(unavailable_search["omitted"]["unavailable_records"], 2);

    fs::rename(&unavailable, &source)?;
    invoke(&case, &["materialize", "1", "--day", "2026-10-01"])?;
    let sources = invoke(&case, &["sources"])?;
    assert_eq!(sources["items"][0]["materialized"], false);
    assert_eq!(sources["items"][0]["cached_records"], 1);
    fs::remove_file(&source)?;
    let page = invoke(&case, &["query", "--id", "1", "--text", "login failed"])?;
    assert_eq!(invoke(&case, &["read", "2"])?["payload_available"], false);
    assert_eq!(page["items"][0]["id"], 1);
    assert_eq!(page["items"][0]["parsed_fields"]["user"], "bob");
    assert_eq!(invoke(&case, &["coverage"])?["suspicious"], 1);
    assert_eq!(invoke(&case, &["read", "1"])?["payload_available"], true);
    invoke(&case, &["materialize", "1", "--day", "2026-10-01"])?;
    let snapshot = invoke(&case, &["sources"])?;
    assert_eq!(snapshot["items"][0]["records"], 2);
    assert_eq!(snapshot["items"][0]["batch_id"], 1);
    Ok(())
}

#[test]
fn repeated_scope_imports_preserve_records_and_accept_compound_cli_filters() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let path = dir.path().join("events.jsonl");
    let input = path.to_str().context("UTF-8 source path")?;
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2026-12-01T01:00:00Z\",\"action\":\"login_failed\",\"user\":\"alice\"}\n",
            "{\"timestamp\":\"2026-12-02T01:00:00Z\",\"action\":\"login_failed\",\"user\":\"bob\"}\n",
            "{\"timestamp\":\"2026-12-03T01:00:00Z\",\"action\":\"login_accepted\",\"user\":\"alice\"}\n",
        ),
    )?;
    invoke(&case, &["import", input, "--until", "2026-12-03T00:00:00Z"])?;
    let extended = invoke(&case, &["import", input, "--since", "2026-12-02T00:00:00Z"])?;
    assert_eq!(extended["extended_sources"], 1);
    assert_eq!(extended["overlapping_records"], 1);
    assert_eq!(extended["records"], 1);
    let predicate = r#"{"op":"and","terms":[{"op":"regex","pattern":"login_(failed|accepted)"},{"op":"field","field":"action","value":"login_failed"},{"op":"not","term":{"op":"field","field":"user","value":"bob"}}]}"#;
    let matches = invoke(&case, &["query", "--where", predicate])?;
    assert_eq!(matches["items"].as_array().context("matches")?.len(), 1);
    assert_eq!(matches["items"][0]["id"], 1);
    assert_eq!(matches["complete"], true);
    let replacement = invoke(
        &case,
        &[
            "import",
            input,
            "--since",
            "2026-12-03T00:00:00Z",
            "--replace-scope",
        ],
    )?;
    assert_eq!(replacement["scope_replacements"][0]["reason"], "explicit");
    assert_eq!(
        replacement["scope_replacements"][0]["previous_source_id"],
        1
    );
    assert_eq!(
        invoke(&case, &["query", "--where", predicate])?["items"],
        serde_json::json!([])
    );
    assert_eq!(
        invoke(&case, &["read", "1"])?["original_status"],
        "verified"
    );
    Ok(())
}

#[test]
fn offline_scan_indexes_selected_inputs_after_a_known_input_disappears() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let absent = dir.path().join("previous.log");
    let available = dir.path().join("recent.log");
    fs::write(&absent, "previous record\n")?;
    fs::write(&available, "routine\nunique match\n")?;
    let absent_path = absent.to_str().context("UTF-8 source path")?;
    let available_path = available.to_str().context("UTF-8 source path")?;
    invoke(&case, &["scan", absent_path])?;
    fs::remove_file(&absent)?;

    let scan = invoke(
        &case,
        &[
            "scan",
            absent_path,
            available_path,
            "--index",
            "--contains",
            "unique",
        ],
    )?;
    assert_eq!(scan["status"], "completed");
    assert_eq!(
        scan["discovered"]["skipped_inputs"][0]["reason"],
        "known_missing_input"
    );
    assert_eq!(scan["skipped_before_index"][0], absent_path);
    assert_eq!(scan["imported"]["records"], 1);
    assert_eq!(
        invoke(&case, &["read", "1"])?["raw_message"],
        "unique match"
    );
    Ok(())
}

#[test]
fn offline_scan_retains_committed_files_after_a_failure_and_resumes_without_duplication()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let logs = dir.path().join("logs");
    fs::create_dir(&logs)?;
    fs::write(logs.join("a.log"), "first operation\n")?;
    let malformed = logs.join("b.json");
    fs::write(&malformed, "[{\"message\":\"incomplete document\"}")?;
    fs::write(logs.join("c.log"), "third operation\n")?;
    let input = logs.to_str().context("UTF-8 source path")?;
    let out = Command::new(env!("CARGO_BIN_EXE_lia"))
        .arg("--workspace")
        .arg(&case)
        .args(["scan", input, "--index"])
        .output()?;
    assert!(!out.status.success());
    let partial: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(partial["status"], "partial");
    assert_eq!(partial["imported"]["committed_batches"], 2);
    assert_eq!(partial["imported"]["completed_files"], 2);
    assert_eq!(partial["imported"]["failed_files"], 1);
    assert_eq!(
        partial["imported"]["failures"][0]["path"],
        malformed.to_str().unwrap()
    );
    assert_eq!(
        invoke(&case, &["read", "1"])?["raw_message"],
        "first operation"
    );
    assert_eq!(
        invoke(&case, &["read", "2"])?["raw_message"],
        "third operation"
    );

    fs::write(&malformed, "[{\"message\":\"repaired document\"}]\n")?;
    let resumed = invoke(&case, &["scan", input, "--index"])?;
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["imported"]["committed_batches"], 1);
    assert_eq!(resumed["imported"]["skipped_sources"], 2);
    if cfg!(unix) {
        assert_eq!(resumed["imported"]["unchanged_fingerprint_skips"], 2);
    }
    assert_eq!(resumed["overview"]["records"], 3);
    assert_eq!(
        invoke(&case, &["read", "1"])?["raw_message"],
        "first operation"
    );
    assert_eq!(
        invoke(&case, &["read", "2"])?["raw_message"],
        "third operation"
    );
    Ok(())
}

#[test]
fn inventory_only_indexes_explicit_sources_and_replacement_keeps_scoped_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let source_dir = dir.path().join("logs");
    fs::create_dir(&source_dir)?;
    let source = source_dir.join("focus.log");
    let small = source_dir.join("small.log");
    fs::write(
        &source,
        "2026-10-01T01:00:00Z check focus\n2026-10-01T01:00:01Z followup\n",
    )?;
    fs::write(&small, "routine event\n")?;
    let scan = invoke(
        &case,
        &["scan", source_dir.to_str().context("UTF-8 log directory")?],
    )?;
    assert_eq!(scan["inventory"]["present"], 2);
    assert_eq!(scan["overview"]["records"], 0);
    assert_eq!(
        invoke(&case, &["inventory"])?["items"][1]["sha256"],
        Value::Null
    );
    let inspected = invoke(&case, &["inspect-source", "2"])?;
    assert_eq!(inspected["complete"], true);
    assert_eq!(inspected["text"], "routine event\n");
    assert_eq!(inspected["sha256"].as_str().map(str::len), Some(64));
    assert_eq!(
        invoke(&case, &["sources"])?["items"]
            .as_array()
            .context("sources")?
            .len(),
        0
    );

    let indexed = invoke(&case, &["index-source", "1"])?;
    assert_eq!(indexed["records"], 2);
    assert_eq!(indexed["source_id"], 1);
    invoke(
        &case,
        &[
            "finding",
            "fact",
            "Checked original revision",
            "--evidence",
            "1",
        ],
    )?;
    fs::write(&source, "2026-10-01T01:00:00Z check focus\n")?;
    let replacement = invoke(&case, &["index-source", "1"])?;
    assert_eq!(replacement["replaced_sources"], 1);
    assert_eq!(replacement["records"], 1);
    assert_eq!(replacement["source_id"], 2);
    let page = invoke(&case, &["query", "--text", "check"])?;
    assert_eq!(page["indexed_scope_complete"], true);
    assert_eq!(page["complete"], false);
    assert_eq!(page["unindexed_inventory_files"], 1);
    assert_eq!(page["items"].as_array().context("active matches")?.len(), 1);
    assert_eq!(page["items"][0]["source_id"], 2);
    assert_eq!(
        invoke(&case, &["findings", "--source", "1"])?["items"][0]["title"],
        "Checked original revision"
    );
    assert_eq!(
        invoke(&case, &["findings", "--source", "2"])?["items"]
            .as_array()
            .context("findings")?
            .len(),
        0
    );

    invoke(&case, &["source", "archive", "2"])?;
    assert_eq!(
        invoke(&case, &["query"])?["items"]
            .as_array()
            .context("unscoped records")?
            .len(),
        0
    );
    assert_eq!(
        invoke(&case, &["query", "--source", "2"])?["items"][0]["id"],
        3
    );
    invoke(&case, &["source", "restore", "2"])?;
    assert_eq!(invoke(&case, &["query"])?["items"][0]["id"], 3);
    Ok(())
}

#[test]
fn truncated_records_never_make_an_exact_bucket_or_a_complete_negative_search() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let source = dir.path().join("oversize.log");
    fs::write(
        &source,
        "common prefix aaa hidden-one\ncommon prefix aaa hidden-two\n",
    )?;
    let result = invoke(
        &case,
        &[
            "import",
            source.to_str().context("UTF-8 log path")?,
            "--max-record-bytes",
            "16",
        ],
    )?;
    assert_eq!(result["oversized_records"], 2);
    for filtered in [
        invoke(&case, &["query", "--text", "hidden-one"])?,
        invoke(&case, &["group", "--exact"])?,
    ] {
        assert_eq!(filtered["complete"], false);
        assert_eq!(filtered["omitted"]["truncated_candidates"], 2);
        assert_eq!(
            filtered["items"].as_array().context("result page")?.len(),
            0
        );
    }
    Ok(())
}

#[test]
fn search_distinguishes_missing_files_and_unresolved_dates_from_negative_results() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let logs = dir.path().join("logs");
    fs::create_dir(&logs)?;
    let available = logs.join("a.log");
    let missing = logs.join("b.log");
    fs::write(
        &available,
        "2026-10-01T04:00:00Z routine event\nerror with no timestamp\n",
    )?;
    fs::write(&missing, "2026-10-01T04:00:01Z other event\n")?;
    let logs = logs.to_str().context("UTF-8 log directory")?;
    invoke(&case, &["scan", logs])?;
    invoke(&case, &["index-source", "1"])?;
    fs::remove_file(&missing)?;
    invoke(&case, &["scan", logs])?;

    let result = invoke(&case, &["query", "--text", "routine"])?;
    assert_eq!(result["items"][0]["id"], 1);
    assert_eq!(result["inventory_scope"]["missing"], 1);
    assert_eq!(result["complete"], false);

    let result = invoke(
        &case,
        &[
            "query",
            "--source",
            "1",
            "--text",
            "error",
            "--from",
            "2026-10-01T00:00:00Z",
            "--to",
            "2026-10-02T00:00:00Z",
        ],
    )?;
    assert_eq!(result["items"], serde_json::json!([]));
    assert_eq!(result["complete"], false);
    Ok(())
}

#[test]
fn a_replaced_original_cannot_supply_text_under_an_old_record_id() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let replaced = dir.path().join("a.log");
    let available = dir.path().join("b.log");
    fs::write(&replaced, "2026-10-01T01:00:00Z original event\n")?;
    fs::write(&available, "2026-10-01T01:00:01Z modified event\n")?;
    invoke(
        &case,
        &[
            "import",
            replaced.to_str().context("UTF-8 log path")?,
            available.to_str().context("UTF-8 log path")?,
        ],
    )?;
    let modified = replaced.metadata()?.modified()?;
    fs::write(&replaced, "2026-11-01T01:00:00Z modified event\n")?;
    fs::OpenOptions::new()
        .write(true)
        .open(&replaced)?
        .set_times(fs::FileTimes::new().set_modified(modified))?;

    let page = invoke(&case, &["query", "--text", "modified event"])?;
    let matches = page["items"]
        .as_array()
        .context("matches in readable originals")?;
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["id"], 2);
    assert_eq!(page["complete"], false);
    assert_eq!(page["omitted"]["unavailable_records"], 1);
    let evidence = invoke(&case, &["read", "1"])?;
    assert_eq!(evidence["original_status"], "changed");
    Ok(())
}

#[cfg(unix)]
#[test]
fn evidence_verifies_a_growing_original_only_if_the_indexed_prefix_matches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let path = dir.path().join("events.log");
    let original = "original event\n";
    fs::write(&path, original)?;
    invoke(&case, &["import", path.to_str().context("UTF-8 log path")?])?;
    fs::write(&path, format!("{original}unindexed event\n"))?;

    let verified = invoke(&case, &["read", "1"])?;
    assert_eq!(verified["original_status"], "verified_prefix");
    assert_eq!(verified["raw_message"], "original event");
    assert_eq!(verified["verified_byte_size"], original.len());
    assert_eq!(verified["sha256"], verified["indexed_sha256"]);
    let query = invoke(&case, &["query", "--text", "unindexed event"])?;
    assert_eq!(query["items"], serde_json::json!([]));
    assert_eq!(query["complete"], false);

    fs::write(&path, "modified event\nunindexed event\n")?;
    let changed = invoke(&case, &["read", "1"])?;
    assert_eq!(changed["original_status"], "changed");
    assert_eq!(changed["payload_available"], false);
    Ok(())
}

#[test]
fn historical_context_reads_adjacent_records_from_the_same_verified_revision() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let path = dir.path().join("events.log");
    let source = path.to_str().context("UTF-8 log path")?;
    let mut text = (1..=41)
        .map(|id| format!("routine event {id}\n"))
        .collect::<String>();
    fs::write(&path, &text)?;
    invoke(&case, &["import", source])?;
    text.push_str("routine event 42\n");
    fs::write(&path, &text)?;
    invoke(&case, &["import", source])?;
    fs::write(&path, format!("{text}routine event 43\n"))?;
    invoke(&case, &["import", source])?;
    fs::write(&path, text)?;

    let evidence = invoke(&case, &["read", "23", "--context", "20"])?;
    assert_eq!(evidence["original_status"], "verified_indexed");
    let neighbors = evidence["neighbors"]
        .as_array()
        .context("context excerpt")?;
    assert_eq!(neighbors.len(), 40);
    assert_eq!(neighbors[0]["id"], 3);
    assert_eq!(neighbors[38]["raw"], "routine event 42");
    assert_eq!(neighbors[38]["sha256"], evidence["sha256"]);
    assert_eq!(neighbors[39]["id"], 43);
    assert_eq!(neighbors[39]["raw_available"], false);
    Ok(())
}

#[test]
fn record_continuations_follow_id_and_nanosecond_timeline_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let case = dir.path().join("case");
    let path = dir.path().join("events.log");
    fs::write(
        &path,
        concat!(
            "2026-11-01T06:00:00.000000900Z initially indexed, latest in time\n",
            "2026-11-01T06:00:00.000000100Z first event at earliest time\n",
            "2026-11-01T06:00:00.000000100Z second event at earliest time\n",
            "a record without a timestamp\n",
        ),
    )?;
    invoke(&case, &["import", path.to_str().context("UTF-8 log path")?])?;
    let first = invoke(&case, &["query", "--limit", "1"])?;
    assert_eq!(first["next_after_id"], 1);
    let rest = invoke(&case, &["query", "--after-id", "1", "--limit", "3"])?;
    assert_eq!(rest["items"][0]["id"], 2);
    assert_eq!(rest["items"][2]["id"], 4);
    assert!(rest["next_after_id"].is_null());

    let first = invoke(&case, &["query", "--timeline", "--limit", "1"])?;
    assert_eq!(first["next_after_id"], 2);
    let second = invoke(
        &case,
        &["query", "--timeline", "--after-id", "2", "--limit", "1"],
    )?;
    assert_eq!(second["next_after_id"], 3);
    let last = invoke(
        &case,
        &["query", "--timeline", "--after-id", "3", "--limit", "1"],
    )?;
    assert_eq!(last["items"][0]["id"], 1);
    assert!(last["next_after_id"].is_null());
    assert_eq!(last["omitted"]["unknown_timestamps"], 1);
    Ok(())
}
