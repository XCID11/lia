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
    assert_eq!(evidence["original_status"], "changed");
    assert_eq!(evidence["byte_offset"], 0);
    assert!(
        evidence["raw_message"]
            .as_str()
            .unwrap()
            .contains("login failed")
    );
    assert_eq!(invoke(&case, &["import", source_arg])?["records"], 3);
    let coverage = invoke(&case, &["coverage"])?;
    assert_eq!(coverage["suspicious"], 1);
    assert_eq!(coverage["unreviewed"], 4);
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
    assert_eq!(invoke(&case, &["import", source_arg])?["records"], 2);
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
    assert_eq!(invoke(&case, &["coverage"])?["available"], false);
    let failed = Command::new(env!("CARGO_BIN_EXE_lia"))
        .arg("-w")
        .arg(&case)
        .args(["query", "--text", "login failed"])
        .output()?;
    assert!(
        !failed.status.success(),
        "search should identify unavailable originals"
    );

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
