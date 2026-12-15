use super::*;
use crate::{
    architecture::with_features,
    core_tools::{GroupPager, tools},
    ingest,
    report_receipt::Reviews,
    runtime::EvidencePager,
    state::State,
};
use duckdb::Connection;
use std::{fs, sync::atomic::AtomicBool};

fn fixture(run: impl FnOnce(&mut Context<'_>, &Path) -> Result<()>) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let case = temporary.path().join("case");
    fs::create_dir(&case)?;
    let source = temporary.path().join("observations.jsonl");
    fs::write(&source, "{\"status\":200}\n")?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, &[source], &Default::default())?;
    let mut ctx = Context {
        conn: &conn,
        state: &State::open(&case.join("investigation.sqlite"))?,
        session: "test",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(&case, None)?,
        case_id: "case",
    };
    run(&mut ctx, &case)
}

#[test]
fn features_are_independent_and_recovery_never_publishes() -> Result<()> {
    fixture(|ctx, root| {
        for flags in ["none", "partial", "state", "partial,state"] {
            with_features(flags, || -> Result<()> {
                let path = format!("drafts/{flags}.md");
                let args = json!({"answers_for":path});
                let result =
                    ctx.execute("work_write", &json!({"path":path,"content":"Seen [E1]."}))?;
                let partial = flags.contains("partial");
                let state = flags.contains("state");
                assert_eq!(root.join("partials").join(&path).exists(), partial);
                assert_eq!(
                    root.join("answers")
                        .join(&path)
                        .with_extension("json")
                        .exists(),
                    state
                );
                assert_eq!(result.get("draft_state").is_some(), state);
                let tool = tools()
                    .into_iter()
                    .find(|t| t.name == "case_state")
                    .unwrap();
                assert_eq!(
                    tool.parameters["properties"]["answers_for"].is_object(),
                    state
                );
                assert_eq!(ctx.execute("case_state", &args).is_ok(), state);
                assert!(
                    ctx.execute("finalize_report", &json!({"path":path,"title":"Draft"}))
                        .is_err()
                );
                assert!(!root.join("reports").join(&path).exists());
                assert_eq!(ctx.state.report_page(1, None)?["items"], json!([]));
                Ok(())
            })?;
        }
        Ok(())
    })
}

#[test]
fn partial_saved_before_review_tracks_current_issues_and_edits() -> Result<()> {
    with_features("partial", || {
        fixture(|ctx, root| {
            let path = "report.md";
            let partial = root.join("partials/report.md");
            let original = "Observed status 200 in [E1].\n";
            let saved = ctx.execute("work_write", &json!({"path":path,"content":original}))?;
            let snapshot = fs::read_to_string(&partial)?;
            assert!(snapshot.starts_with(PARTIAL) && snapshot.ends_with(original));
            assert!(snapshot.contains(saved["sha256"].as_str().unwrap()));
            let review = ctx.execute(
                "report_review",
                &json!({
                    "path":path,"checks":[{"evidence_id":1,"field":"status","equals":404}]
                }),
            )?;
            assert_eq!(review["publishable"], false);
            let snapshot = fs::read_to_string(&partial)?;
            assert!(
                snapshot.contains("checks_pending") && snapshot.contains("failed checks"),
                "{snapshot}"
            );
            let publish = json!({"path":path,"title":"Observation"});
            assert!(ctx.execute("finalize_report", &publish).is_err());
            let updated = "A revised observation [E1].";
            ctx.execute(
                "work_write",
                &json!({"path":path,"expected_sha256":saved["sha256"],"content":updated}),
            )?;
            let snapshot = fs::read_to_string(&partial)?;
            assert!(snapshot.ends_with(updated));
            assert!(!snapshot.contains("checks_pending") && !snapshot.contains(original));
            assert!(ctx.execute("finalize_report", &publish).is_err());
            assert!(!root.join("reports/report.md").exists());
            Ok(())
        })
    })
}

#[test]
fn recovery_preserves_exact_blocks_and_citations_across_draft_changes() -> Result<()> {
    with_features("state", || {
        fixture(|ctx, _| {
            let path = "report.md";
            let block = "~~~data\n{\"n\":123456789012345678901,\"q\":null,\"x\":\"[E2]\"}\n~~~";
            let draft = format!("Observation [E1] [F7].\n\n{block}");
            let saved = ctx.execute("work_write", &json!({"path":path,"content":draft}))?;
            let changed = ctx.execute(
                "work_write",
                &json!({"path":path,"expected_sha256":saved["sha256"],"content":"[false,3]"}),
            )?;
            let last = ctx.execute("work_write",&json!({"path":path,"expected_sha256":changed["sha256"],"content":"~~~json\n[broken]\n~~~"}))?;
            assert_eq!(
                last["draft_state"]["answer_blocks_changed_or_removed"],
                true
            );
            let args = &last["draft_state"]["read_with_lia_case_state"];
            let recovered = ctx.execute("case_state", args)?;
            let answers = &recovered["candidates"]["answers"];
            assert_eq!(answers[0]["items"], json!([block]));
            assert_eq!(answers[0]["draft_sha256"], saved["sha256"]);
            assert_eq!(answers[1]["items"], json!(["[false,3]"]));
            assert_eq!(answers[1]["draft_sha256"], changed["sha256"]);
            assert_eq!(recovered["current_draft_sha256"], last["sha256"]);
            assert_eq!(
                recovered["candidates"]["observations"][0]["items"][0]["citations"],
                json!(["E1", "F7"])
            );
            assert!(recovered.get("publishable").is_none());
            assert!(
                ctx.execute("case_state", &json!({"answers_for":path,"finding_id":1}))
                    .is_err()
            );
            assert!(
                ctx.execute("case_state", &json!({"answers_for":"../report.md"}))
                    .is_err()
            );
            ctx.case_id = "other";
            assert!(ctx.execute("case_state", args).is_err());
            Ok(())
        })
    })
}

#[test]
fn large_recovery_pages_are_utf8_and_revision_bound() -> Result<()> {
    with_features("state", || {
        fixture(|ctx, _| {
            let path = "large.md";
            let content = json!(["Δ".repeat(2600)]).to_string();
            let saved = ctx.execute("work_write", &json!({"path":path,"content":content}))?;
            let first = ctx.execute("case_state", &json!({"answers_for":path}))?;
            let next = &first["next_args"];
            let second = ctx.execute("case_state", next)?;
            let combined = first["candidates_json_fragment"]
                .as_str()
                .unwrap()
                .to_owned()
                + second["candidates_json_fragment"].as_str().unwrap();
            let candidates: Value = serde_json::from_str(&combined)?;
            assert_eq!(candidates["answers"][0]["items"][0], content);
            ctx.execute(
                "work_write",
                &json!({"path":path,"expected_sha256":saved["sha256"],"content":"{}"}),
            )?;
            assert!(ctx.execute("case_state", next).is_err());
            Ok(())
        })
    })
}

#[test]
fn launch_record_without_draft_is_separate_and_retires_after_publication() -> Result<()> {
    with_features("partial", || {
        fixture(|ctx, root| {
            let record = ctx.files.start_checkpoint(None, &|_, _| Ok(false))?;
            let marker = fs::read_dir(root.join("partials"))?.next().unwrap()?.path();
            assert!(
                marker
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with(".status.json")
            );
            assert_eq!(marker.extension().unwrap(), "json");
            let launch: Value = serde_json::from_slice(&fs::read(&marker)?)?;
            assert_eq!(launch["kind"], "investigation_start");
            assert!(
                launch["resume"]
                    .as_str()
                    .unwrap()
                    .contains("lia_case_state")
            );
            assert_eq!(ctx.state.report_page(1, None)?["items"], json!([]));
            ctx.execute(
                "work_write",
                &json!({"path":"result.md","content":"Observed status 200 in [E1]."}),
            )?;
            ctx.execute("report_review",&json!({"path":"result.md","checks":[{"evidence_id":1,"field":"status","equals":200}]}))?;
            let published = ctx.execute(
                "finalize_report",
                &json!({"path":"result.md","title":"Result"}),
            )?;
            record.published(published["id"].as_i64().unwrap())?;
            let done: Value = serde_json::from_slice(&fs::read(&marker)?)?;
            assert_eq!(done["published_report_id"], published["id"]);
            assert!(done.get("resume").is_none());
            assert!(fs::read_to_string(root.join("partials/result.md"))?.contains("Superseded"));
            assert!(!fs::read_to_string(root.join("reports/result.md"))?.contains(PARTIAL));
            Ok(())
        })
    })
}

#[test]
fn foreign_files_and_protected_outputs_are_never_overwritten() -> Result<()> {
    with_features("partial,state", || {
        fixture(|ctx, root| {
            for target in ["partials/draft.md", "answers/draft.json"] {
                let file = root.join(target);
                fs::create_dir(file.parent().unwrap())?;
                fs::write(&file, "existing user file")?;
            }
            let saved = ctx.execute(
                "work_write",
                &json!({"path":"draft.md","content":"Seen [E1]."}),
            )?;
            assert_eq!(saved["draft_state"]["saved"], false);
            for target in ["partials/draft.md", "answers/draft.json"] {
                assert_eq!(fs::read_to_string(root.join(target))?, "existing user file");
            }
            assert!(
                ctx.files
                    .checkpoint("other.md", CheckpointKind::Partial, true, &|_, _| Ok(true))
                    .is_err()
            );
            let marker = ctx.files.start_checkpoint(None, &|_, _| Ok(false))?;
            let name = fs::read_dir(root.join("partials"))?
                .flatten()
                .map(|f| f.path())
                .find(|p| p.extension().unwrap() == "json")
                .unwrap();
            fs::write(&name, "modified")?;
            assert!(marker.published(1).is_err());
            assert_eq!(fs::read_to_string(name)?, "modified");
            Ok(())
        })
    })
}
