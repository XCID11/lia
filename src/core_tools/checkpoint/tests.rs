use super::*;
use crate::{
    architecture::with_features, core_tools::GroupPager, ingest, report_receipt::Reviews,
    runtime::EvidencePager, state::State,
};
use duckdb::Connection;
use serde_json::json;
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
