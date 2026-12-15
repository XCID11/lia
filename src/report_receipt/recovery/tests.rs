use super::*;
use crate::{
    architecture::with_features,
    case_files::CaseFiles,
    core_tools::{Context, GroupPager},
    ingest::{self, ImportOptions},
    runtime::EvidencePager,
};
use duckdb::Connection;
use std::{fs, path::Path, sync::atomic::AtomicBool};

fn review_fixture(
    text: &str,
    data: &str,
    test: impl FnOnce(&mut Context<'_>, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("case");
    fs::create_dir(&root)?;
    let plain = temp.path().join("notes.log");
    let structured = temp.path().join("records.jsonl");
    fs::write(&plain, text)?;
    fs::write(&structured, data)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    for (path, format) in [
        (&plain, ingest::LogFormat::Text),
        (&structured, ingest::LogFormat::Jsonl),
    ] {
        let options = ImportOptions {
            format: Some(format),
            ..ImportOptions::default()
        };
        ingest::import(&mut conn, std::slice::from_ref(path), &options)?;
    }
    let mut core = Context {
        conn: &conn,
        state: &State::open(&root.join("case.sqlite"))?,
        session: "test",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(&root, None)?,
        case_id: "test",
    };
    test(&mut core, &plain, &structured)
}

#[test]
fn live_quotes_are_opt_in_explicit_and_never_field_matches() -> Result<()> {
    review_fixture(
        "Start here. Review exceptions first.\n",
        "{\"status\":200}\n2020-01-01T12:00:00Z An exception applies.\n",
        |core, _, _| {
            let path = "note.md";
            let draft = "Start here. Review exceptions first. [E1]\n\nStatus 200 [E2].\n\nAn exception applies. [E3]";
            let args = json!({"path":path,"checks":[
                {"evidence_id":1,"field":"body","equals":"Start here."},
                {"evidence_id":2,"field":"status","equals":200},
                {"evidence_id":3,"field":"/message","equals":"An exception applies."}
            ]});
            let publish = json!({"path":path,"title":"Notes"});
            with_features("none", || -> Result<()> {
                let mut off = args.clone();
                off["path"] = json!("legacy.md");
                core.execute("work_write", &json!({"path":"legacy.md","content":draft}))?;
                let before = core.execute("report_review", &off)?;
                assert_eq!(before["unpassed_checks"], 2);
                assert_eq!(before["next_args"], json!({"path":"legacy.md"}));
                assert!(before["failed_checks"][0].get("failure_class").is_none());
                assert!(before["failed_checks"][0].get("original_quote").is_none());
                Ok(())
            })?;
            with_features("checks", || -> Result<()> {
                core.execute("work_write", &json!({"path":path,"content":draft}))?;
                let first = core.execute("report_review", &args)?;
                let failures = &first["failed_checks"];
                assert_eq!(failures[0]["failure_class"], "missing_field");
                assert_eq!(
                    failures[0]["original_quote"]["omitted_suffix"],
                    " Review exceptions first."
                );
                assert_eq!(failures[1]["failure_class"], "parse_failed");
                assert_eq!(
                    failures[1]["original_quote"]["omitted_prefix"],
                    "2020-01-01T12:00:00Z "
                );
                assert_eq!(first["publishable"], false);
                assert!(core.execute("finalize_report", &publish).is_err());
                let confirm = &first["next_args"];
                assert_eq!(confirm["resolve_checks"][0]["scope"], "original_quote_only");
                assert_eq!(confirm["resolve_checks"].as_array().unwrap().len(), 2);
                let saved = core.state.report_review_checks(path)?;
                for bad in ["scope", "field", "evidence_id", "reason"] {
                    let mut modified = confirm.clone();
                    modified["resolve_checks"][1]
                        .as_object_mut()
                        .unwrap()
                        .remove(bad);
                    assert!(core.execute("report_review", &modified).is_err());
                    assert_eq!(saved, core.state.report_review_checks(path)?);
                }
                let mut wrong_hash = confirm.clone();
                wrong_hash["expected_sha256"] = json!("stale");
                assert!(core.execute("report_review", &wrong_hash).is_err());
                let mut missing_token = confirm.clone();
                missing_token.as_object_mut().unwrap().remove("snapshot");
                assert!(core.execute("report_review", &missing_token).is_err());
                assert_eq!(saved, core.state.report_review_checks(path)?);
                let ready = core.execute("report_review", confirm)?;
                assert_eq!(ready["publishable"], true, "{ready}");
                assert_eq!(
                    ready["items"][0]["checks"][0]["status"],
                    "resolved_unverified"
                );
                assert_eq!(ready["verification_scope"]["matched_field_checks"], 1);
                assert_eq!(
                    ready["before_publish"]["quote_warning"]["check_ids"],
                    json!([1, 3])
                );
                assert_eq!(
                    ready["resolved_checks"][1]["observed_status"],
                    "parse_failed"
                );
                assert!(core.execute("report_review", confirm).is_err());
                assert!(
                    with_features("none", || core.execute("finalize_report", &publish)).is_err()
                );
                let receipt = core.execute("finalize_report", &publish)?;
                assert_eq!(
                    receipt["verification_scope"]["quote_warning"],
                    ready["before_publish"]["quote_warning"]
                );
                let saved = core
                    .state
                    .report_markdown(receipt["id"].as_i64().unwrap())?;
                let sidecar = crate::report::report_evidence(core.state, &saved)?.unwrap();
                let audit = &sidecar["mechanical_review"];
                assert_eq!(audit["current_passed_checks_at_publication"], 1);
                assert_eq!(audit["resolved_unverified_checks"], 2);
                assert_eq!(audit["checks"][0]["status"], "resolved_unverified");
                assert_eq!(
                    audit["checks"][0]["resolution"]["scope"],
                    "original_quote_only"
                );
                assert_eq!(
                    audit["checks"][2]["original_quote"]["record_byte_start"],
                    21
                );
                Ok(())
            })
        },
    )
}

#[test]
fn quote_batches_are_bounded_and_cannot_replace_field_review() -> Result<()> {
    with_features("checks", || {
        review_fixture("a\nb\nc\nd\ne\nf\n", "{\"ok\":true}\n", |core, _, _| {
            let path = "batch.md";
            core.execute(
                "work_write",
                &json!({"path":path,"content":"Notes [E1] [E2] [E3] [E4] [E5] [E6]."}),
            )?;
            let checks = ('a'..='f')
                .enumerate()
                .map(|(i, c)| json!({"field":"text","evidence_id":i+1,"equals":c}))
                .collect::<Vec<_>>();
            let first = core.execute("report_review", &json!({"path":path,"checks":checks}))?;
            assert_eq!(
                first["next_args"]["resolve_checks"]
                    .as_array()
                    .unwrap()
                    .len(),
                MAX_RESOLVE_CHECKS
            );
            let next = core.execute("report_review", &first["next_args"])?;
            assert_eq!(next["unpassed_checks"], 2);
            assert_eq!(next["publishable"], false);
            let limited = core.execute("report_review", &next["next_args"])?;
            assert_eq!(limited["review_state"], "field_review_needed");
            assert_eq!(limited["verification_scope"]["matched_field_checks"], 0);
            let ready = core.execute(
                "report_review",
                &json!({"path":path,
                "no_field_checks_reason":"The cited notes are plain text with no parsed fields."}),
            )?;
            assert_eq!(ready["publishable"], true);
            assert_eq!(ready["review_progress"]["resolved_unverified_checks"], 6);
            Ok(())
        })
    })
}

#[test]
fn changed_original_aborts_quote_batch_and_blocks_publication_after_resolution() -> Result<()> {
    with_features("checks", || {
        review_fixture(
            "A stable note.\n",
            "{\"value\":3}\nA second note.\n",
            |core, plain, _| {
                let path = "change.md";
                let original = fs::read(plain)?;
                core.execute(
                    "work_write",
                    &json!({"path":path,"content":"Notes [E1] [E3]. Value 3 [E2]."}),
                )?;
                let request = json!({"path":path,"checks":[
                    {"evidence_id":1,"field":"body","equals":"A stable note."},
                    {"evidence_id":2,"field":"value","equals":3},
                    {"evidence_id":3,"field":"body","equals":"A second note."}
                ]});
                let review = core.execute("report_review", &request)?;
                let saved = core.state.report_review_checks(path)?;
                fs::write(plain, "A modified note.\n")?;
                let changed = core.execute("report_review", &review["next_args"])?;
                assert_eq!(changed["recovery_reason"], "evidence_changed");
                assert_eq!(core.state.report_review_checks(path)?, saved);
                fs::write(plain, original)?;
                let again = core.execute("report_review", &request)?;
                let ready = core.execute("report_review", &again["next_args"])?;
                assert_eq!(ready["publishable"], true);
                fs::remove_file(plain)?;
                let error = core
                    .execute("finalize_report", &json!({"path":path,"title":"Note"}))
                    .unwrap_err();
                assert!(
                    error.to_string().contains("Quoted original changed"),
                    "{error}"
                );
                let restarted =
                    core.execute("report_review", &json!({"path":path,"restart":true}))?;
                assert_eq!(restarted["publishable"], false);
                assert_eq!(restarted["unpassed_checks"], 1);
                assert!(restarted["next_args"].get("resolve_checks").is_none());
                Ok(())
            },
        )
    })
}

#[test]
fn invalid_or_contradictory_comparisons_never_offer_quote_resolution() -> Result<()> {
    with_features("checks", || {
        review_fixture(
            "Repeated note. Repeated note.\n",
            "{\"value\":2,\"items\":[{\"id\":\"one\",\"v\":2},{\"id\":\"one\",\"v\":3}]}\n",
            |core, _, _| {
                let path = "blocked.md";
                core.execute(
                    "work_write",
                    &json!({"path":path,"content":"Compare the notes [E1] and [E2]."}),
                )?;
                let invalid = core
                    .execute(
                        "report_review",
                        &json!({"path":path,"checks":[
                            {"evidence_id":2,"field":"/broken~x","equals":2}
                        ]}),
                    )
                    .unwrap_err();
                assert!(invalid.to_string().contains("invalid_selector"));
                assert!(core.state.report_review_checks(path)?.is_none());
                let args = json!({"path":path,"checks":[
                    {"evidence_id":1,"field":"message","equals":"Repeated note."},
                    {"evidence_id":1,"field":"role","role":"actor","equals":"Repeated note. Repeated note."},
                    {"evidence_id":1,"field":"missing","equals":{"evidence_id":2,"field":"value"}},
                    {"evidence_id":2,"field":"value","equals":3},
                    {"evidence_id":2,"field":"value","equals":"2"},
                    {"evidence_id":2,"field":"/items/id=one/v","equals":2},
                    {"evidence_id":2,"clock":"original_timestamp","equals":"unknown"},
                    {"evidence_id":2,"field":"unknown","equals":2}
                ]});
                let blocked = core.execute("report_review", &args)?;
                assert_eq!(blocked["unpassed_checks"], 8);
                assert_ne!(blocked["next_tool"], "lia_report_review");
                assert_eq!(
                    blocked["failed_checks"][3]["failure_class"],
                    "value_mismatch"
                );
                assert_eq!(
                    blocked["failed_checks"][4]["failure_class"],
                    "type_mismatch"
                );
                assert_eq!(
                    blocked["failed_checks"][5]["failure_class"],
                    "invalid_selector"
                );
                assert_eq!(
                    blocked["failed_checks"][6]["failure_class"],
                    "clock_unavailable"
                );
                for item in blocked["failed_checks"].as_array().unwrap() {
                    assert!(item.get("original_quote").is_none());
                    let forged = json!({"path":path,"snapshot":blocked["snapshot"],"expected_sha256":blocked["draft_sha256"],
                    "resolve_checks":[{"check_id":item["check_id"],"evidence_id":item["record_id"],
                        "field":item["field"],"clock":item["clock"],"scope":"original_quote_only","reason":"Accept text."}]});
                    assert!(core.execute("report_review", &forged).is_err());
                }
                let unchanged = core.execute(
                    "report_review",
                    &json!({"path":path,"no_field_checks_reason":"Omit fields."}),
                )?;
                assert_eq!(unchanged["unpassed_checks"], 8);
                assert_eq!(unchanged["publishable"], false);
                Ok(())
            },
        )
    })
}

#[test]
fn cached_text_and_edited_checks_cannot_supply_a_quote() -> Result<()> {
    with_features("checks", || {
        review_fixture(
            "An original.\n",
            "{\"state\":\"hidden\"}\n",
            |core, plain, _| {
                let path = "cached.md";
                core.execute("work_write", &json!({"path":path,"content":"Notes [E1]."}))?;
                let miss = core.execute(
                    "report_review",
                    &json!({"path":path,"checks":[
                        {"evidence_id":1,"field":"body","equals":"Something else."}
                    ]}),
                )?;
                assert!(miss["next_args"].get("resolve_checks").is_none());
                let mut changed = miss["failed_checks"][0]["replace_check"].clone();
                changed["checks"][0]["equals"] = json!("An original.");
                let edited = core.execute("report_review", &changed)?;
                assert!(edited["next_args"].get("resolve_checks").is_none());
                core.conn.execute(
                    "UPDATE records SET raw_message = 'An original.' WHERE id = 1",
                    [],
                )?;
                fs::remove_file(plain)?;
                let cached = core.execute(
                    "report_review",
                    &json!({"path":path,"restart":true,"checks":[
                        {"evidence_id":1,"field":"body","equals":"An original."}
                    ]}),
                )?;
                assert_eq!(
                    cached["failed_checks"][1]["failure_class"],
                    "original_unavailable"
                );
                assert!(cached["next_args"].get("resolve_checks").is_none());
                assert_eq!(cached["publishable"], false);
                Ok(())
            },
        )
    })
}
