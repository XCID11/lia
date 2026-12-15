use super::*;
use crate::{
    architecture::with_features,
    case_files::CaseFiles,
    core_tools::{Context as Tools, GroupPager, tools},
    report_measurement::{ReportPosition, render_case},
    report_receipt::Reviews,
    runtime::EvidencePager,
};
use std::fs;

fn fixture(run: impl FnOnce(&mut Tools<'_>, &Path, &Path) -> Result<()>) -> Result<()> {
    let one = json!({"status":202, "message":"captured", "detail":"{\"ok\":true}",
        "unsafe_id":9007199254740993u64, "empty":null, "choices":[{"k":"a"},{"k":"a"}]});
    let two = json!({"status":403, "message":"a```b [E999]\n```\n# hidden [F999]"});
    records_fixture(&format!("{one}\n{two}\n"), run)
}

fn records_fixture(
    contents: &str,
    run: impl FnOnce(&mut Tools<'_>, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("case");
    fs::create_dir(&root)?;
    let input = tmp.path().join("records.jsonl");
    fs::write(&input, contents)?;
    let mut conn = Connection::open_in_memory()?;
    ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    ingest::import(&mut conn, std::slice::from_ref(&input), &Default::default())?;
    let mut ctx = Tools {
        conn: &conn,
        state: &State::open(&root.join("case.sqlite"))?,
        session: "fixture",
        cancelled: &AtomicBool::new(false),
        evidence: &mut EvidencePager::default(),
        groups: &mut GroupPager::default(),
        reviews: &mut Reviews::default(),
        files: &CaseFiles::new(&root, None)?,
        case_id: "fixture",
    };
    with_features("assembly", || run(&mut ctx, &root, &input))
}

#[test]
fn assembly_rejects_duplicate_keys_before_review_or_publication() -> Result<()> {
    records_fixture(
        concat!(
            "{\"status\":403,\"status\":200}\n",
            r#"{"events":[{"status":403,"\u0073tatus":200}]}"#,
            "\n"
        ),
        |ctx, root, _| {
            // Standard reads retain their existing behavior. Only assembly
            // requires a unique JSON interpretation of the authenticated bytes.
            let read = ctx.execute("read", &json!({"id":1, "fields":["status"]}))?;
            assert_eq!(read["parsed_fields"]["status"], 200);
            let draft = block(json!({"code":{"evidence_id":1,"field":"status"}}));
            ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
            let review = ctx
                .execute(
                    "report_review",
                    &json!({"path":"report.md","checks":[
            {"evidence_id":1,"field":"status","equals":200}]}),
                )
                .unwrap_err();
            assert!(
                review.to_string().contains("duplicate JSON object key"),
                "{review:#}"
            );
            assert!(
                finalize(ctx)
                    .unwrap_err()
                    .to_string()
                    .contains("duplicate JSON object key")
            );
            assert!(!root.join("reports/report.md").exists());
            let nested = block(json!({"code":{"evidence_id":2,"field":"/events/0/status"}}));
            let error = render_case(ctx.conn, ctx.state, &nested).err().unwrap();
            assert!(
                error.to_string().contains("duplicate JSON object key"),
                "{error:#}"
            );
            Ok(())
        },
    )
}

#[test]
fn assembly_checks_only_explicit_decoding_boundaries_including_nested_aliases() -> Result<()> {
    let duplicate = r#"{"status":403,"\u0073tatus":200}"#;
    let good = r#"{"status":200,"arr":[{"x":1},{"x":2}]}"#;
    let record = |detail: &str| json!({"items":[{"key":"chosen","body":json!({"inner":detail}).to_string()}],"detail":detail});
    let contents = format!("{}\n{}\n", record(duplicate), record(good));
    records_fixture(&contents, |ctx, _, _| {
        let raw = block(json!({"raw":{"evidence_id":1,"field":"detail"}}));
        let result = render_case(ctx.conn, ctx.state, &raw)?;
        assert_eq!(
            result.answer_assembly.unwrap().audit["fields"][0]["value"],
            duplicate
        );
        for (field, paths) in [
            ("/detail/status", json!(["/detail"])),
            (
                "/items/key=chosen/body/inner/status",
                json!(["/items/key=chosen/body/inner", "/items/key=chosen/body"]),
            ),
        ] {
            let draft = |id: i64| {
                format!(
                    "```lia-answers\n{}\n```",
                    json!({
                        "tag":"answer","fields":{"code":{"evidence_id":id,"field":field}},"decode_json":paths
                    })
                )
            };
            let error = render_case(ctx.conn, ctx.state, &draft(1)).err().unwrap();
            assert!(
                error.to_string().contains("duplicate JSON object key"),
                "{error:#}"
            );
            assert!(
                render_case(ctx.conn, ctx.state, &draft(2))?
                    .markdown
                    .contains("\"code\": 200")
            );
        }
        Ok(())
    })
}

fn block(fields: Value) -> String {
    format!(
        "```lia-answers\n{}\n```",
        json!({"tag":"answer","fields":fields})
    )
}

fn write_review(ctx: &mut Tools<'_>, draft: &str) -> Result<Value> {
    ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
    ctx.execute(
        "report_review",
        &json!({"path":"report.md","checks":[
        {"evidence_id":1,"field":"status","equals":202}]}),
    )
}

fn finalize(ctx: &mut Tools<'_>) -> Result<Value> {
    ctx.execute(
        "finalize_report",
        &json!({"path":"report.md","title":"Record review"}),
    )
}

#[test]
fn assembly_rebuilds_values_in_requested_order_and_preserves_review_requirements() -> Result<()> {
    fixture(|ctx, root, _| {
        ctx.execute("finding", &json!({"kind":"fact","title":"Response","body":"Response status [E1].","evidence":[1]}))?;
        let count = ctx.execute("count", &json!({"source":1,"text":"captured"}))?;
        assert_eq!(count["query_id"], 1);
        let draft = concat!(
            "# Responses\r\n\r\n```lia-answers\r\n",
            r#"{"tag":"case.output","fields":{"status_code":{"evidence_id":1,"field":"status","finding_id":1},
              "ok":{"evidence_id":1,"field":"/detail/ok"},
              "count":{"query_id":1},
              "claim":{"judgment":"unresolved","evidence":[1,2]}},"decode_json":["/detail"]}"#,
            "\r\n```\r\n\r\nAdditional observation [E2].\r\n"
        );
        let result = render_case(ctx.conn, ctx.state, draft)?;
        let body = result.markdown.as_ref();
        assert!(body.contains("```case.output\n{\"status_code\": 202, \"ok\": true, \"count\": 1, \"claim\": \"unresolved\"}\n```"), "{body}");
        assert!(body.contains("investigator judgment [E1] [E2]"), "{body}");
        assert!(body.contains("[E1] [F1]"), "{body}");
        assert!(body.contains(r#"{"source":1,"text":"captured"}"#), "{body}");
        assert!(!body.contains("lia-answers"));
        let at = body.find("[Q1]").unwrap();
        assert!(matches!(
            result.position(at..at + 4),
            Some(ReportPosition::Generated {
                directive_line: 3,
                ..
            })
        ));
        let at = body.rfind("[E2]").unwrap();
        assert!(
            matches!(result.position(at..at+4),Some(ReportPosition::Draft{byte_start,..}) if byte_start==draft.rfind("[E2]").unwrap())
        );
        let digest = report_review::draft_sha256(body);
        ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
        assert!(finalize(ctx).is_err());
        let initial = ctx.execute("report_review", &json!({"path":"report.md"}))?;
        assert_eq!(initial["publishable"], false, "{initial}");
        let audit = &initial["rendered_changes"]["answer_assembly"];
        assert_eq!(audit["fields"][0]["value"], 202);
        assert_eq!(audit["fields"][1]["value"], true);
        assert_eq!(audit["fields"][2]["origin"], "saved_count");
        assert_eq!(audit["fields"][3]["origin"], "investigator_judgment");
        assert_eq!(audit["interpretations_verified"], false);
        assert!(finalize(ctx).is_err());
        let reviewed = ctx.execute(
            "report_review",
            &json!({"path":"report.md","checks":[
            {"evidence_id":1,"field":"status","equals":202},
            {"evidence_id":1,"field":"/detail/ok","equals":true}],"decode_json":["/detail"]}),
        )?;
        assert_eq!(reviewed["publishable"], true, "{reviewed}");
        assert_eq!(
            reviewed["fenced_blocks"]["items"][0]["tag_sha256"],
            report_review::draft_sha256("case.output")
        );
        assert_eq!(reviewed["fenced_blocks"]["items"][0]["valid_json"], true);
        finalize(ctx)?;
        let published = fs::read_to_string(root.join("reports/report.md"))?;
        assert!(published.starts_with(body));
        let metadata: Value =
            serde_json::from_slice(&fs::read(root.join("reports/report.evidence.json"))?)?;
        assert_eq!(metadata["answer_assembly"], *audit);
        assert_eq!(metadata["published_body_sha256"], digest);
        assert_eq!(metadata["direct_evidence"], json!([1, 2]));
        assert_eq!(metadata["direct_queries"], json!([1]));
        Ok(())
    })
}

#[test]
fn assembly_rechecks_linked_findings_and_originals_before_publication() -> Result<()> {
    fixture(|ctx, root, input| {
        ctx.execute(
            "finding",
            &json!({"kind":"fact","title":"Observed","body":"Recorded [E1].","evidence":[1]}),
        )?;
        let draft = block(json!({"response":{"evidence_id":1,"field":"status","finding_id":1}}));
        assert_eq!(write_review(ctx, &draft)?["publishable"], true);
        let original = fs::read_to_string(input)?;
        fs::write(input, original.replace("202", "203"))?;
        assert!(finalize(ctx).is_err());
        fs::write(input, original)?;
        ctx.execute("edit_node", &json!({"id":1,"title":"Edited after review"}))?;
        assert!(finalize(ctx).is_err());
        ctx.state
            .review_finding(1, "dismiss", "tester", "No longer applicable")?;
        assert!(render_case(ctx.conn, ctx.state, &draft).is_err());
        assert!(!root.join("reports/report.md").exists());
        Ok(())
    })
}

#[test]
fn assembly_rejects_incomplete_stale_or_changed_counts() -> Result<()> {
    fixture(|ctx, root, input| {
        for filters in [
            json!({"source":1,"patterns":["missing"]}),
            json!({"source":1,"where":{"op":"field","field":"oops","value":1}}),
        ] {
            let saved = ctx.execute("count", &filters)?;
            let draft = block(json!({"matches":{"query_id":saved["query_id"]}}));
            assert!(render_case(ctx.conn, ctx.state, &draft).is_err());
        }
        let saved = ctx.execute("count", &json!({"source":1,"text":"missing"}))?;
        let draft = block(json!({"matches":{"query_id":saved["query_id"]}}));
        let rendered = render_case(ctx.conn, ctx.state, &draft)?;
        assert!(rendered.markdown.contains("\"matches\": 0"));
        ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
        let review = ctx.execute("report_review", &json!({"path":"report.md"}))?;
        assert_eq!(review["publishable"], true, "{review}");
        let original = fs::read_to_string(input)?;
        fs::write(input, original.replace("202", "203"))?;
        assert!(finalize(ctx).is_err());
        fs::write(input, original)?;
        ctx.conn.execute("INSERT INTO import_batches (id,records,filtered,parse_failures,unknown_timestamps,oversized_records) VALUES (2,0,0,0,0,0)", [])?;
        assert!(render_case(ctx.conn, ctx.state, &draft).is_err());
        assert!(!root.join("reports/report.md").exists());
        Ok(())
    })
}

#[test]
fn assembly_is_opt_in_and_keeps_evidence_text_inert() -> Result<()> {
    fixture(|ctx, _, _| {
        let draft = block(
            json!({"text":{"evidence_id":2,"field":"message"},"empty":{"evidence_id":1,"field":"empty"}}),
        );
        let description = || {
            tools()
                .into_iter()
                .find(|tool| tool.name == "work_write")
                .unwrap()
                .parameters["properties"]["content"]["description"]
                .to_string()
        };
        let ordinary_schema = description();
        assert!(!ordinary_schema.contains(MARKER));
        with_features("none", || {
            assert_eq!(description(), ordinary_schema);
            assert_eq!(
                render_case(ctx.conn, ctx.state, &draft).unwrap().markdown,
                draft
            );
        });
        let result = render_case(ctx.conn, ctx.state, &draft)?;
        let body = &result.markdown;
        let cites = report::Citations::parse(body)?;
        assert_eq!(cites.ids.evidence, BTreeSet::from([1, 2]));
        assert!(cites.ids.findings.is_empty() && cites.warnings().is_empty());
        assert!(body.contains("\"empty\": null"));
        assert!(!body.contains("\n# hidden"));
        assert!(
            render_case(
                ctx.conn,
                ctx.state,
                &format!("{draft}\n\n[E1]: https://example.org")
            )
            .is_err()
        );
        assert!(render_case(ctx.conn, ctx.state, &format!("{draft}\n\n{draft}")).is_err());
        assert!(
            render_case(
                ctx.conn,
                ctx.state,
                &format!("{draft}\n\n```answer\n{{}}\n```")
            )
            .is_err()
        );
        Ok(())
    })
}

#[test]
fn assembly_never_substitutes_missing_values_or_bypasses_pending_checks() -> Result<()> {
    fixture(|ctx, root, _| {
        for binding in [
            json!({"evidence_id":1,"field":"missing"}),
            json!({"evidence_id":1,"field":"choices"}),
            json!({"evidence_id":1,"field":"/choices/k=a/k"}),
            json!({"evidence_id":1,"field":"unsafe_id"}),
            json!({"evidence_id":1,"field":"status","value":404}),
            json!({"evidence_id":1,"field":"status","finding_id":99}),
            json!({"evidence_id":99,"field":"status"}),
            json!({"query_id":99}),
            json!({"judgment":"yes","evidence":[1]}),
        ] {
            let draft = block(json!({"x":binding}));
            assert!(render_case(ctx.conn, ctx.state, &draft).is_err(), "{draft}");
        }
        let draft = block(json!({"x":{"evidence_id":1,"field":"status"}}));
        for bad in [
            draft.replace("answer\"", "injected\\n```\""),
            draft.replace("\"x\":", "\"x\":{\"query_id\":1},\"x\":"),
            draft.replace("\"fields\":", "\"decode_json\":[\"/other\"],\"fields\":"),
            draft.replace(
                "\"x\":",
                "\"y\":{\"judgment\":true,\"evidence\":[1,1]},\"x\":",
            ),
            draft.trim_end_matches('`').to_owned(),
        ] {
            assert!(render_case(ctx.conn, ctx.state, &bad).is_err(), "{bad}");
        }
        ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
        let failed = ctx.execute(
            "report_review",
            &json!({"path":"report.md","checks":[
            {"evidence_id":1,"field":"status","equals":403}]}),
        )?;
        assert_eq!(failed["publishable"], false);
        assert!(finalize(ctx).is_err());
        assert!(!root.join("reports/report.md").exists());
        Ok(())
    })
}

#[test]
fn assembly_blocks_misplaced_bindings_on_final_draft_and_keeps_ordinary_json() -> Result<()> {
    fixture(|ctx, root, _| {
        let binding =
            json!({"tag":"outcome","fields":{"observed":{"evidence_id":1,"field":"status"}}});
        for payload in [
            binding.clone(),
            json!({"tag":"outcome","fields":{"observed":{"evidence_id":1}}}),
            json!({"tag":"outcome","fields":{"observed":{"evidence_id":1,"field":"status"},"matches":{"query_id":null}}}),
            json!({"action":{"evidence_id":1,"field":"action"},"state":{"evidence_id":1,"field":"status"}}),
            json!([{"key":"result","evidence_id":1,"field":"status"}]),
            json!([{"key":"result","query_id":1},{"key":"reason","judgment":false,"evidence":[1]}]),
            json!({"answer_fields":[{"key":"observed","evidence_id":1,"field":"status"}]}),
            json!({"observed":{"evidence_id":1,"field":"status"},"amount":{"query_id":3}}),
        ] {
            for wrong in [
                payload.to_string(),
                format!("```json\r\n{payload}\r\n```\r\n"),
                format!("# Report\n\n```outcome\n{payload}\n```"),
                format!("```json\n{payload}"),
                format!("~~~json\n{payload}\n~~~"),
            ] {
                let error = render_case(ctx.conn, ctx.state, &wrong).err().unwrap();
                assert!(error.to_string().contains("source bindings"), "{error:#}");
                with_features("none", || {
                    assert_eq!(
                        render_case(ctx.conn, ctx.state, &wrong).unwrap().markdown,
                        wrong.trim_end()
                    );
                });
            }
        }
        for payload in [
            json!({"tag":"release","fields":{"observed":202}}),
            json!({"tag":"response","fields":{"status":"done","reference":{"evidence_id":1}}}),
            json!({"tag":"response","fields":{}}),
            json!([{"key":"answer","value":"yes"},{"key":"reference","evidence_id":1}]),
            json!([]),
            json!({"tag":"release","fields":{"source":{"evidence_id":1,"label":"original"}}}),
            json!({"answer_fields":["one","two"]}),
            json!({"reference":{"evidence_id":1,"field":"status"}}),
            json!({"observed":202,"source":{"query_id":1}}),
        ] {
            let draft = format!("```outcome\n{payload}\n```");
            assert_eq!(render_case(ctx.conn, ctx.state, &draft)?.markdown, draft);
        }
        let valid = block(json!({"status":{"evidence_id":1,"field":"status"}}));
        for hidden in [
            format!("Original [E1].\n\n<!-- Here is the answer\n\n{valid}"),
            format!("{valid}\n\n<!-- second\n\n{valid}"),
        ] {
            let error = render_case(ctx.conn, ctx.state, &hidden).err().unwrap();
            assert!(
                error.to_string().contains("Unexpanded lia-answers"),
                "{error:#}"
            );
        }
        render_case(ctx.conn, ctx.state, &format!("<!-- closed -->\n\n{valid}"))?;
        // Existing drafts and edits go through the same publication guard
        // even if the original file came from a different Pi session.
        let draft = format!("# Report\n\nResponse [E1].\n\n```json\n{binding}\n```");
        let written = ctx.execute("work_write", &json!({"path":"report.md","content":draft}))?;
        for tool in ["report_review", "finalize_report"] {
            let mut args = json!({"path":"report.md"});
            if tool == "finalize_report" {
                args["title"] = json!("Review");
            }
            let error = ctx.execute(tool, &args).unwrap_err();
            assert!(error.to_string().contains("source bindings"), "{error:#}");
        }
        assert!(!root.join("reports/report.md").exists());
        ctx.execute(
            "work_write",
            &json!({"path":"report.md","expected_sha256":written["sha256"],
            "replace":{"old":"```json","new":"```lia-answers"}}),
        )?;
        let review = ctx.execute(
            "report_review",
            &json!({"path":"report.md","checks":[
            {"evidence_id":1,"field":"status","equals":202}]}),
        )?;
        assert_eq!(review["publishable"], true, "{review}");
        finalize(ctx)?;
        let body = fs::read_to_string(root.join("reports/report.md"))?;
        assert!(body.contains("```outcome\n{\"observed\": 202}\n```"));
        assert!(!body.contains("lia-answers"));
        Ok(())
    })
}
