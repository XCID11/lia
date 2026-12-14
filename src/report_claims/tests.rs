use super::*;

fn check(text: &str, fields: Vec<Value>) -> Value {
    let parsed = Citations::scan(text);
    let (claims, omitted) = statements(text, &parsed, &BTreeMap::new());
    let originals = fields
        .into_iter()
        .enumerate()
        .map(|(i, fields)| {
            let clock = fields["ts"]
                .as_str()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| (t.to_utc(), "source"));
            ((i + 1) as i64, Record { fields, clock })
        })
        .collect();
    json!(Ledger::evaluate(
        claims,
        omitted,
        &originals,
        &Default::default()
    ))
}

#[test]
fn fields_are_bound_to_real_citations_in_the_same_statement() {
    let text = concat!(
        "# Evidence\r\n\r\n",
        "`user=ann` [E1]. `user=ann` [E2].\r\n",
        "The wrong citation does not help `[E1]`.\r\n",
        "user=ann `[E1]`.\r\n",
        "\r\n~~~\r\nuser=bob [E1]\r\n~~~\r\n\r\n",
        "> user=bob [E1]\r\n\r\n",
        "/nested/level=2 [E1].\r\n",
        "user=ann status=blocked [E1] [E2]."
    );
    let result = check(
        text,
        vec![
            json!({"user":"ann","nested":{"level":2},"status":"success"}),
            json!({"user":"bob","status":"blocked","message":"user=ann"}),
        ],
    );
    let claims = &result["claims"];
    assert_eq!(claims.as_array().unwrap().len(), 6, "{result}");
    assert_eq!(claims[0]["status"], "supported");
    assert_eq!(claims[1]["citations"], json!(["E2"]));
    assert_eq!(claims[1]["status"], "contradicted");
    assert_eq!(claims[1]["blocking"], true);
    assert_eq!(claims[2]["status"], "not_assessed");
    assert_eq!(claims[3]["status"], "unresolved");
    assert_eq!(claims[4]["status"], "supported");
    assert_eq!(claims[5]["status"], "unresolved");
    assert_eq!(claims[5]["checks"].as_array().unwrap().len(), 4);
}

#[test]
fn no_support_for_inferred_effects_or_missing_values() {
    let result = check(
        concat!(
            "The login succeeded [E1].\n",
            "The login succeeded [E1] [E2].\n",
            "The login caused the later change [E2].\n",
            "user=ann proves the actor was present [E2].\n",
            "user=ann [E3].\n",
            "user=ann [E4].\n",
            "The same person [E1] [E2].\n",
            "result=denied [E1].\n",
            "Possibly `user=bob` [E2]."
        ),
        vec![
            json!({"result":"denied"}),
            json!({"user":"ann","outcome":"success"}),
            json!({"user":null}),
        ],
    );
    assert_eq!(result["claims"][0]["status"], "contradicted", "{result}");
    assert_eq!(result["claims"][0]["blocking"], false);
    for index in [1, 2, 3, 4, 5, 6, 8] {
        assert_eq!(result["claims"][index]["status"], "unresolved", "{result}");
    }
    assert_eq!(result["claims"][7]["status"], "supported");
}

#[test]
fn correlations_check_scope_reuse_and_credential_roles() {
    let session = json!({"host":"east","boot_id":"b","session_id":5,"pid":20,"ticket_id":22,"site":"A","user_id":5});
    let mut west = session.clone();
    west["site"] = json!("B");
    let result = check(
        concat!(
            "Same session [E1] [E2].\n",
            "Same process [E1] [E2].\n",
            "Same account [E1] [E2].\n",
            "Same session [E1] [E3].\n",
            "Same ticket_id [E1] [E3].\n",
            "Same session [E1] [E4].\n",
            "Same account [E1] [E5].\n",
            "Same account [E1] [E6].\n"
        ),
        vec![
            session.clone(),
            session,
            west,
            json!({"session_id":5,"host":"west","boot_id":"b"}),
            json!({"TargetUserId":5}),
            json!({"user_id":5,"domain":"domain"}),
        ],
    );
    let claims = &result["claims"];
    assert_eq!(claims[0]["status"], "supported", "{result}");
    for index in [1, 2, 6, 7] {
        assert_eq!(claims[index]["status"], "unresolved", "{result}");
    }
    for index in [3, 4, 5] {
        assert_eq!(claims[index]["status"], "contradicted", "{result}");
        assert_eq!(claims[index]["blocking"], false);
    }
}

#[test]
fn chronology_requires_distinct_explicit_operands_and_comparable_clocks() {
    let result = check(
        concat!(
            "[E1] before [E2].\n",
            "[E2] before [E1].\n",
            "[E1] after [E2].\n",
            "[E1] before [E3].\n",
            "[E1] before [E4].\n",
            "Order before [E1] [E2].\n",
        ),
        vec![
            json!({"ts":"2022-01-01T12:00:00.000000001+01:00"}),
            json!({"ts":"2022-01-01T11:00:00.000000002Z"}),
            json!({"ts":"2022-01-01T11:00:00.000000001Z"}),
            json!({}),
        ],
    );
    assert_eq!(
        result["summary"],
        json!({"supported":1,"contradicted":2,"unresolved":3,"not_assessed":0,"omitted":0}),
        "{result}"
    );
    assert_eq!(result["claims"][1]["blocking"], true);
}

#[test]
fn omissions_disclosed_and_indirect_claims_require_the_linked_original() {
    let markdown = "user=ann [F1].\n".repeat(MAX_CLAIMS + 4);
    let citations = Citations::scan(&markdown);
    let (claims, omitted) = statements(
        &markdown,
        &citations,
        &BTreeMap::from([(1, json!({"evidence":[1]}))]),
    );
    let ledger = Ledger::evaluate(claims, omitted, &Originals::new(), &Default::default());
    assert_eq!(ledger.summary.omitted, 4);
    assert_eq!(ledger.summary.unresolved, MAX_CLAIMS);
    assert!(serde_json::to_vec(&ledger.preview()).unwrap().len() < 2048);
}

#[test]
fn absence_keywords_inside_fields_and_qualified_claims_do_not_block() {
    let result = check(
        concat!(
            "result=no [E1].\n",
            "result=failed [E1].\n",
            "If result=success [E1], verify separately.\n",
            "It was not result=success [E1].\n",
            "result=success [E1] `[E2]`.\n",
            "No evidence of compromise was established [E1].\n"
        ),
        vec![json!({"result":"no"})],
    );
    assert_eq!(result["claims"][0]["status"], "supported", "{result}");
    assert_eq!(result["claims"][1]["kind"], "field");
    assert_eq!(result["claims"][1]["blocking"], true);
    for i in 2..6 {
        assert_eq!(result["claims"][i]["blocking"], false, "{result}");
    }
    assert_eq!(result["claims"][5]["status"], "unresolved");
}

#[test]
fn saved_counts_test_the_exact_selector_and_check_competing_results() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let path = fixture.path().join("records.jsonl");
    std::fs::write(
        &path,
        "{\"timestamp\":\"2023-06-01T01:00:00Z\",\"status\":\"ok\"}\n",
    )?;
    let mut conn = Connection::open_in_memory()?;
    crate::ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    crate::ingest::import(&mut conn, &[path], &Default::default())?;
    let state = State::open(&fixture.path().join("state.sqlite"))?;
    let revision = crate::core_tools::aggregate_revision(&conn, &state, false)?;
    let save = |selector: Value, count: i64| {
        state.save_query("count",chrono::Utc::now(),count,true,&json!({
        "selector":selector,"revision":revision,"measurement":{"records":count,"complete":true,
        "omitted":{"unknown_timestamps":0},"inventory_scope":{"complete":true},"source_scope":{"complete":true,"sources":1}}
    }))
    };
    save(json!({"source":1}), 10)?;
    save(json!({"source":1,"text":"export"}), 0)?;
    save(json!({"source":1,"text":"export"}), 1)?;
    save(json!({"source":1,"from":"2023-05-01T01:00:00Z"}), 0)?;
    let text = concat!(
        "No anomaly was established among 10 requests [Q1].\n",
        "No records matched ` {\"source\":1} ` in the saved indexed scope [Q1].\n",
        "No records matched ` {\"source\":1,\"text\":\"export\"} ` in the saved indexed scope [Q2].\n",
        "No records matched ` {\"from\":\"2023-05-01T01:00:00Z\",\"source\":1} ` in the saved indexed scope [Q4].\n"
    );
    let citations = Citations::scan(text);
    let scope = ReviewScope::read(&state, &citations)?;
    let ledger = json!(Ledger::inspect(
        &conn,
        &state,
        text,
        &citations,
        &scope,
        &[],
        &Default::default()
    )?);
    let claims = &ledger["claims"];
    assert_eq!(claims[0]["status"], "unresolved", "{ledger}");
    assert_eq!(claims[1]["status"], "contradicted");
    assert_eq!(claims[2]["status"], "unresolved");
    assert_eq!(claims[2]["checks"][0]["competing_count"], "Q3");
    assert_eq!(claims[2]["checks"][0]["competing_count_cited"], false);
    assert_eq!(claims[3]["status"], "unresolved");
    assert_eq!(claims[3]["checks"][0]["period_gap_or_unknown"], true);
    Ok(())
}

#[test]
fn qualified_mentions_questions_and_quotations_are_not_outcome_assertions() {
    let body = concat!(
        "Successful delivery is partially unobservable [E1].\n",
        "The outcome is unknown [E1].\n",
        "Whether the task succeeded remains unresolved [E1].\n",
        "A successful payment record is missing [E1].\n",
        "Did the upload succeed [E1]?\n",
        "The label “succeeded” occurs in the schema [E1].\n",
        "Search for `accepted` in the next batch [E1].\n",
        "The field 'granted' is an option [E1].\n",
        "The status was either accepted or rejected [E1].\n",
        "The task succeeded [E1].\n"
    );
    let rows = check(body, vec![json!({"status":"denied"})]);
    let claims = rows["claims"].as_array().unwrap();
    assert_eq!(claims.len(), 10);
    for c in &claims[..9] {
        assert_eq!(c["status"], "unresolved", "{c}");
        assert_eq!(c["blocking"], false);
    }
    assert_eq!(claims[9]["status"], "contradicted");
}

#[test]
fn mixed_prose_discloses_whole_scalar_matches_without_upgrading_attribution() {
    let body = concat!(
        "The worker \"north-team\" opened ticket TK-8129 [E1].\n",
        "The same worker opened ticket TK-8129 [E2].\n",
        "The worker north-team-west opened ticket TK-81299 [E1].\n",
        "The worker had ticket=TK-8129 and a second action [E1].\n",
        "The count of completed tasks is **0** [Q7].\n"
    );
    let rows = check(
        body,
        vec![
            json!({"actor":{"name":"north-team"},"ticket":"TK-8129","private":"do not export"}),
            json!({"ticket":"TK-9001"}),
        ],
    );
    let claims = &rows["claims"];
    assert_eq!(claims[0]["status"], "not_assessed");
    assert_eq!(claims[0]["checks"][0]["test"], "scalar_mention");
    assert_eq!(claims[0]["checks"][0]["field"], "/actor/name");
    assert_eq!(claims[0]["checks"][1]["field"], "/ticket");
    assert_eq!(claims[1]["checks"], json!([]));
    assert_eq!(claims[2]["checks"], json!([]));
    assert_eq!(claims[3]["checks"].as_array().unwrap().len(), 1);
    assert_eq!(claims[3]["checks"][0]["test"], "field");
    assert_eq!(claims[3]["status"], "unresolved");
    assert_eq!(claims[4]["kind"], "negative");
    assert!(!rows.to_string().contains("do not export"));
}

#[test]
fn separated_inline_code_fields_remain_bound_to_their_own_statement() {
    let result = check(
        "`actor` = `west team` [E1]. `count`=`27` [E1].\nThe actor=`west team` was responsible [E1].",
        vec![json!({"actor":"west team","count":27})],
    );
    assert_eq!(result["claims"][0]["status"], "supported", "{result}");
    assert_eq!(result["claims"][1]["status"], "supported");
    assert_eq!(result["claims"][2]["status"], "unresolved");
}

#[test]
fn matching_examples_replay_typed_selector_and_bounds_even_for_equal_totals() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let path = fixture.path().join("events.jsonl");
    std::fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2024-02-03T00:00:01Z\",\"meta\":{\"rank\":7}}\n",
            "{\"timestamp\":\"2024-02-03T00:00:02Z\",\"/meta/rank\":7}\n",
            "{\"timestamp\":\"2024-02-03T00:00:03Z\",\"meta\":{\"rank\":\"7\"}}\n",
            "{\"timestamp\":\"2024-02-03T00:00:04Z\",\"meta\":{\"rank\":7}}\n"
        ),
    )?;
    let mut conn = Connection::open_in_memory()?;
    crate::ingest::init(&conn)?;
    crate::reference::register(&conn)?;
    crate::ingest::import(&mut conn, &[path], &Default::default())?;
    let state = State::open(&fixture.path().join("case.sqlite"))?;
    let revision = crate::core_tools::aggregate_revision(&conn, &state, false)?;
    for predicate in [
        json!({"op":"field","path":"/meta/rank","value":7}),
        json!({"op":"field","field":"/meta/rank","value":7}),
        json!({"op":"field","path":"/meta/rank","value":"7"}),
        json!({"op":"field","path":"/meta/rank","value":9}),
    ] {
        let selector = json!({"source":1,"to":"2024-02-03T00:00:04Z","where":predicate});
        let (search, _, _) = crate::core_tools::count_args(selector.clone())?;
        let measured = query::count_records(&conn, &search)?;
        state.save_query(
            "count",
            chrono::Utc::now(),
            measured["records"].as_i64().unwrap(),
            true,
            &json!({"selector":selector,"revision":revision,"measurement":measured}),
        )?;
    }
    let text = concat!(
        "1 matching record [Q1] [E1].\n",
        "1 matching record [Q2] [E1].\n",
        "1 matching record [Q3] [E1].\n",
        "1 matching record [Q1] [E4].\n",
        "Matching records: 1 [Q2]. Matching record [E1].\n",
        "2 matching records [Q1].\n",
        "0 matching records [Q1].\n",
        "0 matching records [Q4].\n",
        "0 successful logins [Q4].\n",
        "Exactly 1 of 4 records matched.\n",
        "Excluded example [E2] does not match [Q1].\n",
        "There may be 0 matching records.\n"
    );
    let citations = Citations::scan(text);
    let scope = ReviewScope::read(&state, &citations)?;
    let samples = crate::ingest::read_citation_spans(
        &conn,
        &[1, 2, 3, 4],
        SAMPLE_BYTES,
        &std::sync::atomic::AtomicBool::new(false),
    )?;
    let ledger = Ledger::inspect(
        &conn,
        &state,
        text,
        &citations,
        &scope,
        &samples,
        &Default::default(),
    )?;
    let rows = &ledger.claims;
    assert_eq!(rows.len(), 13);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(
            row.blocking,
            matches!(index, 1 | 2 | 3 | 5 | 6 | 7 | 9 | 10),
            "{}",
            json!(row)
        );
    }
    assert_eq!(rows[0].checks[1]["status"], "match");
    for index in [1, 2, 3, 5] {
        assert_eq!(rows[index].checks[1]["status"], "conflict");
    }
    Ok(())
}

#[test]
fn approvals_require_matching_identity_action_and_time_including_summaries() {
    let event = json!({"account":"u7","run":"r456","event":"login","ts":"2024-01-01T13:00:01Z"});
    let policy = json!({"account":"u7","run":"r456","purpose":"authentication drill","decision":"approved",
        "window":"13:00–13:10 UTC","ts":"2024-01-01T13:00:00Z"});
    let text = concat!(
        "The activity was authorized [E1] [E2].\n",
        "Run r456 was **authorized**.\n",
        "The matching order describes an activity, but authorization is unknown [E2].\n",
        "The work order might have authorized the activity.\n"
    );
    let allowed = check(text, vec![event.clone(), policy.clone()]);
    assert!(
        allowed["claims"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["blocking"] == false),
        "{allowed}"
    );
    for (field, value) in [
        ("decision", "pending"),
        ("account", "u8"),
        ("purpose", "backup"),
        ("window", "13:10–13:20 UTC"),
    ] {
        let mut other = policy.clone();
        other[field] = json!(value);
        let rows = check(text, vec![event.clone(), other]);
        for (index, row) in rows["claims"].as_array().unwrap().iter().enumerate() {
            assert_eq!(row["blocking"], index < 2, "{rows}");
        }
    }
}

#[test]
fn causation_needs_more_than_a_shared_key_and_compatible_order() {
    let login = json!({"account":"u7","session":"s1","event":"login","result":"success","event_id":45,
        "ts":"2024-01-01T13:00:00Z"});
    let action = json!({"account":"u7","session":"s1","event":"archive","cause_id":45,
        "ts":"2024-01-01T13:00:01Z"});
    let text = concat!(
        "The login [E1] caused the archive [E2].\n",
        "The login [E1] may have caused the archive [E2].\n"
    );
    let allowed = check(text, vec![login.clone(), action.clone()]);
    assert_eq!(allowed["claims"][0]["blocking"], false, "{allowed}");
    for (key, value) in [
        ("ts", json!("2024-01-01T12:59:59Z")),
        ("cause_id", Value::Null),
        ("account", json!("u8")),
    ] {
        let mut other = action.clone();
        other[key] = value;
        let rows = check(text, vec![login.clone(), other]);
        assert_eq!(rows["claims"][0]["blocking"], true, "{rows}");
        assert_eq!(rows["claims"][1]["blocking"], false, "{rows}");
        if key == "ts" {
            assert_eq!(rows["claims"][0]["status"], "contradicted");
        }
    }
}

#[test]
fn a_gap_qualifies_the_summary_independently_of_observed_counts() -> Result<()> {
    let conn = Connection::open_in_memory()?;
    let state = State::open(std::path::Path::new(":memory:"))?;
    let text = concat!(
        "## Summary\n\nThe parcel was never picked up.\n",
        "No additional collection occurred.\n",
        "One collection was recorded. A second cannot be excluded.\n",
        "No additional collection was observed.\n",
        "The collector reported a coverage gap.\n"
    );
    for (draft, gap) in [
        (text.to_owned(), true),
        (text.replace("a coverage gap", "continuous coverage"), false),
    ] {
        let citations = Citations::scan(&draft);
        let scope = ReviewScope::read(&state, &citations)?;
        let ledger = Ledger::inspect(
            &conn,
            &state,
            &draft,
            &citations,
            &scope,
            &[],
            &Default::default(),
        )?;
        assert_eq!(
            ledger.preview()["blocking"],
            if gap { 2 } else { 0 },
            "{}",
            json!(ledger)
        );
    }
    Ok(())
}
