use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ingest,
    projection::{self, EvidenceProjection, Selection},
    query,
    report::Citations,
    state::{State, StateItemNotFound},
};

const PAGE: usize = 16;
const PAGE_BYTES: usize = 18 * 1024;
const MAX_FIELDS: usize = 8;
const MAX_CHECKS: usize = 8;
const MAX_EXPECTED_BYTES: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) path: String,
    offset: Option<usize>,
    fields: Option<Vec<String>>,
    #[serde(default)]
    checks: Vec<FieldCheck>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldCheck {
    evidence_id: i64,
    field: String,
    equals: Value,
}

struct RecordChecks {
    selection: Selection,
    checks: Vec<FieldCheck>,
}

#[derive(Clone, Copy)]
enum Citation {
    Finding(i64),
    Evidence(i64),
    Query(i64),
}

impl Citation {
    fn label(self) -> String {
        match self {
            Self::Finding(id) => format!("F{id}"),
            Self::Evidence(id) => format!("E{id}"),
            Self::Query(id) => format!("Q{id}"),
        }
    }
}

pub(crate) fn draft_sha256(markdown: &str) -> String {
    format!("{:x}", Sha256::digest(markdown.as_bytes()))
}

pub(crate) fn read(
    conn: &Connection,
    state: &State,
    request: Request,
    markdown: &str,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let citations = Citations::parse(markdown)?;
    ensure!(
        citations.ids.findings.len() <= 20
            && citations.ids.evidence.len() <= 20
            && citations.ids.queries.len() <= 20,
        "A draft accepts up to 20 direct citations of each kind"
    );
    let lines = citations.review_lines(markdown);
    let mut evidence = citations.ids.evidence;
    let mut queries = citations.ids.queries;
    let mut findings = BTreeMap::new();
    for id in citations.ids.findings {
        let page = state.finding_page_by_id(id)?;
        let card = if let Some(finding) = page["items"].as_array().and_then(|items| items.first()) {
            let records = ids(&finding["evidence"]);
            let linked_queries = ids(&finding["query_ids"]);
            evidence.extend(&records);
            queries.extend(&linked_queries);
            json!({"title":clipped(&finding["title"],192),"review_status":finding["review_status"],
                "linked_evidence":records,"linked_queries":linked_queries})
        } else {
            json!({"status":"not_found"})
        };
        findings.insert(id, card);
    }
    ensure!(
        evidence.len() <= 100 && queries.len() <= 100,
        "A draft may reference at most 100 records and 100 saved queries including Finding links"
    );
    let fields = request.fields.unwrap_or_default();
    ensure!(
        fields.len() <= MAX_FIELDS,
        "Report review accepts up to {MAX_FIELDS} selected fields"
    );
    let selection = (!fields.is_empty())
        .then(|| Selection::new(fields.clone()))
        .transpose()?;
    let checks = plan_checks(&evidence, &fields, request.checks)?;
    let all = findings
        .keys()
        .copied()
        .map(Citation::Finding)
        .chain(evidence.into_iter().map(Citation::Evidence))
        .chain(queries.into_iter().map(Citation::Query))
        .collect::<Vec<_>>();
    let offset = request.offset.unwrap_or_default();
    ensure!(
        offset == 0 || offset < all.len(),
        "Review offset is outside the citation list"
    );
    let requested = &all[offset..all.len().min(offset + PAGE)];
    let page_ids = requested
        .iter()
        .filter_map(|entry| match *entry {
            Citation::Evidence(id) => Some(id),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut records = record_cards(conn, page_ids, selection.as_ref(), &checks, cancelled)?;

    let mut items = Vec::new();
    let mut bytes = 0;
    for citation in requested.iter().copied() {
        let label = citation.label();
        let mut card = match citation {
            Citation::Finding(id) => findings.remove(&id).context("Missing Finding card")?,
            Citation::Evidence(id) => records.remove(&id).unwrap_or_else(|| {
                let mut card = json!({"status":"not_found"});
                if let Some(plan) = checks.get(&id) {
                    attach_checks(
                        &mut card,
                        &plan.checks,
                        &projection::unavailable("record_not_found"),
                    );
                }
                card
            }),
            Citation::Query(id) => query_card(state, id)?,
        };
        if let Some(claims) = lines.get(&label) {
            card["draft_lines"] = json!(claims);
        }
        card["citation"] = json!(label);
        let size = serde_json::to_vec(&card)?.len() + 1;
        if bytes + size > PAGE_BYTES && !items.is_empty() {
            break;
        }
        ensure!(
            size <= PAGE_BYTES,
            "One citation review item exceeds its response limit"
        );
        bytes += size;
        items.push(card);
    }
    let next = offset + items.len();
    Ok(
        json!({"path":request.path,"draft_sha256":draft_sha256(markdown),"references":all.len(),
        "offset":offset,"next_offset":(next < all.len()).then_some(next),"items":items,
        "review":"Compare draft lines with cited records, Findings and saved queries. Explicit field checks compare the supplied values. Evaluate narrative claims using the evidence."}),
    )
}

fn ids(value: &Value) -> Vec<i64> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_i64)
        .collect()
}

fn clipped(value: &Value, limit: usize) -> Value {
    value.as_str().map_or(Value::Null, |text| {
        json!(text.chars().take(limit).collect::<String>())
    })
}

fn plan_checks(
    evidence: &BTreeSet<i64>,
    fields: &[String],
    checks: Vec<FieldCheck>,
) -> Result<BTreeMap<i64, RecordChecks>> {
    ensure!(
        checks.len() <= MAX_CHECKS,
        "Report review accepts up to {MAX_CHECKS} field checks"
    );
    let mut by_record: BTreeMap<i64, Vec<FieldCheck>> = BTreeMap::new();
    for check in checks {
        ensure!(
            evidence.contains(&check.evidence_id),
            "Field check evidence E{} is outside the draft's citations",
            check.evidence_id
        );
        ensure!(
            !check.equals.is_object()
                && !check.equals.is_array()
                && !query::has_unsafe_json_integer(&check.equals)
                && serde_json::to_vec(&check.equals)?.len() <= MAX_EXPECTED_BYTES,
            "Expected field values must be JSON scalars of at most {MAX_EXPECTED_BYTES} bytes with safe integers"
        );
        by_record.entry(check.evidence_id).or_default().push(check);
    }
    by_record
        .into_iter()
        .map(|(id, checks)| {
            let mut names = Vec::new();
            for name in checks.iter().map(|check| &check.field).chain(fields) {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
            let selection = Selection::new(names)?;
            Ok((id, RecordChecks { selection, checks }))
        })
        .collect()
}

fn record_cards(
    conn: &Connection,
    ids: Vec<i64>,
    selection: Option<&Selection>,
    checks: &BTreeMap<i64, RecordChecks>,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Value>> {
    let mut times = query::citation_times(conn, &ids)?;
    let known = ids
        .into_iter()
        .filter(|id| times.contains_key(id))
        .collect::<Vec<_>>();
    if known.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut projector = EvidenceProjection::default();
    let mut records = BTreeMap::new();
    let reread = if selection.is_some() || known.iter().any(|id| checks.contains_key(id)) {
        ingest::read_citation_review(conn, &known, cancelled)?
    } else {
        ingest::read_citation_metadata(conn, &known, cancelled)?
    };
    for record in reread {
        let id = record.record_id;
        let mut card = times
            .remove(&id)
            .context("Missing reviewed record timestamps")?;
        card["record_id"] = json!(id);
        card["original_timestamp"] = clipped(&card["original_timestamp"], 128);
        card["source_id"] = json!(record.source_id);
        card["path"] = clipped(&json!(record.path), 256);
        card["start_line"] = json!(record.start_line);
        card["original_status"] = json!(record.original_status);
        let content_origin = match (record.original_status, record.materialized) {
            ("verified" | "verified_prefix" | "verified_indexed", false) => "verified_original",
            (_, true) => "cached_excerpt",
            _ => "unavailable",
        };
        card["content_origin"] = json!(content_origin);
        let plan = checks.get(&id);
        if let Some(selection) = plan.map(|plan| &plan.selection).or(selection) {
            let selected = if record.byte_length > ingest::MAX_CITATION_REVIEW_RECORD_BYTES {
                projection::unavailable("record_too_large_for_review_use_lia_read")
            } else {
                projector.apply(conn, &record, selection)?
            };
            let values = &selected["parsed_fields"];
            if query::has_unsafe_json_integer(values) {
                card["parsed_fields_json"] = json!(values.to_string());
            } else {
                card["parsed_fields"] = values.clone();
            }
            for name in ["projection_status", "missing_fields", "omitted_fields"] {
                if let Some(value) = selected.get(name) {
                    card[name] = value.clone();
                }
            }
            if let Some(plan) = plan {
                attach_checks(&mut card, &plan.checks, &selected);
            }
        }
        records.insert(id, card);
    }
    Ok(records)
}

fn attach_checks(card: &mut Value, checks: &[FieldCheck], selected: &Value) {
    let mut results = Vec::with_capacity(checks.len());
    for check in checks {
        let mut row = json!({"field":check.field,"expected":check.equals});
        let status = match selected["parsed_fields"].get(&check.field) {
            Some(actual) if actual == &check.equals => "match",
            Some(_) => "mismatch",
            None if selected["missing_fields"].as_array().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|name| name.as_str() == Some(check.field.as_str()))
            }) =>
            {
                "missing_field"
            }
            None => {
                row["reason"] = json!(
                    selected["projection_status"]
                        .as_str()
                        .unwrap_or("field_omitted")
                );
                "not_checked"
            }
        };
        row["status"] = json!(status);
        results.push(row);
    }
    card["checks"] = json!(results);
}

fn query_card(state: &State, id: i64) -> Result<Value> {
    let saved = match state.saved_query(id) {
        Ok(saved) => saved,
        Err(error) if error.downcast_ref::<StateItemNotFound>().is_some() => {
            return Ok(json!({"status":"not_found"}));
        }
        Err(error) => return Err(error),
    };
    let measurement = &saved["payload"]["measurement"];
    let selector = &saved["payload"]["selector"];
    let mut card = json!({"kind":saved["kind"],"captured_at":saved["captured_at"],"result_count":saved["result_count"],
        "complete":saved["complete"],"omitted":measurement["omitted"],"historical":true});
    if serde_json::to_vec(selector)?.len() <= 2048 {
        card["selector"] = selector.clone();
    } else {
        card["selector_omitted"] =
            json!("Use lia_case_state with query_id for the exact saved selector");
    }
    match saved["kind"].as_str() {
        Some("count") => card["records"] = measurement["records"].clone(),
        Some("group") => {
            card["start_offset"] = measurement["start_offset"].clone();
            card["more_uncaptured_buckets"] = measurement["more_uncaptured_buckets"].clone();
        }
        Some("query") => {
            card["selected_record_ids"] = json!(
                measurement["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| row["id"].as_i64())
                    .collect::<Vec<_>>()
            )
        }
        _ => {}
    }
    Ok(card)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::ImportOptions;

    #[test]
    fn review_compares_selected_fields_across_jsonl_csv_and_plain_text() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let jsonl = fixture.path().join("requests.jsonl");
        std::fs::write(
            &jsonl,
            format!(
                "{}\n",
                json!({"response":{"code":503},"route":"/status","retry":null,
                "timestamp":"2026-12-10T12:11:00Z","large":"x".repeat(600)})
            ),
        )?;
        let csv = fixture.path().join("decisions.csv");
        std::fs::write(&csv, "account,outcome\ncarol,denied\n")?;
        let text = fixture.path().join("jobs.log");
        std::fs::write(&text, "job=nightly state=ready\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        crate::inventory::init(&conn)?;
        ingest::import(&mut conn, &[jsonl], &ImportOptions::default())?;
        ingest::import(&mut conn, &[csv], &ImportOptions::default())?;
        let text_options = serde_json::from_value(json!({"parser":{"type":"key_value"}}))?;
        ingest::import(&mut conn, &[text], &text_options)?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let finding = state.record_model_finding(
            "fact",
            "The service returned an error",
            "Fixture",
            crate::state::NodeCitations {
                records: &[1],
                queries: &[],
            },
            "fixture",
        )?;
        let q = state.save_query(
            "count",
            chrono::Utc::now(),
            1,
            true,
            &json!({"selector":{"source":1},"measurement":{"records":1}}),
        )?;
        let markdown = format!(
            "The unrelated account creation Finding [F{finding}].\n\nHTTP status 200 [E1].\nAccess denied [E2].\nJob ready [E3].\n\nCount [Q{q}]. Missing [E99]."
        );
        let request =
            serde_json::from_value(json!({"path":"draft.md","fields":["route"],"checks":[
                {"evidence_id":1,"field":"/response/code","equals":200},
                {"evidence_id":1,"field":"/response/code","equals":"503"},
                {"evidence_id":1,"field":"retry","equals":null},
                {"evidence_id":1,"field":"missing","equals":null},
                {"evidence_id":1,"field":"large","equals":"x"},
                {"evidence_id":2,"field":"outcome","equals":"denied"},
                {"evidence_id":3,"field":"state","equals":"ready"},
                {"evidence_id":99,"field":"state","equals":"ready"}
            ]}))?;
        let cancelled = AtomicBool::new(false);
        let value = read(&conn, &state, request, &markdown, &cancelled)?;
        let cards: BTreeMap<_, _> = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["citation"].as_str().unwrap(), row))
            .collect();
        assert_eq!(cards["F1"]["title"], "The service returned an error");
        assert_eq!(cards["F1"]["linked_evidence"], json!([1]));
        assert!(
            cards["F1"]["draft_lines"][0]["text"]
                .as_str()
                .unwrap()
                .contains("account creation")
        );
        assert_eq!(
            cards["E1"]["parsed_fields"],
            json!({"/response/code":503,"route":"/status","retry":null})
        );
        assert_eq!(
            cards["E1"]["checks"],
            json!([
                {"field":"/response/code","expected":200,"status":"mismatch"},
                {"field":"/response/code","expected":"503","status":"mismatch"},
                {"field":"retry","expected":null,"status":"match"},
                {"field":"missing","expected":null,"status":"missing_field"},
                {"field":"large","expected":"x","status":"not_checked","reason":"field_omitted"}
            ])
        );
        assert_eq!(cards["E1"]["omitted_fields"], json!(["large"]));
        assert_eq!(cards["E2"]["parsed_fields"], json!({"outcome":"denied"}));
        assert_eq!(cards["E2"]["checks"][0]["status"], "match");
        assert_eq!(cards["E3"]["parsed_fields"], json!({"state":"ready"}));
        assert_eq!(cards["E3"]["checks"][0]["status"], "match");
        assert_eq!(cards["E1"]["timestamp"], "2026-12-10T12:11:00.000000Z");
        assert_eq!(cards["E1"]["original_status"], "verified");
        assert_eq!(cards["E2"]["original_status"], "verified");
        assert_eq!(cards["E3"]["original_status"], "verified");
        assert_eq!(cards["E99"]["status"], "not_found");
        assert_eq!(cards["E99"]["checks"][0]["reason"], "record_not_found");
        assert_eq!(cards["Q1"]["records"], 1);
        assert_eq!(cards["Q1"]["selector"], json!({"source":1}));
        assert_eq!(value["draft_sha256"], draft_sha256(&markdown));
        assert_eq!(state.report_page(10, None)?["items"], json!([]));

        let metadata = serde_json::from_value(json!({"path":"draft.md"}))?;
        let data = read(&conn, &state, metadata, &markdown, &cancelled)?;
        let item = data["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["citation"] == "E1")
            .unwrap();
        assert!(item.get("parsed_fields").is_none());
        assert!(item.get("checks").is_none());
        assert_eq!(item["content_origin"], "verified_original");

        let uncited = serde_json::from_value(json!({"path":"draft.md","checks":[
            {"evidence_id":4,"field":"outcome","equals":"denied"}
        ]}))?;
        assert!(
            read(&conn, &state, uncited, &markdown, &cancelled)
                .unwrap_err()
                .to_string()
                .contains("outside the draft's citations")
        );
        Ok(())
    }
}
