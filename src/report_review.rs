use std::{
    collections::BTreeMap,
    sync::{LazyLock, atomic::AtomicBool},
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ingest,
    projection::{EvidenceProjection, Selection},
    query,
    report::{CitationLine, Citations},
    state::{State, StateItemNotFound},
};

const PAGE: usize = 16;
const PAGE_BYTES: usize = 18 * 1024;
const DEFAULT_EVENT_FIELDS: &[&str] = &[
    "EventId",
    "EventID",
    "event_id",
    "EventCode",
    "event.code",
    "/event/code",
    "/System/EventID",
    "/Event/System/EventID",
];
static CLAIM_EVENT_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bevent[\s_-]*(?:id|code)|イベント\s*ID)\s*[:=#]?\s*(\d{1,10})\b").unwrap()
});
static EVIDENCE_MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[E\d+\]").unwrap());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) path: String,
    offset: Option<usize>,
    fields: Option<Vec<String>>,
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
    let mut records = record_cards(
        conn,
        page_ids,
        request.fields.unwrap_or_default(),
        &lines,
        cancelled,
    )?;

    let mut items = Vec::new();
    let mut bytes = 0;
    for citation in requested.iter().copied() {
        let label = citation.label();
        let mut card = match citation {
            Citation::Finding(id) => findings.remove(&id).context("Missing Finding card")?,
            Citation::Evidence(id) => records
                .remove(&id)
                .unwrap_or_else(|| json!({"status":"not_found"})),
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
        "review":"Compare each draft line with its cited record, Finding or saved query. This review does not approve narrative claims."}),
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

fn record_cards(
    conn: &Connection,
    ids: Vec<i64>,
    mut fields: Vec<String>,
    claims: &BTreeMap<String, Vec<CitationLine>>,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Value>> {
    ensure!(
        fields.len() <= 8,
        "Report review accepts up to eight extra selected fields"
    );
    for field in DEFAULT_EVENT_FIELDS {
        if !fields.iter().any(|item| item == field) {
            fields.push((*field).to_owned());
        }
    }
    let selection = Selection::new(fields)?;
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
    for record in ingest::read_citation_review(conn, &known, cancelled)? {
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
        if record.byte_length > ingest::MAX_CITATION_REVIEW_RECORD_BYTES {
            card["projection_status"] = json!("record_too_large_for_review_use_lia_read");
        } else {
            let selected = projector.apply(conn, &record, &selection)?;
            let values = &selected["parsed_fields"];
            if let Some((key, actual)) = DEFAULT_EVENT_FIELDS.iter().find_map(|key| {
                values
                    .get(*key)
                    .filter(|value| {
                        value.as_u64().is_some()
                            || value
                                .as_str()
                                .is_some_and(|text| text.parse::<u64>().is_ok())
                    })
                    .map(|value| (key, value))
            }) {
                card["event_id"] = actual.clone();
                card["event_id_field"] = json!(key);
                if let Some(claimed) = claims
                    .get(&format!("E{id}"))
                    .and_then(|lines| mismatched_event(lines, actual))
                {
                    card["possible_event_id_mismatch"] =
                        json!({"draft_event_id":claimed,"record_event_id":actual});
                }
            }
            if query::has_unsafe_json_integer(values) {
                card["parsed_fields_json"] = json!(values.to_string());
            } else {
                card["parsed_fields"] = values.clone();
            }
            for name in ["projection_status", "omitted_fields"] {
                if let Some(value) = selected.get(name) {
                    card[name] = value.clone();
                }
            }
        }
        records.insert(id, card);
    }
    Ok(records)
}

fn mismatched_event(lines: &[CitationLine], actual: &Value) -> Option<u64> {
    let actual = actual.as_u64().or_else(|| actual.as_str()?.parse().ok())?;
    lines.iter().find_map(|line| {
        if EVIDENCE_MARKER.find_iter(&line.text).count() != 1 {
            return None;
        }
        let mut hints = CLAIM_EVENT_ID.captures_iter(&line.text);
        let claimed = hints.next()?.get(1)?.as_str().parse().ok()?;
        (hints.next().is_none() && claimed != actual).then_some(claimed)
    })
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
    fn review_identifies_swapped_events_wrong_finding_titles_and_missing_records() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let log = fixture.path().join("events.jsonl");
        std::fs::write(
            &log,
            concat!(
                "{\"EventId\":1102,\"timestamp\":\"2026-12-10T12:11:00Z\",\"message\":\"original A\"}\n",
                "{\"EventId\":4720,\"timestamp\":\"2026-12-10T12:22:00Z\",\"message\":\"original B\"}\n",
            ),
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        crate::inventory::init(&conn)?;
        ingest::import(&mut conn, &[log], &ImportOptions::default())?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let finding = state.record_model_finding(
            "fact",
            "The audit log was cleared",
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
            2,
            true,
            &json!({"selector":{"source":1},"measurement":{"records":2}}),
        )?;
        let markdown = format!(
            "The unrelated account creation Finding [F{finding}].\n\nEvent ID 4720 [E1].\nEvent ID 1102 [E2].\n\nCount [Q{q}]. Missing [E99]."
        );
        let request = Request {
            path: "draft.md".into(),
            offset: None,
            fields: None,
        };
        let value = read(&conn, &state, request, &markdown, &AtomicBool::new(false))?;
        let cards: BTreeMap<_, _> = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["citation"].as_str().unwrap(), row))
            .collect();
        assert_eq!(cards["F1"]["title"], "The audit log was cleared");
        assert_eq!(cards["F1"]["linked_evidence"], json!([1]));
        assert!(
            cards["F1"]["draft_lines"][0]["text"]
                .as_str()
                .unwrap()
                .contains("account creation")
        );
        assert_eq!(cards["E1"]["event_id"], 1102);
        assert_eq!(cards["E2"]["event_id"], 4720);
        assert_eq!(
            cards["E1"]["possible_event_id_mismatch"],
            json!({"draft_event_id":4720,"record_event_id":1102})
        );
        assert_eq!(
            cards["E2"]["possible_event_id_mismatch"],
            json!({"draft_event_id":1102,"record_event_id":4720})
        );
        assert_eq!(cards["E1"]["timestamp"], "2026-12-10T12:11:00.000000Z");
        assert_eq!(cards["E1"]["original_status"], "verified");
        assert_eq!(cards["E99"]["status"], "not_found");
        assert_eq!(cards["Q1"]["records"], 2);
        assert_eq!(cards["Q1"]["selector"], json!({"source":1}));
        assert_eq!(value["draft_sha256"], draft_sha256(&markdown));
        assert_eq!(state.report_page(10, None)?["items"], json!([]));
        Ok(())
    }
}
