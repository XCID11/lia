use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ingest,
    projection::{self, EvidenceProjection, Selection},
    query,
    report::{self, CitationLine, Citations},
    runtime::evidence_excerpt,
    state::{State, StateItemNotFound},
};

const PAGE: usize = 16;
const PAGE_BYTES: usize = 18 * 1024;
const DETAIL_BYTES: usize = 2048;
const DRAFT_PREVIEWS: usize = 2;
const RAW_PREVIEW_CHARS: usize = 256;
const MAX_FIELDS: usize = 8;
const MAX_CHECKS: usize = 8;
pub(crate) const MAX_ADD_CHECKS: usize = 4;
const MAX_EXPECTED_BYTES: usize = 256;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) path: String,
    pub(crate) offset: Option<usize>,
    pub(crate) snapshot: Option<String>,
    pub(crate) detail: Option<String>,
    expected_detail_sha256: Option<String>,
    pub(crate) fields: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) restart: bool,
    #[serde(default)]
    pub(crate) add_checks: bool,
    #[serde(default)]
    pub(crate) decode_json: Vec<String>,
    #[serde(default)]
    pub(crate) checks: Vec<FieldCheck>,
    #[serde(default)]
    pub(crate) resolve_checks: Vec<ResolveCheck>,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FieldCheck {
    pub(crate) check_id: Option<u64>,
    pub(crate) evidence_id: i64,
    pub(crate) field: String,
    pub(crate) equals: Value,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolveCheck {
    pub(crate) check_id: u64,
    pub(crate) reason: String,
}

struct RecordChecks {
    selection: Selection,
    checks: Vec<FieldCheck>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct EvidenceState {
    pub(crate) original_status: String,
    pub(crate) indexed_sha256: String,
    pub(crate) verified_sha256: Option<String>,
    pub(crate) materialized: bool,
}

impl EvidenceState {
    pub(crate) fn is_verified(&self) -> bool {
        self.verified_sha256.is_some()
    }
}

pub(crate) fn evidence_audit(record: &ingest::Evidence) -> EvidenceState {
    let authenticated = matches!(
        record.original_status,
        "verified" | "verified_indexed" | "verified_prefix"
    );
    EvidenceState {
        original_status: record.original_status.to_owned(),
        indexed_sha256: record.indexed_sha256.clone(),
        verified_sha256: authenticated.then(|| record.sha256.clone()),
        materialized: record.materialized,
    }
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

struct ReviewScope {
    findings: BTreeMap<i64, Value>,
    evidence: BTreeSet<i64>,
    queries: BTreeSet<i64>,
}

impl ReviewScope {
    fn read(state: &State, citations: &Citations) -> Result<Self> {
        ensure!(
            citations.ids.findings.len() <= 20
                && citations.ids.evidence.len() <= 20
                && citations.ids.queries.len() <= 20,
            "A draft accepts up to 20 distinct direct citations of each kind"
        );
        let mut scope = Self {
            findings: BTreeMap::new(),
            evidence: citations.ids.evidence.clone(),
            queries: citations.ids.queries.clone(),
        };
        for &id in &citations.ids.findings {
            let mut page = state.finding_page_by_id(id)?;
            let finding = page["items"]
                .as_array_mut()
                .context("Missing Finding page")?
                .pop()
                .unwrap_or(Value::Null);
            scope.evidence.extend(ids(&finding["evidence"]));
            scope.queries.extend(ids(&finding["query_ids"]));
            scope.findings.insert(id, finding);
        }
        ensure!(
            scope.evidence.len() <= 100 && scope.queries.len() <= 100,
            "A draft may reference at most 100 records and 100 saved queries including Finding links"
        );
        Ok(scope)
    }

    fn sha256(&self) -> Result<String> {
        let dependencies = serde_json::to_vec(&(&self.findings, &self.evidence, &self.queries))?;
        Ok(format!("{:x}", Sha256::digest(dependencies)))
    }
}

pub(crate) fn scope_sha256(state: &State, markdown: &str) -> Result<String> {
    ReviewScope::read(state, &Citations::parse(markdown)?)?.sha256()
}

#[derive(Default)]
struct DraftLocations<'a> {
    count: usize,
    previews: Vec<CitationLine<'a>>,
}

pub(crate) fn read(
    conn: &Connection,
    state: &State,
    request: Request,
    markdown: &str,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let citations = Citations::parse(markdown)?;
    let scope = ReviewScope::read(state, &citations)?;
    let scope_sha = scope.sha256()?;
    let draft_sha = draft_sha256(markdown);
    if let Some(detail) = request.detail.as_deref() {
        return read_detail(state, &request, &scope, detail, &draft_sha, &scope_sha);
    }
    ensure!(
        request.expected_detail_sha256.is_none(),
        "A detail digest requires a detail citation"
    );
    if request.add_checks {
        ensure!(
            request.fields.is_none() && request.offset.is_none(),
            "Supply checks to add without fields or an offset"
        );
        ensure!(
            (1..=MAX_ADD_CHECKS).contains(&request.checks.len()),
            "Add 1–{MAX_ADD_CHECKS} checks per request"
        );
    }
    let fields = request.fields.unwrap_or_default();
    ensure!(
        fields.len() <= MAX_FIELDS,
        "Report review accepts up to {MAX_FIELDS} selected fields"
    );
    ensure!(
        request.decode_json.len() <= projection::MAX_DECODE_JSON_PATHS,
        "Select at most {} JSON-string decode paths",
        projection::MAX_DECODE_JSON_PATHS
    );
    ensure!(
        request.decode_json.iter().all(|path| fields
            .iter()
            .chain(request.checks.iter().map(|check| &check.field))
            .any(|field| decoder_applies(field, path))),
        "Every JSON-string decode path must be a selected preview or check field or its ancestor"
    );
    let selection = (!fields.is_empty())
        .then(|| scoped_selection(fields.clone(), &request.decode_json))
        .transpose()?;
    let checks = plan_checks(
        &scope.evidence,
        &fields,
        &request.decode_json,
        request.checks,
    )?;
    if request.add_checks {
        return read_check_cards(conn, checks, &draft_sha, &scope_sha, cancelled);
    }
    let all = scope
        .findings
        .keys()
        .copied()
        .map(Citation::Finding)
        .chain(scope.evidence.iter().copied().map(Citation::Evidence))
        .chain(scope.queries.iter().copied().map(Citation::Query))
        .collect::<Vec<_>>();
    let offset = request.offset.unwrap_or_default();
    let mut locations = BTreeMap::<String, DraftLocations<'_>>::new();
    let mut occurrences = 0;
    let mut extra = 0;
    let mut additional = Vec::new();
    let skip = offset.saturating_sub(all.len());
    for (label, line) in citations.review_occurrences(markdown) {
        let location = locations.entry(label.clone()).or_default();
        location.count += 1;
        occurrences += 1;
        if location.count <= DRAFT_PREVIEWS {
            location.previews.push(line);
        } else {
            if extra >= skip && additional.len() < PAGE {
                additional.push((label, line));
            }
            extra += 1;
        }
    }
    let total = all.len() + extra;
    ensure!(
        offset == 0 || offset < total,
        "Review offset is outside the citation and occurrence list"
    );
    let card_offset = offset.min(all.len());
    let requested = &all[card_offset..all.len().min(card_offset + PAGE)];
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
    let mut unresolved = 0;
    let mut unpassed = 0;
    for citation in requested.iter().copied() {
        let label = citation.label();
        let mut card = match citation {
            Citation::Finding(id) => finding_card(&scope.findings[&id]),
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
        if let Some(claims) = locations.get(&label) {
            card["draft_lines"] = json!(claims.previews);
            card["draft_occurrences"] = json!(claims.count);
        }
        card["citation"] = json!(label);
        card["review_item"] = json!("citation");
        let missing = usize::from(card["status"] == "not_found");
        let failed = check_failures(&card);
        if !push_item(&mut items, &mut bytes, card)? {
            break;
        }
        unresolved += missing;
        unpassed += failed;
    }
    if items.len() == requested.len() {
        for (label, line) in additional {
            if !push_item(
                &mut items,
                &mut bytes,
                json!({
                    "citation":label, "review_item":"occurrence", "draft_line":line,
                }),
            )? {
                break;
            }
        }
    }
    let next = offset + items.len();
    let mut result = json!({"path":request.path,"draft_sha256":draft_sha,"review_scope_sha256":scope_sha,
        "references":all.len(),"occurrences":occurrences,"review_items":total,
        "offset":offset,"next_offset":(next < total).then_some(next),"items":items,
        "unresolved_citations":unresolved,"unpassed_checks":unpassed,
        "review":"Compare each draft occurrence with its citation. Later pages include additional occurrences. Use detail with an F or Q citation to read its full saved content."});
    if offset == 0 && !citations.warnings().is_empty() {
        result["citation_warnings"] = json!(citations.warnings());
    }
    Ok(result)
}

fn check_failures(card: &Value) -> usize {
    card["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|check| check["status"] != "match")
        .count()
}

fn read_check_cards(
    conn: &Connection,
    checks: BTreeMap<i64, RecordChecks>,
    draft_sha: &str,
    scope_sha: &str,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let mut cards = record_cards(
        conn,
        checks.keys().copied().collect(),
        None,
        &checks,
        cancelled,
    )?;
    let mut items = Vec::with_capacity(checks.len());
    let mut unresolved = 0;
    let mut unpassed = 0;
    let mut bytes = 0;
    for (id, plan) in checks {
        let mut card = cards.remove(&id).unwrap_or_else(|| {
            unresolved += 1;
            let mut card = json!({"status":"not_found"});
            attach_checks(
                &mut card,
                &plan.checks,
                &projection::unavailable("record_not_found"),
            );
            card
        });
        card["citation"] = json!(format!("E{id}"));
        card["review_item"] = json!("citation");
        unpassed += check_failures(&card);
        card.as_object_mut()
            .expect("review card is an object")
            .retain(|name, _| {
                matches!(
                    name.as_str(),
                    "citation"
                        | "review_item"
                        | "record_id"
                        | "status"
                        | "checks"
                        | "content_origin"
                        | "original_status"
                        | "materialized"
                        | "indexed_sha256"
                        | "verified_sha256"
                )
            });
        ensure!(
            push_item(&mut items, &mut bytes, card)?,
            "Added checks exceed the review response limit. Send fewer checks at once."
        );
    }
    Ok(
        json!({"draft_sha256":draft_sha,"review_scope_sha256":scope_sha,"items":items,
        "unresolved_citations":unresolved,"unpassed_checks":unpassed}),
    )
}

fn push_item(items: &mut Vec<Value>, bytes: &mut usize, item: Value) -> Result<bool> {
    let size = serde_json::to_vec(&item)?.len() + 1;
    ensure!(
        size <= PAGE_BYTES,
        "One citation review item exceeds its response limit"
    );
    if items.len() >= PAGE || *bytes + size > PAGE_BYTES {
        return Ok(false);
    }
    *bytes += size;
    items.push(item);
    Ok(true)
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

fn finding_card(finding: &Value) -> Value {
    if finding.is_null() {
        return json!({"status":"not_found"});
    }
    let body = clipped(&finding["body"], 640);
    json!({
        "kind":finding["kind"], "title":clipped(&finding["title"],192), "body":body,
        "body_truncated":body != finding["body"], "provenance":finding["provenance"],
        "review_status":finding["review_status"], "linked_evidence":finding["evidence"],
        "linked_queries":finding["query_ids"],
    })
}

fn read_detail(
    state: &State,
    request: &Request,
    scope: &ReviewScope,
    citation: &str,
    draft_sha: &str,
    scope_sha: &str,
) -> Result<Value> {
    ensure!(
        !request.restart
            && !request.add_checks
            && request.snapshot.is_none()
            && request.fields.is_none()
            && request.decode_json.is_empty()
            && request.checks.is_empty()
            && request.resolve_checks.is_empty(),
        "Read one detail with path, detail, offset and expected_detail_sha256 only"
    );
    let id = citation
        .get(1..)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .context("Use a cited Finding or query such as F1 or Q1 for detail")?;
    let content = if citation == format!("F{id}") {
        let finding = scope
            .findings
            .get(&id)
            .filter(|value| !value.is_null())
            .context("Finding detail is unavailable or outside the draft's citations")?;
        serde_json::to_string(finding)?
    } else if citation == format!("Q{id}") && scope.queries.contains(&id) {
        serde_json::to_string(&report::saved_query_evidence(state, id)?)?
    } else {
        anyhow::bail!("Use a Finding or saved query cited by this draft for detail");
    };
    let digest = draft_sha256(&content);
    let offset = request.offset.unwrap_or_default();
    ensure!(
        offset == 0 || request.expected_detail_sha256.is_some(),
        "Continue detail with next_offset and the same detail_sha256 as expected_detail_sha256"
    );
    ensure!(
        request
            .expected_detail_sha256
            .as_deref()
            .is_none_or(|sha| sha == digest),
        "Citation detail changed; reread from offset zero"
    );
    ensure!(
        offset < content.len() && content.is_char_boundary(offset),
        "Detail offset must be a UTF-8 boundary within the selected citation"
    );
    let mut end = content.len().min(offset + DETAIL_BYTES);
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    Ok(
        json!({"path":request.path,"draft_sha256":draft_sha,"review_scope_sha256":scope_sha,
        "citation":citation,"detail_sha256":digest,"format":"json","content":&content[offset..end],
        "offset":offset,"next_offset":(end < content.len()).then_some(end),"total_bytes":content.len()}),
    )
}

fn decoder_applies(field: &str, path: &str) -> bool {
    let escaped;
    let field = if field.starts_with('/') {
        field
    } else {
        escaped = format!("/{}", field.replace('~', "~0").replace('/', "~1"));
        &escaped
    };
    field == path
        || field
            .strip_prefix(path)
            .is_some_and(|tail| tail.starts_with('/'))
}

fn scoped_selection(fields: Vec<String>, decode_json: &[String]) -> Result<Selection> {
    // A decoder used by a check on one record should not affect another
    // record selected only for a different check or for the shared preview.
    let decoders = decode_json
        .iter()
        .filter(|path| fields.iter().any(|field| decoder_applies(field, path)))
        .cloned()
        .collect();
    Selection::with_decode_json(fields, decoders)
}

fn plan_checks(
    evidence: &BTreeSet<i64>,
    fields: &[String],
    decode_json: &[String],
    checks: Vec<FieldCheck>,
) -> Result<BTreeMap<i64, RecordChecks>> {
    ensure!(
        checks.len() <= MAX_CHECKS,
        "Report review accepts up to {MAX_CHECKS} field checks"
    );
    let mut by_record: BTreeMap<i64, Vec<FieldCheck>> = BTreeMap::new();
    for check in checks {
        ensure!(
            check.check_id.is_none_or(|id| id > 0),
            "A field check ID must be positive"
        );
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
            let selection = scoped_selection(names, decode_json)?;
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
    for record in ingest::read_citation_review(conn, &known, cancelled)? {
        let id = record.record_id;
        let mut card = times
            .remove(&id)
            .context("Missing reviewed record timestamps")?;
        card["record_id"] = json!(id);
        card["original_timestamp"] = clipped(&card["original_timestamp"], 128);
        card["source_id"] = json!(record.source_id);
        card["path"] = clipped(&json!(record.path), 256);
        card["offset_space"] = json!(record.offset_space);
        card["byte_offset"] = json!(record.byte_offset);
        card["byte_length"] = json!(record.byte_length);
        card["start_line"] = json!(record.start_line);
        card["end_line"] = json!(record.end_line);
        card["indexed_byte_size"] = json!(record.indexed_byte_size);
        card["verified_byte_size"] = json!(record.verified_byte_size);
        let Value::Object(audit) = serde_json::to_value(evidence_audit(&record))? else {
            unreachable!("Evidence state serializes as an object");
        };
        card.as_object_mut()
            .context("Invalid evidence review card")?
            .extend(audit);
        let content_origin = match (record.original_status, record.materialized) {
            ("verified" | "verified_prefix" | "verified_indexed", false) => "verified_original",
            (_, true) => "cached_excerpt",
            _ => "unavailable",
        };
        card["content_origin"] = json!(content_origin);
        if selection.is_none() {
            card["raw_preview"] = Value::Null;
            if record.payload_available {
                let (preview, next) = evidence_excerpt(&record.raw_message, 0, RAW_PREVIEW_CHARS)?;
                card["raw_preview"] = json!(preview);
                card["raw_preview_truncated"] = json!(
                    next.is_some()
                        || record.truncated
                        || record.byte_length > ingest::MAX_CITATION_REVIEW_RECORD_BYTES
                );
            }
        }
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
            for name in [
                "projection_status",
                "missing_fields",
                "omitted_fields",
                "decode_json_status",
            ] {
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
        if let Some(id) = check.check_id {
            row["check_id"] = json!(id);
        }
        let actual = selected["parsed_fields"].get(&check.field);
        if let Some(actual) = actual {
            if query::has_unsafe_json_integer(actual) {
                row["actual_json"] = json!(actual.to_string());
            } else {
                row["actual"] = actual.clone();
            }
        }
        let decode_status = selected["decode_json_status"]
            .as_object()
            .and_then(|statuses| {
                statuses
                    .iter()
                    .find(|(path, _)| decoder_applies(&check.field, path))
                    .and_then(|(_, status)| status.as_str())
            });
        let status = match actual {
            Some(actual) if actual == &check.equals => "match",
            Some(actual) => {
                let actual_type = json_type(actual);
                let expected_type = json_type(&check.equals);
                if actual_type != expected_type {
                    row["reason"] = json!("type_mismatch");
                    row["actual_type"] = json!(actual_type);
                    row["expected_type"] = json!(expected_type);
                }
                "mismatch"
            }
            None if selected["missing_fields"].as_array().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|name| name.as_str() == Some(check.field.as_str()))
            }) =>
            {
                "missing_field"
            }
            None => {
                let reason = selected["projection_status"]
                    .as_str()
                    .or(decode_status.filter(|status| *status != "decoded"))
                    .unwrap_or("field_omitted");
                row["reason"] = json!(reason);
                match reason {
                    "unavailable" => {
                        row["original_status"] = card["original_status"].clone();
                        "original_unavailable"
                    }
                    "parse_failed" => "parse_failed",
                    "record_not_found" => {
                        row["record_id"] = json!(check.evidence_id);
                        "record_not_found"
                    }
                    _ => "not_checked",
                }
            }
        };
        row["status"] = json!(status);
        if let Some(action) = check_next_action(card, status, row["reason"].as_str(), decode_status)
        {
            row["next_action"] = action;
        }
        results.push(row);
    }
    card["checks"] = json!(results);
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn check_next_action(
    card: &Value,
    status: &str,
    reason: Option<&str>,
    decode_status: Option<&str>,
) -> Option<Value> {
    if status == "missing_field" && decode_status.is_none() {
        let source = card["source_id"].as_i64()?;
        return Some(json!({"tool":"lia_sources","arguments":{"source":source,"schema":true}}));
    }
    if matches!(status, "missing_field" | "parse_failed")
        || matches!(
            reason,
            Some("invalid_json" | "byte_limit" | "record_too_large_for_review_use_lia_read")
        )
    {
        let id = card["record_id"].as_i64()?;
        return Some(json!({"tool":"lia_read","arguments":{"id":format!("E{id}")}}));
    }
    None
}

fn query_card(state: &State, id: i64) -> Result<Value> {
    let saved = match report::saved_query_evidence(state, id) {
        Ok(saved) => saved,
        Err(error) if error.downcast_ref::<StateItemNotFound>().is_some() => {
            return Ok(json!({"status":"not_found"}));
        }
        Err(error) => return Err(error),
    };
    let measurement = &saved["measurement"];
    let mut card = json!({"kind":saved["kind"],"captured_at":saved["captured_at"],"result_count":saved["result_count"],
        "complete":saved["complete"],"omitted":measurement["omitted"],"historical":true,
        "capture_sha256":saved["capture_sha256"]});
    let mut extra = Vec::new();
    for field in ["selector", "source_scope", "inventory_scope", "revision"] {
        let value = &saved[field];
        if value.is_null() {
            continue;
        }
        if serde_json::to_vec(value)?.len() <= 1536 {
            card[field] = value.clone();
        } else {
            extra.push(field);
        }
    }
    match saved["kind"].as_str() {
        Some("count") => {
            card["measurement_basis"] = json!("matched_scope");
            card["records"] = measurement["records"].clone();
            if let Some(patterns) = measurement["patterns"].as_array() {
                let shown = measurement_preview(patterns)?;
                if shown.len() < patterns.len() {
                    extra.push("patterns");
                }
                card["patterns"] = json!(shown);
                card["pattern_count"] = json!(patterns.len());
            }
        }
        Some("group") => {
            card["measurement_basis"] = json!("captured_buckets");
            card.as_object_mut()
                .context("Missing Group review card")?
                .extend(crate::report_measurement::group_capture_fields(measurement));
            card["grouping"] = measurement["grouping"].clone();
            if let Some(groups) = measurement["items"].as_array() {
                let mut shown = measurement_preview(groups)?.to_vec();
                if shown.len() < groups.len() {
                    extra.push("buckets");
                }
                crate::report_measurement::annotate_capture_rows(&mut shown);
                card["buckets"] = json!(shown);
            }
        }
        Some("query") => {
            card["measurement_basis"] = json!("returned_page");
            card["page_offset"] = measurement
                .get("offset")
                .unwrap_or(&saved["selector"]["offset"])
                .clone();
            card["page_after_id"] = saved["selector"]["after_id"].clone();
            card["page_next_offset"] = measurement["next_offset"].clone();
            card["page_next_after_id"] = measurement["next_after_id"].clone();
            card["more_matching_records"] = measurement["truncated"].clone();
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
    if !extra.is_empty() {
        card["details_not_shown"] = json!(extra);
    }
    Ok(card)
}

fn measurement_preview(rows: &[Value]) -> Result<&[Value]> {
    let mut size = 0;
    for (index, row) in rows.iter().enumerate() {
        size += serde_json::to_vec(row)?.len() + 1;
        if size > 3072 {
            return Ok(&rows[..index]);
        }
    }
    Ok(rows)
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
        assert_eq!(cards["F1"]["kind"], "fact");
        assert_eq!(cards["F1"]["body"], "Fixture");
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
                {"field":"/response/code","expected":200,"status":"mismatch","actual":503},
                {"field":"/response/code","expected":"503","status":"mismatch","actual":503,
                    "reason":"type_mismatch","actual_type":"number","expected_type":"string"},
                {"field":"retry","expected":null,"status":"match","actual":null},
                {"field":"missing","expected":null,"status":"missing_field",
                    "next_action":{"tool":"lia_sources","arguments":{"source":1,"schema":true}}},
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
        assert_eq!(cards["E99"]["checks"][0]["record_id"], 99);
        assert_eq!(cards["E99"]["checks"][0]["status"], "record_not_found");
        assert_eq!(cards["E99"]["checks"][0]["reason"], "record_not_found");
        assert_eq!(cards["Q1"]["records"], 1);
        assert_eq!(cards["Q1"]["measurement_basis"], "matched_scope");
        assert_eq!(cards["Q1"]["selector"], json!({"source":1}));
        assert_eq!(value["draft_sha256"], draft_sha256(&markdown));
        assert_eq!(value["unresolved_citations"], 1);
        assert_eq!(value["unpassed_checks"], 5);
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
        assert!(
            item["raw_preview"]
                .as_str()
                .unwrap()
                .starts_with("{\"large\":\"")
        );
        assert_eq!(item["raw_preview_truncated"], true);
        let items = data["items"].as_array().unwrap();
        assert_eq!(
            items.iter().find(|item| item["citation"] == "E2").unwrap()["raw_preview"],
            "carol,denied"
        );
        assert_eq!(
            items.iter().find(|item| item["citation"] == "E3").unwrap()["raw_preview"],
            "job=nightly state=ready"
        );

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

    #[test]
    fn review_previews_an_oversized_record_with_a_utf8_safe_prefix() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("long.log");
        std::fs::write(&original, format!("ordinary {}\n", "界".repeat(46_000)))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[original], &ImportOptions::default())?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let request = serde_json::from_value(json!({"path":"draft.md"}))?;
        let review = read(&conn, &state, request, "See [E1].", &AtomicBool::new(false))?;
        let item = &review["items"][0];
        assert_eq!(item["original_status"], "verified");
        assert_eq!(
            item["raw_preview"],
            format!("ordinary {}", "界".repeat(RAW_PREVIEW_CHARS - 9))
        );
        assert_eq!(item["raw_preview_truncated"], true);
        Ok(())
    }

    #[test]
    fn review_decodes_only_requested_records_and_preserves_evidence_state() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("records.jsonl");
        let verified = json!({"a/b":"{\"status\":200,\"empty\":null,\"exact\":9007199254740993}"});
        let records = format!(
            "{verified}\n{}\n{}\n{}\n",
            json!({"bad":"invalid-json"}),
            json!({"large":serde_json::to_string(&"x".repeat(17 * 1024))?}),
            json!({"status":true})
        );
        std::fs::write(&original, &records)?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&original),
            &ImportOptions::default(),
        )?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let markdown = "Error E123. Compare cited values [E1], [E2], [E3] and [E4].";
        let request: Request = serde_json::from_value(json!({"path":"draft.md",
        "decode_json":["/a~1b","/bad","/large"],"checks":[
            {"evidence_id":1,"field":"/a~1b/status","equals":200},
            {"evidence_id":1,"field":"/a~1b/empty","equals":null},
            {"evidence_id":1,"field":"/a~1b/exact","equals":"9007199254740993"},
            {"evidence_id":1,"field":"/a~1b/unknown","equals":true},
            {"evidence_id":2,"field":"/bad/status","equals":200},
            {"evidence_id":2,"field":"unrelated","equals":true},
            {"evidence_id":3,"field":"/large/status","equals":200},
            {"evidence_id":4,"field":"status","equals":true},
        ]}))?;
        let cancelled = AtomicBool::new(false);
        let reviewed = read(&conn, &state, request.clone(), markdown, &cancelled)?;
        let cards = reviewed["items"].as_array().unwrap();
        assert_eq!(reviewed["references"], 4);
        assert_eq!(
            reviewed["citation_warnings"],
            json!([{ "line":1,"candidate":"E123","suggested":"[E123]" }])
        );
        assert_eq!(cards[0]["decode_json_status"], json!({"/a~1b":"decoded"}));
        assert_eq!(
            cards[0]["checks"],
            json!([
                {"field":"/a~1b/status","expected":200,"status":"match","actual":200},
                {"field":"/a~1b/empty","expected":null,"status":"match","actual":null},
                {"field":"/a~1b/exact","expected":"9007199254740993","status":"mismatch","actual_json":"9007199254740993",
                    "reason":"type_mismatch","actual_type":"number","expected_type":"string"},
                {"field":"/a~1b/unknown","expected":true,"status":"missing_field",
                    "next_action":{"tool":"lia_read","arguments":{"id":"E1"}}},
            ])
        );
        assert_eq!(
            cards[1]["decode_json_status"],
            json!({"/bad":"invalid_json"})
        );
        assert_eq!(cards[1]["checks"][0]["reason"], "invalid_json");
        assert_eq!(cards[1]["checks"][1]["status"], "missing_field");
        assert_eq!(
            cards[2]["decode_json_status"],
            json!({"/large":"byte_limit"})
        );
        assert_eq!(cards[2]["checks"][0]["reason"], "byte_limit");
        assert!(cards[3].get("decode_json_status").is_none());
        assert_eq!(cards[3]["checks"][0]["status"], "match");
        assert_eq!(reviewed["unpassed_checks"], 5);
        let live: EvidenceState = serde_json::from_value(cards[0].clone())?;
        assert!(live.is_verified());
        assert_eq!(
            live.verified_sha256.as_deref(),
            Some(draft_sha256(&records).as_str())
        );
        assert_eq!(live.indexed_sha256, draft_sha256(&records));
        assert_eq!(cards[0]["byte_offset"], 0);
        assert_eq!(cards[0]["byte_length"], verified.to_string().len() + 1);
        assert_eq!(cards[0]["indexed_byte_size"], records.len());
        assert_eq!(cards[0]["verified_byte_size"], records.len());
        assert_eq!(cards[0]["offset_space"], "original");

        let preview = serde_json::from_value(json!({"path":"draft.md","fields":["/a~1b/status"],
            "decode_json":["/a~1b"]}))?;
        assert_eq!(
            read(&conn, &state, preview, markdown, &cancelled)?["items"][0]["parsed_fields"]["/a~1b/status"],
            200
        );
        let unused = serde_json::from_value(json!({"path":"draft.md","fields":["/a~1b/status"],
            "decode_json":["/unknown"]}))?;
        assert!(
            read(&conn, &state, unused, markdown, &cancelled)
                .unwrap_err()
                .to_string()
                .contains("selected preview or check field")
        );

        conn.execute(
            "UPDATE records SET raw_message = ? WHERE id = 1",
            [verified.to_string()],
        )?;
        std::fs::remove_file(&original)?;
        let reviewed = read(&conn, &state, request, markdown, &cancelled)?;
        let cached = &reviewed["items"][0];
        let offline: EvidenceState = serde_json::from_value(cached.clone())?;
        assert!(!offline.is_verified());
        assert!(offline.materialized);
        assert_eq!(offline.original_status, "missing");
        assert_eq!(offline.indexed_sha256, live.indexed_sha256);
        assert_eq!(cached["content_origin"], "cached_excerpt");
        assert_eq!(cached["checks"][0]["status"], "match");
        assert_eq!(reviewed["items"][1]["content_origin"], "unavailable");
        assert_eq!(
            reviewed["items"][1]["checks"][0]["status"],
            "original_unavailable"
        );
        assert_eq!(
            reviewed["items"][1]["checks"][0]["original_status"],
            "missing"
        );
        assert_eq!(reviewed["items"][1]["checks"][0]["reason"], "unavailable");
        Ok(())
    }

    #[test]
    fn targeted_checks_keep_ids_and_disclose_parse_failures() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("records.jsonl");
        std::fs::write(&original, "{\"outcome\":\"ready\"}\nnot valid JSON\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(
            &mut conn,
            &[original],
            &ImportOptions {
                format: Some(ingest::LogFormat::Jsonl),
                ..ImportOptions::default()
            },
        )?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let draft = "Review the exact states in [E1] and [E2].";
        let request =
            serde_json::from_value(json!({"path":"draft.md","add_checks":true,"checks":[
                {"check_id":7,"evidence_id":1,"field":"outcome","equals":"ready"},
                {"check_id":9,"evidence_id":2,"field":"outcome","equals":"ready"}
            ]}))?;
        let result = read(&conn, &state, request, draft, &AtomicBool::new(false))?;
        assert_eq!(result["unpassed_checks"], 1);
        assert_eq!(
            result["items"][0]["checks"][0],
            json!({
                "check_id":7,"field":"outcome","expected":"ready","status":"match","actual":"ready"
            })
        );
        assert_eq!(result["items"][1]["original_status"], "verified");
        assert_eq!(
            result["items"][1]["checks"][0],
            json!({
                "check_id":9,"field":"outcome","expected":"ready","status":"parse_failed","reason":"parse_failed",
                "next_action":{"tool":"lia_read","arguments":{"id":"E2"}}
            })
        );
        assert!(result["items"][0].get("draft_lines").is_none());
        assert!(result.get("next_offset").is_none());
        Ok(())
    }

    #[test]
    fn review_keeps_every_occurrence_and_pages_exact_saved_details() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let buckets = (1..=29)
            .map(|id| {
                json!({
                    "key":"報告".repeat(32), "count":id, "representative_id":id,
                })
            })
            .collect::<Vec<_>>();
        let saved_group = state.save_query(
            "group",
            chrono::Utc::now(),
            29,
            false,
            &json!({
                "selector":{"source":6,"field":"action"},
                "revision":{"max_batch_id":3},
                "measurement":{"start_offset":10,"more_uncaptured_buckets":true,"items":buckets,
                "omitted":{"unavailable_records":2},"inventory_scope":{"complete":false,"stale":1}}
            }),
        )?;
        let saved_page = state.save_query("query", chrono::Utc::now(), 1, true, &json!({
            "selector":{"source":6,"after_id":30},"measurement":{"items":[{"id":31}],"truncated":true,"next_after_id":31}
        }))?;
        let body = "記録の詳しい説明と根拠\n".repeat(232);
        let finding = state.record_model_finding(
            "fact",
            "Observed value",
            &body,
            crate::state::NodeCitations {
                records: &[],
                queries: &[saved_group, saved_page],
            },
            "fixture",
        )?;
        let visible = format!("先頭 [F{finding}] と [F{finding}] [Q{saved_group}]\n\n")
            + &format!("検証 [F{finding}] [Q{saved_group}] [Q{saved_page}]. ").repeat(45);
        let markdown = format!("{visible}\n\n`[F{finding}]`\n\n```\n[Q{saved_group}]\n```\n");
        let expected_occurrences = 3 + 45 * 3;
        let cancelled = AtomicBool::new(false);
        let mut offset = 0;
        let mut markers = BTreeSet::new();
        let mut pages = 0;
        loop {
            let request = serde_json::from_value(json!({"path":"draft.md","offset":offset}))?;
            let page = read(&conn, &state, request, &markdown, &cancelled)?;
            assert_eq!(page["occurrences"], expected_occurrences);
            assert_eq!(page["references"], 3);
            assert_eq!(
                page["review_scope_sha256"],
                scope_sha256(&state, &markdown)?
            );
            assert_eq!(page["unresolved_citations"], 0);
            let items = page["items"].as_array().unwrap();
            assert!(items.len() <= PAGE && !items.is_empty());
            for item in items {
                let citation = item["citation"].as_str().unwrap();
                let lines = if item["review_item"] == "occurrence" {
                    std::slice::from_ref(&item["draft_line"])
                } else {
                    match citation.as_bytes()[0] {
                        b'F' => {
                            assert_eq!(item["kind"], "fact");
                            assert_eq!(item["body_truncated"], true);
                            assert_eq!(item["linked_queries"], json!([saved_group, saved_page]));
                        }
                        b'Q' if citation == format!("Q{saved_group}") => {
                            assert_eq!(item["measurement_basis"], "captured_buckets");
                            assert_eq!(item["captured_buckets"], 29);
                            assert_eq!(item["total_groups"], Value::Null);
                            assert_eq!(
                                item["capture_range"],
                                json!({"start_offset":10,"end_offset":39,
                                "captured_buckets":29,"groups_before":null,"groups_after":null})
                            );
                            assert_eq!(item["buckets"][0]["count"], 1);
                            assert_eq!(item["buckets"][0]["capture_row"], 1);
                            assert_eq!(item["more_uncaptured_buckets"], true);
                            assert_eq!(item["omitted"]["unavailable_records"], 2);
                            assert_eq!(item["inventory_scope"]["stale"], 1);
                        }
                        _ => {
                            assert_eq!(item["measurement_basis"], "returned_page");
                            assert_eq!(item["page_after_id"], 30);
                            assert_eq!(item["page_next_after_id"], 31);
                            assert_eq!(item["more_matching_records"], true);
                            assert_eq!(item["selected_record_ids"], json!([31]));
                        }
                    }
                    item["draft_lines"].as_array().unwrap()
                };
                for line in lines {
                    let start = line["byte_start"].as_u64().unwrap() as usize;
                    let end = line["byte_end"].as_u64().unwrap() as usize;
                    assert!(start < visible.len() && markers.insert(start));
                    assert_eq!(&markdown[start..end], format!("[{citation}]"));
                    assert!(line["line_start"].as_u64().unwrap() <= start as u64);
                    assert!(line["line_end"].as_u64().unwrap() >= end as u64);
                }
            }
            pages += 1;
            let Some(next) = page["next_offset"].as_u64() else {
                break;
            };
            assert_eq!(next as usize, offset + items.len());
            offset = next as usize;
        }
        assert!(pages > 2);
        assert_eq!(markers.len(), expected_occurrences);

        let detail_page = |citation: &str, offset, digest: Option<&str>| -> Result<Value> {
            let request = serde_json::from_value(json!({"path":"draft.md","detail":citation,
                "offset":offset,"expected_detail_sha256":digest}))?;
            read(&conn, &state, request, &markdown, &cancelled)
        };
        let detail = |citation: &str| -> Result<Value> {
            let mut content = String::new();
            let mut offset = 0;
            let mut digest: Option<String> = None;
            loop {
                let page = detail_page(citation, offset, digest.as_deref())?;
                assert_eq!(page["offset"], offset);
                let received = page["detail_sha256"].as_str().unwrap();
                if let Some(expected) = digest.as_deref() {
                    assert_eq!(received, expected);
                }
                content.push_str(page["content"].as_str().unwrap());
                let Some(next) = page["next_offset"].as_u64() else {
                    assert_eq!(
                        content.len(),
                        page["total_bytes"].as_u64().unwrap() as usize
                    );
                    assert_eq!(draft_sha256(&content), received);
                    break;
                };
                offset = next as usize;
                assert_eq!(offset, content.len());
                digest = Some(received.to_string());
            }
            Ok(serde_json::from_str(&content)?)
        };
        let finding_citation = format!("F{finding}");
        assert_eq!(detail(&finding_citation)?["body"], body);
        assert_eq!(
            detail(&format!("Q{saved_group}"))?["measurement"]["items"],
            json!(buckets)
        );
        let first = detail_page(&finding_citation, 0, None)?;
        let original_scope = scope_sha256(&state, &markdown)?;
        state.edit_node(
            finding,
            "finding",
            crate::state::NodeEdit {
                body: Some("changed"),
                ..Default::default()
            },
            "fixture",
            |_| Ok(()),
        )?;
        assert_ne!(scope_sha256(&state, &markdown)?, original_scope);
        assert!(
            detail_page(
                &finding_citation,
                first["next_offset"].as_u64().unwrap() as usize,
                first["detail_sha256"].as_str()
            )
            .unwrap_err()
            .to_string()
            .contains("changed")
        );
        Ok(())
    }
}
