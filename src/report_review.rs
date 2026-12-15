use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    case_files::WORK_SPAN_EDITS,
    ingest,
    projection::{self, EvidenceProjection, Selection},
    query,
    report::{self, CitationWarning, CitationWarningKind, Citations},
    report_identifiers::Identifiers,
    report_measurement::{RenderedReport, ReportPosition},
    report_timeline::{Timeline, TimelineReview},
    runtime::evidence_excerpt,
    state::{State, StateItemNotFound},
};

const PAGE: usize = 16;
const DIRECT_ID_PREVIEW: usize = 64;
const PAGE_BYTES: usize = 14 * 1024;
const PAGE_WITH_WARNINGS_BYTES: usize = 16 * 1024;
// Leave room for the operation envelope below Pi's 24 KiB result limit.
const WARNING_PAGE_BYTES: usize = 22 * 1024;
const DETAIL_BYTES: usize = 2048;
const DRAFT_PREVIEWS: usize = 2;
const OPENING_JSON_BYTES: usize = 1792;
const OPEN_TODOS: usize = 3;
const TODO_TITLE_JSON_BYTES: usize = 112;
const RAW_PREVIEW_CHARS: usize = 256;
const WARNING_PREVIEW: usize = 16;
const OBSERVED_FIELDS: usize = 6;
const OBSERVED_NODES: usize = 32;
const OBSERVED_VALUE_BYTES: usize = 160;
const MAX_FIELDS: usize = 8;
pub(crate) const MAX_CHECKS: usize = 8;

pub(crate) fn validate_check_batch(count: usize, adding: bool) -> Result<()> {
    ensure!(
        !adding || count > 0,
        "No checks supplied. Include checks alongside add_checks:true, with evidence_id, field and equals for each assertion. To inspect the draft without adding checks, send path alone."
    );
    ensure!(
        count <= MAX_CHECKS,
        "Received {count} checks. None applied. Submit the first {MAX_CHECKS} in checks, then submit the rest in batches of up to {MAX_CHECKS} using add_checks:true against the same draft."
    );
    Ok(())
}
const MAX_EXPECTED_BYTES: usize = 256;
const REVIEW_SOURCES: usize = 2;
const FINDING_TIME_BYTES: usize = 1024;
pub(crate) const WARNING_AUDIT_KEY: &str = "_citation_warning_audit";
pub(crate) const MECHANICAL_AUDIT_KEY: &str = "_mechanical_review";

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct WarningAudit {
    pub(crate) total: usize,
    pub(crate) blocking: usize,
    kinds: [String; 4],
    // Offsets count bytes in the exact published body, bound by the review hash.
    rendered_byte_spans_delta: Vec<(usize, usize, usize)>,
}

impl WarningAudit {
    fn new(warnings: &[CitationWarning]) -> Self {
        let mut previous = 0;
        let rendered_byte_spans_delta = warnings
            .iter()
            .map(|warning| {
                let kind = match warning.kind {
                    CitationWarningKind::Bare => 0,
                    CitationWarningKind::Malformed => 1,
                    CitationWarningKind::Range => 2,
                    CitationWarningKind::Group => 3,
                };
                let delta = warning.byte_start - previous;
                previous = warning.byte_start;
                (delta, warning.byte_end - warning.byte_start, kind)
            })
            .collect();
        Self {
            total: warnings.len(),
            blocking: warnings.iter().filter(|warning| warning.blocking).count(),
            kinds: ["bare", "malformed", "range", "group"].map(str::to_owned),
            rendered_byte_spans_delta,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) path: String,
    pub(crate) offset: Option<usize>,
    pub(crate) snapshot: Option<String>,
    pub(crate) detail: Option<String>,
    expected_detail_sha256: Option<String>,
    pub(crate) warning_offset: Option<usize>,
    pub(crate) expected_sha256: Option<String>,
    pub(crate) fields: Option<Vec<String>>,
    pub(crate) no_field_checks_reason: Option<String>,
    #[serde(default)]
    pub(crate) restart: bool,
    #[serde(default)]
    pub(crate) add_checks: bool,
    #[serde(default)]
    pub(crate) recheck: bool,
    #[serde(default)]
    pub(crate) retry_decode: Vec<u64>,
    #[serde(default)]
    pub(crate) decode_json: Vec<String>,
    #[serde(default)]
    pub(crate) checks: Vec<FieldCheck>,
    #[serde(default)]
    pub(crate) resolve_checks: Vec<ResolveCheck>,
    #[serde(skip)]
    pub(crate) verify_all: bool,
}

impl Request {
    pub(crate) fn validate_draft_sha256(&self, draft_sha: &str) -> Result<()> {
        let message = if self.warning_offset.is_some() {
            "The draft changed. Restart citation warnings with warning_offset zero."
        } else if self.recheck {
            "The draft changed. Send only path to obtain current recheck_args."
        } else if !self.retry_decode.is_empty() {
            "The draft changed. Send only path to review the new draft and refresh retry_decode next_args."
        } else {
            "The draft changed. Read its current raw SHA-256 before continuing the review."
        };
        ensure!(
            self.expected_sha256
                .as_deref()
                .is_none_or(|expected| expected == draft_sha),
            message
        );
        Ok(())
    }
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FieldCheck {
    pub(crate) check_id: Option<u64>,
    pub(crate) evidence_id: i64,
    pub(crate) field: Option<String>,
    pub(crate) clock: Option<ReviewClock>,
    role: Option<ClaimRole>,
    equals: Expected,
}

// Declared by the investigator. Core can check the value at a path, but
// cannot determine from its spelling what that field means in a new format.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ClaimRole {
    Actor,
    Target,
    Outcome,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
enum Expected {
    Field { evidence_id: i64, field: String },
    Literal(Value),
}

impl FieldCheck {
    pub(crate) fn comparison(&self) -> Value {
        let mut row = json!({"expected":self.equals});
        if let Some(field) = &self.field {
            row["field"] = json!(field);
        }
        if let Some(clock) = self.clock {
            row["clock"] = json!(clock);
        }
        if let Some(role) = self.role {
            row["role"] = json!(role);
        }
        row
    }

    fn fields(&self) -> impl Iterator<Item = (i64, &String)> {
        let other = match &self.equals {
            Expected::Field { evidence_id, field } => Some((*evidence_id, field)),
            Expected::Literal(_) => None,
        };
        self.field
            .iter()
            .map(|field| (self.evidence_id, field))
            .chain(other)
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewClock {
    OriginalTimestamp,
    LocalTimestamp,
    NormalizedTimestamp,
    TimestampBasis,
}

impl ReviewClock {
    const ALL: [Self; 4] = [
        Self::OriginalTimestamp,
        Self::LocalTimestamp,
        Self::NormalizedTimestamp,
        Self::TimestampBasis,
    ];

    fn key(self) -> &'static str {
        match self {
            Self::OriginalTimestamp => "original_timestamp",
            Self::LocalTimestamp => "local_timestamp",
            Self::NormalizedTimestamp => "normalized_timestamp",
            Self::TimestampBasis => "timestamp_basis",
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolveCheck {
    pub(crate) check_id: u64,
    pub(crate) evidence_id: i64,
    pub(crate) field: Option<String>,
    pub(crate) clock: Option<ReviewClock>,
    pub(crate) reason: String,
    pub(crate) scope: Option<ResolutionScope>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResolutionScope {
    OriginalQuoteOnly,
}

struct RecordChecks {
    selection: Option<Selection>,
    checks: Vec<FieldCheck>,
}

struct CheckInput {
    selected: Value,
    resolved_paths: BTreeMap<String, String>,
    original_time: Option<String>,
    decode_hints: BTreeMap<String, String>,
    encoded_retries: BTreeMap<String, Value>,
    verified_original: bool,
    unparsed_text: Option<String>,
}

impl CheckInput {
    fn path<'a>(&'a self, field: &'a str) -> std::borrow::Cow<'a, str> {
        self.resolved_paths
            .get(field)
            .map_or_else(|| field_pointer(field), |path| path.as_str().into())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct EvidenceState {
    pub(crate) original_status: String,
    pub(crate) indexed_sha256: String,
    pub(crate) verified_sha256: Option<String>,
    pub(crate) materialized: bool,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct MechanicalReview {
    pub(crate) evidence: BTreeMap<i64, EvidenceState>,
    pub(crate) finding_records: BTreeMap<i64, Vec<i64>>,
    pub(crate) timeline: TimelineReview,
    pub(crate) indexed_sources: Option<Value>,
    pub(crate) query_scope: Option<Value>,
    pub(crate) identifier_review: Option<Value>,
    pub(crate) claim_review: Value,
    pub(crate) finding_link_review: Option<Value>,
    pub(crate) missing: Vec<String>,
    pub(crate) checks: Option<Value>,
}

impl EvidenceState {
    pub(crate) fn is_verified(&self) -> bool {
        self.verified_sha256.is_some()
    }
}

pub(crate) fn evidence_audit(record: &ingest::Evidence) -> EvidenceState {
    let authenticated = !record.materialized
        && matches!(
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

pub(crate) struct ReviewScope {
    pub(crate) findings: BTreeMap<i64, Value>,
    pub(crate) evidence: BTreeSet<i64>,
    pub(crate) queries: BTreeSet<i64>,
}

impl ReviewScope {
    pub(crate) fn read(state: &State, citations: &Citations) -> Result<Self> {
        let mut budget = report::CitationBudget::default();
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
            if !finding.is_null() {
                budget.stored(&report::finding_snapshot(id, &finding))?;
            }
            scope.evidence.extend(ids(&finding["evidence"]));
            scope.queries.extend(ids(&finding["query_ids"]));
            scope.findings.insert(id, finding);
        }
        Ok(scope)
    }

    pub(crate) fn sha256(&self) -> Result<String> {
        let dependencies = serde_json::to_vec(&(&self.findings, &self.evidence, &self.queries))?;
        Ok(format!("{:x}", Sha256::digest(dependencies)))
    }

    fn verify(
        &self,
        conn: &Connection,
        state: &State,
        markdown: &str,
        citations: &Citations,
        cancelled: &AtomicBool,
    ) -> Result<(MechanicalReview, Value)> {
        let mut timeline = Timeline::scan(markdown, citations);
        timeline.scan_findings(&self.findings);
        let mut identifiers = Identifiers::scan(markdown, citations, &self.findings);
        // A compact cross-check for citations outside the visible preview page.
        // Omit whole entries when full so a shortened selector cannot change its meaning.
        let mut entries = serde_json::Map::new();
        let mut omitted = 0;
        const INDEX_BYTES: usize = 3500;
        let mut remaining = INDEX_BYTES;
        let mut include =
            |label: String, mut value: Value, timestamp: Option<&str>| -> Result<()> {
                let mut size = label.len() + 4 + serde_json::to_vec(&value)?.len();
                if size <= remaining {
                    if let Some(time) = timestamp.filter(|t| t.len() <= remaining - size) {
                        let extra =
                            r#","original_timestamp":"#.len() + serde_json::to_vec(time)?.len();
                        if size + extra <= remaining {
                            value["original_timestamp"] = json!(time);
                            size += extra;
                        }
                    }
                    entries.insert(label, value);
                    remaining -= size;
                } else {
                    omitted += 1;
                }
                Ok(())
            };
        let mut missing = self
            .findings
            .iter()
            .filter(|(_, value)| value.is_null())
            .map(|(&id, _)| Citation::Finding(id).label())
            .collect::<Vec<_>>();
        let record_ids = self.evidence.iter().copied().collect::<Vec<_>>();
        let mut budget = report::CitationBudget::default();
        let mut evidence = BTreeMap::new();
        let mut source_ids = BTreeSet::new();
        let mut known = Vec::new();
        let mut timestamps = BTreeMap::new();
        let mut time_bytes = INDEX_BYTES;
        for batch in record_ids.chunks(ingest::CITATION_METADATA_BATCH) {
            let records = query::citation_times(conn, batch)?;
            for &id in batch {
                let Some(row) = records.get(&id) else {
                    missing.push(Citation::Evidence(id).label());
                    continue;
                };
                known.push(id);
                timeline.observe(id, row);
                if let Some(time) = row["original_timestamp"].as_str()
                    && !time.is_empty()
                    && time.len() <= time_bytes
                {
                    time_bytes -= time.len();
                    timestamps.insert(id, time.to_owned());
                }
            }
        }
        let sample_bytes = identifiers
            .sample_bytes()
            .max(crate::report_claims::SAMPLE_BYTES);
        let samples = ingest::read_citation_spans(conn, &known, sample_bytes, cancelled)?;
        let claim_review = crate::report_claims::Ledger::inspect(
            conn,
            state,
            markdown,
            citations,
            self,
            &samples,
            &BTreeSet::new(),
        )?
        .preview();
        for record in samples {
            source_ids.insert(record.source_id);
            let audit = evidence_audit(&record);
            if sample_bytes > 0
                && audit.is_verified()
                && !record.truncated
                && record.payload_available
            {
                identifiers.observe(record.record_id, &record.raw_message);
            }
            budget.stored(&audit)?;
            evidence.insert(record.record_id, audit);
            include(
                Citation::Evidence(record.record_id).label(),
                json!({
                    "source_id":record.source_id,
                    "file":std::path::Path::new(&record.path).file_name().and_then(|s|s.to_str()),
                    "start_line":record.start_line, "end_line":record.end_line
                }),
                timestamps.get(&record.record_id).map(String::as_str),
            )?;
        }
        // Preserve Q/F links on the final add_checks response too. The Q
        // cards may be many preview pages away from the Finding they support.
        let mut links = BTreeMap::new();
        for (finding_id, finding) in &self.findings {
            for q in ids(&finding["query_ids"]) {
                links
                    .entry(q)
                    .or_insert_with(Vec::new)
                    .push(format!("F{finding_id}"));
            }
        }
        let mut measures = serde_json::Map::new();
        let mut selectors = BTreeMap::new();
        let mut zero_counts = 0;
        let mut time_bounded = 0;
        let mut measure_bytes = 1280usize;
        for &id in &self.queries {
            let label = Citation::Query(id).label();
            match report::saved_query_evidence(state, id) {
                Ok(query) => {
                    budget.capture(&query)?;
                    let basis = crate::report_measurement::measurement_basis(
                        query["kind"].as_str().unwrap_or_default(),
                        &query["measurement"],
                    );
                    let mut summary = json!({"kind":query["kind"],"complete":query["complete"],
                        "selector_json":serde_json::to_string(&query["selector"])?});
                    summary[basis] = query["result_count"].clone();
                    if basis == "page_rows" {
                        summary["more_matching_records"] =
                            query["measurement"]["truncated"].clone();
                    }
                    let zero = crate::report_measurement::zero_for_selector(&query);
                    zero_counts += usize::from(zero);
                    let mut item = json!({"complete":query["complete"],"zero_for_selector":zero});
                    item[basis] = query["result_count"].clone();
                    if basis == "observed_groups" {
                        for key in ["matching_records", "total_groups", "excluded_records"] {
                            if let Some(n) = query["measurement"][key].as_u64() {
                                item[key] = json!(n);
                            }
                        }
                    }
                    if ["from", "to", "local_from", "local_to"]
                        .iter()
                        .any(|key| query["selector"][key].is_string())
                    {
                        time_bounded += 1;
                        item["time_bounded"] = json!(true);
                    }
                    if let Some(findings) = links.get(&id) {
                        item["findings"] = json!(findings.iter().take(6).collect::<Vec<_>>());
                        if findings.len() > 6 {
                            item["more_findings"] = json!(findings.len() - 6);
                        }
                    }
                    if summary["selector_json"]
                        .as_str()
                        .is_some_and(|s| s.len() <= 240)
                    {
                        item["selector"] = query["selector"].clone();
                    } else {
                        item["selector_omitted"] = json!(true);
                    }
                    if let Some(left) =
                        measure_bytes.checked_sub(label.len() + 4 + item.to_string().len())
                    {
                        measures.insert(label.clone(), item);
                        measure_bytes = left;
                    }
                    include(label, summary, None)?;
                    if citations.ids.queries.contains(&id) {
                        let mut bounds = json!({});
                        for key in ["within", "interval", "local_interval", "id"] {
                            if !query["selector"][key].is_null() {
                                bounds[key] = json!(true);
                            }
                        }
                        for key in ["from", "to", "local_from", "local_to"] {
                            if let Some(bound) = query["selector"][key].as_str() {
                                bounds[key] = json!(bound);
                            }
                        }
                        selectors.insert(id, bounds);
                    }
                }
                Err(error) if error.is::<StateItemNotFound>() => missing.push(label),
                Err(error) => return Err(error),
            }
        }
        let finding_records = self
            .findings
            .iter()
            .map(|(&id, finding)| (id, ids(&finding["evidence"])))
            .filter(|(_, records)| !records.is_empty())
            .collect();
        let candidates = crate::report_counts::review(state, markdown, &self.queries)?;
        let mut review =
            MechanicalReview {
                evidence,
                claim_review,
                identifier_review: identifiers.finish(&self.evidence, &finding_records),
                finding_link_review: crate::report_links::review(markdown, citations, &self.findings),
                finding_records,
                timeline: timeline.finish(),
                indexed_sources: review_source_bounds(conn, &source_ids)?,
                query_scope: (!self.queries.is_empty() || candidates.is_some()).then(|| json!({
                    "complete_zero_counts":zero_counts, "omitted":self.queries.len()-measures.len(),
                    "queries":measures,
                    "time_bounded_queries":time_bounded,
                    "guidance":if time_bounded > 0 {
                        "Time filters exclude the upper bound and later records. Check whether a material outcome falls outside a narrow window. Search distinctive values across the authorized period before deferring to other sources. A negative claim needs a complete zero count for the exact selector. Inspect omitted Q details with lia_case_state."
                    } else {
                        "Check each negative claim against a complete zero count for that exact subject, event and interval. Pages and positive totals cannot establish absence. Inspect omitted Q details with lia_case_state."
                    }
                })),
                missing,
                checks: None,
            };
        if let (Some(scope), Some(items)) = (&mut review.query_scope, candidates) {
            scope["count_candidates"] = items;
        }
        if let Some(scope) = &mut review.query_scope
            && let Some(warnings) =
                crate::report_period::query_warnings(markdown, citations, &selectors)
        {
            scope["period_warnings"] = warnings;
        }
        Ok((review, json!({"entries":entries, "omitted":omitted})))
    }
}

// These are whole indexed sources behind the E references, including those
// linked through Findings. A saved query or a focused review can be narrower.
fn review_source_bounds(conn: &Connection, sources: &BTreeSet<i64>) -> Result<Option<Value>> {
    if sources.is_empty() {
        return Ok(None);
    }
    let ids: Vec<_> = sources.iter().copied().take(REVIEW_SOURCES).collect();
    let rows = query::indexed_source_bounds(conn, &ids)?;
    Ok(Some(json!({
        "scope":"whole_index_of_cited_records",
        "items":rows, "omitted_sources":sources.len() - rows.len(),
        "guidance":"Use min/max for a full indexed period. Compare known with records. Check other sources with lia_sources timeline. For subsets use the corresponding Q. Keep local clocks separate."
    })))
}

#[cfg(test)]
fn scope_sha256(state: &State, markdown: &str) -> Result<String> {
    ReviewScope::read(state, &Citations::scan(markdown))?.sha256()
}

#[derive(Default)]
struct DraftLocations {
    count: usize,
    previews: Vec<Value>,
}

pub(crate) fn read(
    conn: &Connection,
    state: &State,
    request: Request,
    draft: &str,
    rendered: &RenderedReport<'_>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let draft_sha = draft_sha256(draft);
    request.validate_draft_sha256(&draft_sha)?;
    let markdown = rendered.markdown.as_ref();
    let citations = Citations::scan(markdown);
    if let Some(offset) = request.warning_offset {
        return read_warning_page(&request, &draft_sha, rendered, &citations, offset);
    }
    let scope = ReviewScope::read(state, &citations)?;
    let scope_sha = scope.sha256()?;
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
        validate_check_batch(request.checks.len(), true)?;
    }
    let fields = request.fields.unwrap_or_default();
    ensure!(
        fields.len() <= MAX_FIELDS,
        "Report review accepts up to {MAX_FIELDS} selected fields"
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
    let read_checks = |plan| {
        read_check_cards(
            conn,
            plan,
            &draft_sha,
            &scope_sha,
            cancelled,
            (rendered, &citations, &scope),
        )
    };
    if request.add_checks {
        return read_checks(checks);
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
    let card_offset = offset.min(all.len());
    let requested = &all[card_offset..all.len().min(card_offset + PAGE)];
    let requested_labels = requested
        .iter()
        .map(|id| id.label())
        .collect::<BTreeSet<_>>();
    let mut locations = BTreeMap::<String, DraftLocations>::new();
    let mut occurrences = 0;
    let mut extra = 0;
    let mut additional = Vec::new();
    let skip = offset.saturating_sub(all.len());
    for (label, line) in citations.review_occurrences(markdown) {
        let location = locations.entry(label.clone()).or_default();
        location.count += 1;
        occurrences += 1;
        if location.count <= DRAFT_PREVIEWS {
            if !requested_labels.contains(&label) {
                continue;
            }
            location.previews.push(with_position(
                &line,
                line.byte_start..line.byte_end,
                rendered,
            )?);
        } else {
            if extra >= skip && additional.len() < PAGE {
                additional.push((
                    label,
                    with_position(&line, line.byte_start..line.byte_end, rendered)?,
                ));
            }
            extra += 1;
        }
    }
    let total = all.len() + extra;
    ensure!(
        offset == 0 || offset < total,
        "Review offset is outside the citation and occurrence list"
    );
    let page_ids = requested
        .iter()
        .filter_map(|entry| match *entry {
            Citation::Evidence(id) => Some(id),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut records = record_cards(conn, page_ids, selection.as_ref(), &checks, true, cancelled)?;
    // Batch the bounded chronology alongside the Finding, even if its E cards
    // are on later pages. This reads index metadata only.
    let linked_ids = requested
        .iter()
        .filter_map(|entry| match entry {
            Citation::Finding(id) => Some(ids(&scope.findings[id]["evidence"])),
            _ => None,
        })
        .flat_map(|records| records.into_iter().take(PAGE))
        .collect::<BTreeSet<_>>();
    let linked_times = query::citation_times(conn, &linked_ids.into_iter().collect::<Vec<_>>())?;

    let mut items = Vec::new();
    let mut bytes = 0;
    let mut unresolved = 0;
    let mut unpassed = 0;
    for citation in requested.iter().copied() {
        let label = citation.label();
        let mut card = match citation {
            Citation::Finding(id) => {
                let mut card = finding_card(&scope.findings[&id], &linked_times);
                if card["body_truncated"] == true {
                    card["detail_args"] =
                        json!({"path":request.path, "detail":label, "expected_sha256":draft_sha});
                }
                card
            }
            Citation::Evidence(id) => records.remove(&id).unwrap_or_else(|| {
                let mut card = json!({"status":"not_found"});
                if let Some(plan) = checks.get(&id) {
                    attach_checks(&mut card, &plan.checks, &BTreeMap::new());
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
    let mut direct = json!({});
    let mut omitted = serde_json::Map::new();
    for (kind, ids) in [
        ("evidence", &citations.ids.evidence),
        ("findings", &citations.ids.findings),
        ("queries", &citations.ids.queries),
    ] {
        direct[kind] = json!(ids.iter().take(DIRECT_ID_PREVIEW).collect::<Vec<_>>());
        if ids.len() > DIRECT_ID_PREVIEW {
            omitted.insert(kind.to_owned(), json!(ids.len() - DIRECT_ID_PREVIEW));
        }
    }
    let mut result = json!({"path":request.path,"draft_sha256":draft_sha,"draft_revision_sha256":draft_sha,"review_scope_sha256":scope_sha,
        "direct_citations":direct,
        "references":all.len(),"occurrences":occurrences,"review_items":total,
        "offset":offset,"next_offset":(next < total).then_some(next),"items":items,
        "unresolved_citations":unresolved,"unpassed_checks":unpassed,
        "review":"Check E sources and Q filters against the draft. Cite a saved count for totals including zero. Use preview_next_args or detail for an F or Q."});
    if requested.iter().any(|c| matches!(c, Citation::Finding(_))) {
        result["finding_review"] = json!(
            "Compare each saved claim with linked_original_times, its evidence and the draft. Read truncated bodies with detail. Correct stale Findings with lia_edit_node, link counts to query_ids and review again."
        );
    }
    if !omitted.is_empty() {
        result["direct_citations_omitted"] = Value::Object(omitted);
        result["direct_citation_guidance"] = json!(
            "ID previews are abbreviated. Use preview_next_args for further cards as needed. Direct citations show draft_lines."
        );
    }
    if offset == 0 {
        let budget = PAGE_WITH_WARNINGS_BYTES.saturating_sub(serde_json::to_vec(&result)?.len());
        add_warning_page(
            &mut result,
            &request.path,
            &draft_sha,
            rendered,
            citations.warnings(),
            None,
            budget,
        )?;
        if !citations.warnings().is_empty() {
            result[WARNING_AUDIT_KEY] =
                serde_json::to_value(WarningAudit::new(citations.warnings()))?;
        }
        // Keep the model's self-check outside the citation and warning budgets.
        // Open tasks and uncited items do not affect the evidence hash or publication decision.
        result["investigation_review"] = investigation_review(state, markdown, &citations, &scope);
        // Keep the concrete edits visible even if Pi drops the opening preview.
        if let Some(period) = rendered.generated_range() {
            result["rendered_changes"]["investigation_time_range"] = json!(period);
        }
        if rendered.section_numbers_corrected > 0 {
            result["rendered_changes"]["section_numbers_corrected"] =
                json!(rendered.section_numbers_corrected);
        }
    }
    if request.verify_all {
        let (mut checked, index) = scope.verify(conn, state, markdown, &citations, cancelled)?;
        if let Some(sources) = &mut checked.indexed_sources
            && let Some(warning) = crate::report_period::review(markdown, sources)
        {
            sources["period_warning"] = warning;
        }
        // A saved measurement can expand into many lines. Only suggest edits
        // against the physical draft, never the generated Markdown coordinates.
        let lines = report::physical_line_starts(markdown);
        let mut row_budget = if checked.timeline.mismatched > 0 {
            // Preserve the line-mapping allowance for narrative warnings.
            crate::report_timeline::PREVIEW_BYTES
                .saturating_sub(serde_json::to_vec(&checked.timeline)?.len())
                .saturating_sub(32 * checked.timeline.timestamp_warnings.len())
        } else {
            0
        };
        for issue in checked
            .timeline
            .issues
            .iter_mut()
            .chain(&mut checked.timeline.timestamp_warnings)
            .chain(
                checked.claim_review["issues"]
                    .as_array_mut()
                    .into_iter()
                    .flatten(),
            )
            .chain(
                checked
                    .identifier_review
                    .as_mut()
                    .and_then(|review| review["items"].as_array_mut())
                    .into_iter()
                    .flatten(),
            )
            .chain(
                checked
                    .finding_link_review
                    .as_mut()
                    .and_then(|review| review["items"].as_array_mut())
                    .into_iter()
                    .flatten(),
            )
            .chain(
                checked
                    .query_scope
                    .as_mut()
                    .into_iter()
                    .filter_map(Value::as_object_mut)
                    .flatten()
                    .filter(|(key, _)| {
                        matches!(key.as_str(), "period_warnings" | "count_candidates")
                    })
                    .filter_map(|(_, warnings)| warnings["items"].as_array_mut())
                    .flatten(),
            )
            .chain(
                checked
                    .indexed_sources
                    .as_mut()
                    .and_then(|sources| sources.get_mut("period_warning")),
            )
        {
            let Some(line) = issue["line"].as_u64().and_then(|n| n.checked_sub(1)) else {
                continue;
            };
            if let Some(&start) = lines.get(line as usize)
                && let Some(ch) = markdown[start..].chars().next()
                && let Some(ReportPosition::Draft {
                    line,
                    line_start,
                    line_end,
                    ..
                }) = rendered.position(start..start + ch.len_utf8())
            {
                issue["draft_line"] = json!(line);
                if issue["reason"] == "timestamp_mismatch" && row_budget > 64 {
                    // Include the claim alongside the conflicting clock. Charge
                    // the escaped text plus both JSON keys against Pi's preview.
                    let row = &draft[line_start..line_end];
                    let preview = review_prefix(row, (row_budget - 64).min(384));
                    issue["draft_row"] = json!(preview);
                    issue["draft_row_truncated"] = json!(preview.len() < row.len());
                    row_budget = row_budget.saturating_sub(serde_json::to_vec(preview)?.len() + 48);
                }
            }
        }
        result["citation_index"] = index;
        if !checks.is_empty() {
            checked.checks = Some(read_checks(checks)?);
        }
        result[MECHANICAL_AUDIT_KEY] = serde_json::to_value(checked)?;
    }
    Ok(result)
}

fn investigation_review(
    state: &State,
    markdown: &str,
    citations: &Citations,
    scope: &ReviewScope,
) -> Value {
    let opening = review_prefix(markdown, OPENING_JSON_BYTES);
    let mut review = json!({
        "rendered_opening": opening,
        "opening_truncated": opening.len() < markdown.len(),
        "guidance": "Check the summary against the evidence. Use lia_case_state for open tasks and uncited examples relevant to your objective. Match counts to exact search scope. Separate follow-up needing outside evidence."
    });
    match state.saved_reference_scope(&citations.ids, &scope.queries) {
        Ok(saved) => review["saved_scope"] = saved,
        Err(_) => review["saved_scope_unavailable"] = json!(true),
    }
    let Ok((mut tasks, next)) = state.open_todos(OPEN_TODOS, 0) else {
        review["open_todos_unavailable"] = json!(true);
        return review;
    };
    for task in &mut tasks {
        let title = task["title"].as_str().unwrap_or_default();
        let prefix = review_prefix(title, TODO_TITLE_JSON_BYTES);
        *task = json!({
            "id": task["id"], "status": task["status"],
            "title": prefix, "title_truncated": prefix.len() < title.len(),
        });
    }
    review["open_todos"] = Value::Array(tasks);
    review["more_open_todos"] = json!(next.is_some());
    review
}

// Return a literal UTF-8 prefix, budgeting for escapes on the JSON wire.
fn review_prefix(text: &str, mut remaining: usize) -> &str {
    for (offset, ch) in text.char_indices() {
        let cost = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            '\0'..='\u{1f}' => 6,
            _ => ch.len_utf8(),
        };
        if cost > remaining {
            return &text[..offset];
        }
        remaining -= cost;
    }
    text
}

fn with_position(
    item: &impl Serialize,
    span: Range<usize>,
    rendered: &RenderedReport<'_>,
) -> Result<Value> {
    let mut value = serde_json::to_value(item)?;
    value["rendered_line"] = value["line"].clone();
    if let Some(position) = rendered.position(span) {
        let position = serde_json::to_value(position)?;
        if position["kind"] == "draft" {
            value["draft_line"] = position["line"].clone();
            value["byte_offset"] = position["byte_start"].clone();
        }
        value["position"] = position;
    }
    Ok(value)
}

fn read_warning_page(
    request: &Request,
    draft_sha: &str,
    rendered: &RenderedReport<'_>,
    citations: &Citations,
    offset: usize,
) -> Result<Value> {
    ensure!(
        offset == 0 || request.expected_sha256.is_some(),
        "Continue citation warnings with the returned citation_warning_next_args"
    );
    let mut page = json!({"path":request.path,"draft_sha256":draft_sha,"draft_revision_sha256":draft_sha,
        "reviewed_markdown_sha256":draft_sha256(&rendered.markdown)});
    if !citations.warnings().is_empty() {
        page["citation_repair"] = citation_repair(&request.path, draft_sha);
    }
    let budget = WARNING_PAGE_BYTES.saturating_sub(serde_json::to_vec(&page)?.len());
    add_warning_page(
        &mut page,
        &request.path,
        draft_sha,
        rendered,
        citations.warnings(),
        Some(offset),
        budget,
    )?;
    Ok(page)
}

pub(crate) fn citation_repair(path: &str, draft_sha: &str) -> Value {
    json!({"tool":"lia_work_write","arguments":{"path":path,"expected_sha256":draft_sha},
        "instruction":"Check each candidate in context. Leave ordinary labels alone. Batch confirmed proposed_fix objects or explicit byte_offset and references pairs in citation_fixes. Resolve blocking warnings and review the edited draft."})
}

fn add_warning_page(
    page: &mut Value,
    path: &str,
    draft_sha: &str,
    rendered: &RenderedReport<'_>,
    warnings: &[CitationWarning],
    warning_offset: Option<usize>,
    budget: usize,
) -> Result<()> {
    let offset = warning_offset.unwrap_or(0);
    ensure!(
        offset == 0 || offset < warnings.len(),
        "Warning offset is outside the citation warnings"
    );
    let mut shown = Vec::new();
    let continuation = warning_args(path, draft_sha, warnings.len());
    let mut remaining = budget.saturating_sub(256 + serde_json::to_vec(&continuation)?.len());
    // An ordinary review shares its budget with evidence cards. An explicit
    // warning page can instead carry a full batch of actionable draft offsets.
    let limit = if warning_offset.is_some() {
        WORK_SPAN_EDITS
    } else {
        WARNING_PREVIEW
    };
    for warning in warnings.iter().skip(offset).take(limit) {
        let span = warning.byte_start..warning.byte_end;
        let mut item = match rendered.position(span.clone()) {
            Some(ReportPosition::Draft {
                line, byte_start, ..
            }) if warning_offset.is_some() => {
                json!({"kind":warning.kind, "candidate":warning.candidate, "blocking":warning.blocking,
                    "line":warning.line, "draft_line":line, "byte_offset":byte_start})
            }
            _ => with_position(warning, span, rendered)?,
        };
        if warning.candidate.len() != warning.byte_end - warning.byte_start {
            item["candidate_truncated"] = json!(true);
        }
        if warning.is_finding_label() {
            item["guidance"] = json!(report::FINDING_LABEL_GUIDANCE);
        }
        if let Some(offset) = item["byte_offset"].as_u64()
            && let Some(references) = warning.suggested_references()
        {
            item["proposed_fix"] = json!({"byte_offset":offset,"references":references});
        }
        let bytes = serde_json::to_vec(&item)?.len() + 1;
        if bytes > remaining {
            break;
        }
        remaining -= bytes;
        shown.push(item);
    }
    let next = offset + shown.len();
    page["citation_warning_summary"] = warning_summary(
        warnings.len(),
        shown.len(),
        warnings.iter().filter(|warning| warning.blocking).count(),
    );
    if !shown.is_empty() {
        page["citation_warnings"] = json!(shown);
        page["citation_warning_offset"] = json!(offset);
    }
    if next < warnings.len() {
        page["citation_warning_next_args"] = warning_args(path, draft_sha, next);
    }
    if warning_offset.is_some() {
        page["citation_warning_remaining"] = json!(warnings.len() - next);
    }
    Ok(())
}

pub(crate) fn warning_summary(total: usize, shown: usize, blocking: usize) -> Value {
    json!({"total":total,"shown":shown,"omitted":total - shown,"blocking":blocking})
}

pub(crate) fn warning_args(path: &str, draft_sha: &str, offset: usize) -> Value {
    json!({"path":path,"warning_offset":offset,"expected_sha256":draft_sha})
}

fn check_failures(card: &Value) -> usize {
    card["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|check| check["status"] != "match")
        .count()
}

// Check an observation while the source is still in view. This receipt belongs
// to the write operation. It never contributes checks to a later report draft.
pub(crate) fn check_observation(
    conn: &Connection,
    records: &[i64],
    checks: Vec<FieldCheck>,
    decoders: &[String],
    cancelled: &AtomicBool,
) -> Result<Value> {
    if checks.is_empty() {
        ensure!(
            decoders.is_empty(),
            "decode_json requires checks on a Finding"
        );
        return Ok(Value::Null);
    }
    let cited = records.iter().copied().collect::<BTreeSet<_>>();
    for check in &checks {
        ensure!(
            check.check_id.is_none() && check.clock.is_none(),
            "Finding checks use field and equals. Omit clock and check_id."
        );
    }
    crate::state::require_check_evidence(
        &cited,
        checks
            .iter()
            .flat_map(|check| check.fields().map(|(id, _)| id)),
    )?;
    let count = checks.len();
    let plan = plan_checks(&cited, &[], decoders, checks)?;
    let cards = record_cards(
        conn,
        plan.keys().copied().collect(),
        None,
        &plan,
        false,
        cancelled,
    )?;
    let mut matched = Vec::new();
    let mut failures = Vec::new();
    for id in plan.keys() {
        let card = cards
            .get(id)
            .with_context(|| format!("E{id} is unavailable. Finding not saved."))?;
        ensure!(
            card["content_origin"] == "verified_original",
            "Finding not saved. E{id} requires a verified original for field checks."
        );
        for row in card["checks"].as_array().into_iter().flatten() {
            if row["status"] != "match" {
                let mut failure =
                    json!({"evidence_id":id, "field":row["field"], "status":row["status"]});
                for key in [
                    "role",
                    "actual",
                    "compared_actual",
                    "reason",
                    "failed_side",
                    "decode_json_hints",
                ] {
                    if let Some(v) = row.get(key).filter(|v| v.to_string().len() <= 128) {
                        failure[key] = v.clone();
                    }
                }
                failures.push(failure);
                continue;
            }
            let mut args =
                json!({"evidence_id":id, "field":row["field"], "equals":row["expected"]});
            if let Some(role) = row.get("role") {
                args["role"] = role.clone();
            }
            matched.push(args);
        }
    }
    ensure!(
        failures.is_empty(),
        "Finding not saved. {} of {count} checks failed. Read the original fields and correct or qualify the claim. First failures: {}",
        failures.len(),
        json!(&failures[..failures.len().min(2)])
    );
    ensure!(
        matched.len() == count,
        "Incomplete checks. Finding not saved."
    );
    let mut result = json!({"checks":matched});
    if !decoders.is_empty() {
        result["decode_json"] = json!(decoders);
    }
    Ok(result)
}

// A value present in an appendix or a second claim must not mask an
// unsupported value on the actual timeline row. Missing text is advisory:
// a citation need not restate every field of the original.
fn annotate_literals(
    id: i64,
    checks: &mut [Value],
    rendered: &RenderedReport<'_>,
    citations: &Citations,
    scope: &ReviewScope,
) {
    let markdown = rendered.markdown.as_ref();
    let direct = format!("E{id}");
    let lines = std::cell::LazyCell::new(|| {
        let mut labels = BTreeSet::from([direct.clone()]);
        for (finding, node) in &scope.findings {
            if ids(&node["evidence"]).contains(&id) {
                labels.insert(format!("F{finding}"));
            }
        }
        let mut lines = BTreeMap::new();
        for (label, at) in citations.review_occurrences(markdown) {
            if labels.contains(&label) {
                let row = lines
                    .entry(at.line)
                    .or_insert((at.line_start..at.line_end, None));
                if label == direct
                    && let Some(ReportPosition::Draft { line, .. }) =
                        rendered.position(at.byte_start..at.byte_end)
                {
                    row.1 = Some(line);
                }
            }
        }
        lines
    });
    for check in checks {
        if check["status"] != "match"
            || !check["field"].is_string()
            || check["matches_original_time"] == true
        {
            continue;
        }
        let Some(literal) = check["expected"].as_str().filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        let mut found = false;
        let mut missing = 0;
        let mut examples = Vec::new();
        for (&line, (span, draft)) in lines.iter() {
            if markdown[span.clone()].contains(literal) {
                found = true;
            } else if let Some(draft) = draft {
                missing += 1;
                let table = markdown[span.clone()].matches('|').take(2).count() == 2;
                if examples.len() < 3 || table {
                    examples.push((!table, line, draft));
                    examples.sort_unstable();
                    examples.truncate(3);
                }
            }
        }
        if check["role"].is_string() {
            check["role_literal_in_cited_line"] = json!(found);
        }
        if missing != 0 {
            let items: Vec<_> = examples.into_iter()
                .map(|(plain, line, draft)| json!({"line":line,"draft_line":draft,"table_row":!plain}))
                .collect();
            check["literal_gaps"] = json!({"total":missing,"items":items});
        }
    }
}

fn read_check_cards(
    conn: &Connection,
    checks: BTreeMap<i64, RecordChecks>,
    draft_sha: &str,
    scope_sha: &str,
    cancelled: &AtomicBool,
    (rendered, citations, scope): (&RenderedReport<'_>, &Citations, &ReviewScope),
) -> Result<Value> {
    let mut cards = record_cards(
        conn,
        checks.keys().copied().collect(),
        None,
        &checks,
        false,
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
            attach_checks(&mut card, &plan.checks, &BTreeMap::new());
            card
        });
        card["citation"] = json!(format!("E{id}"));
        card["review_item"] = json!("citation");
        if let Some(checks) = card["checks"].as_array_mut() {
            annotate_literals(id, checks, rendered, citations, scope);
        }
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

fn finding_card(finding: &Value, times: &HashMap<i64, Value>) -> Value {
    if finding.is_null() {
        return json!({"status":"not_found"});
    }
    let body = clipped(&finding["body"], 640);
    let mut card = json!({
        "kind":finding["kind"], "title":clipped(&finding["title"],192), "body":body,
        "body_truncated":body != finding["body"], "provenance":finding["provenance"],
        "review_status":finding["review_status"], "linked_evidence":finding["evidence"],
        "linked_queries":finding["query_ids"],
    });
    let records = ids(&finding["evidence"]);
    if !records.is_empty() {
        let mut preview = serde_json::Map::new();
        let mut remaining = FINDING_TIME_BYTES;
        for id in records.iter().take(PAGE) {
            let Some(row) = times.get(id) else { continue };
            if let Some(time) = row["original_timestamp"]
                .as_str()
                .filter(|t| !t.is_empty() && t.len() <= MAX_EXPECTED_BYTES)
            {
                let label = format!("E{id}");
                let entry = json!({"source_id":row["source_id"],"time":time});
                // Escaping can expand an original timestamp. Omit whole entries
                // so a cut-off offset or fractional part cannot change its meaning.
                if let Some(left) = remaining.checked_sub(label.len() + 4 + entry.to_string().len())
                {
                    remaining = left;
                    preview.insert(label, entry);
                }
            }
        }
        card["linked_times_not_shown"] = json!(records.len() - preview.len());
        card["linked_original_times"] = Value::Object(preview);
    }
    card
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

pub(crate) fn field_pointer(field: &str) -> std::borrow::Cow<'_, str> {
    if field.starts_with('/') {
        field.into()
    } else {
        format!("/{}", field.replace('~', "~0").replace('/', "~1")).into()
    }
}

pub(crate) fn decoder_applies(field: &str, path: &str) -> bool {
    let field = field_pointer(field);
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
    let selection = Selection::with_decode_json(fields, decoders);
    if crate::architecture::enabled("checks") {
        selection.map_err(|error| anyhow::anyhow!(
            "Review rejected the selector (invalid_selector). {error}. Inspect the exact key or JSON Pointer in lia_read before retrying."
        ))
    } else {
        selection
    }
}

fn plan_checks(
    evidence: &BTreeSet<i64>,
    fields: &[String],
    decode_json: &[String],
    checks: Vec<FieldCheck>,
) -> Result<BTreeMap<i64, RecordChecks>> {
    ensure!(
        decode_json.len() <= projection::MAX_DECODE_JSON_PATHS,
        "Select at most {} JSON-string decode paths",
        projection::MAX_DECODE_JSON_PATHS
    );
    ensure!(
        decode_json.iter().all(|path| fields
            .iter()
            .chain(
                checks
                    .iter()
                    .flat_map(FieldCheck::fields)
                    .map(|(_, field)| field)
            )
            .any(|field| decoder_applies(field, path))),
        "Every JSON-string decode path must be a selected preview or check field or its ancestor"
    );
    validate_check_batch(checks.len(), false)?;
    let mut by_record: BTreeMap<i64, Vec<FieldCheck>> = BTreeMap::new();
    let mut selected = BTreeMap::<i64, Vec<String>>::new();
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
            check.field.is_some() != check.clock.is_some(),
            "Select one field or clock for each check"
        );
        if check.role.is_some() {
            ensure!(
                check.field.is_some()
                    && matches!(&check.equals, Expected::Literal(v)
                    if !v.is_null() && !v.as_str().is_some_and(|s| s.trim().is_empty())),
                "A role needs a field and a nonempty literal value. Compare linked identifiers in a separate check without role."
            );
        }
        match &check.equals {
            Expected::Field { evidence_id, field } => {
                ensure!(
                    check
                        .field
                        .as_deref()
                        .is_some_and(|name| *evidence_id != check.evidence_id
                            || field_pointer(name) != field_pointer(field)),
                    "Compare two distinct fields on the same record or fields on two cited records"
                );
                ensure!(
                    evidence.contains(evidence_id),
                    "Comparison evidence E{evidence_id} is outside the draft's citations"
                );
                by_record.entry(*evidence_id).or_default();
            }
            Expected::Literal(value) => ensure!(
                !value.is_object()
                    && !value.is_array()
                    && !query::has_unsafe_json_integer(value)
                    && serde_json::to_vec(value)?.len() <= MAX_EXPECTED_BYTES,
                "Expected field values must be JSON scalars of at most {MAX_EXPECTED_BYTES} bytes with safe integers, or an object with evidence_id and field"
            ),
        }
        for (id, field) in check.fields() {
            let names = selected.entry(id).or_default();
            if !names.contains(field) {
                names.push(field.clone());
            }
        }
        by_record.entry(check.evidence_id).or_default().push(check);
    }
    by_record
        .into_iter()
        .map(|(id, checks)| {
            let mut names = selected.remove(&id).unwrap_or_default();
            for name in fields {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
            let selection = (!names.is_empty())
                .then(|| scoped_selection(names, decode_json))
                .transpose()?;
            Ok((id, RecordChecks { selection, checks }))
        })
        .collect()
}

fn record_cards(
    conn: &Connection,
    ids: Vec<i64>,
    selection: Option<&Selection>,
    checks: &BTreeMap<i64, RecordChecks>,
    show_preview: bool,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Value>> {
    // The other side of an equality check may be outside this preview page.
    let mut needed = ids.iter().copied().collect::<BTreeSet<_>>();
    for id in &ids {
        if let Some(plan) = checks.get(id) {
            needed.extend(
                plan.checks
                    .iter()
                    .flat_map(FieldCheck::fields)
                    .map(|(id, _)| id),
            );
        }
    }
    let ids = needed.into_iter().collect::<Vec<_>>();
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
    let mut projections = BTreeMap::new();
    let mut reviewed = Vec::with_capacity(known.len());
    for chunk in known.chunks(ingest::MAX_EVIDENCE_IDS) {
        reviewed.extend(ingest::read_citation_review(conn, chunk, cancelled)?);
    }
    for record in reviewed {
        let id = record.record_id;
        let mut card = times
            .remove(&id)
            .context("Missing reviewed record timestamps")?;
        card["record_id"] = json!(id);
        card["normalized_timestamp"] = card["timestamp"].clone();
        let basis = match (
            card["original_timestamp"].as_str(),
            card["normalized_timestamp"].as_str(),
        ) {
            (Some(original), Some(indexed)) if original.len() <= MAX_EXPECTED_BYTES => projector
                .parser_for(conn, record.source_id)?
                .indexed_timestamp_basis(original, indexed),
            _ => "unknown",
        };
        card["timestamp_basis"] = json!(basis);
        let original = clipped(&card["original_timestamp"], 128);
        if original != card["original_timestamp"] {
            card["original_timestamp_truncated"] = json!(true);
            card["original_timestamp"] = original;
        }
        card["source_id"] = json!(record.source_id);
        card["path"] = clipped(&json!(record.path), 256);
        card["offset_space"] = json!(record.offset_space);
        card["byte_offset"] = json!(record.byte_offset);
        card["byte_length"] = json!(record.byte_length);
        card["start_line"] = json!(record.start_line);
        card["end_line"] = json!(record.end_line);
        card["indexed_byte_size"] = json!(record.indexed_byte_size);
        card["verified_byte_size"] = json!(record.verified_byte_size);
        let state = evidence_audit(&record);
        let content_origin = if state.is_verified() {
            "verified_original"
        } else if state.materialized {
            "cached_excerpt"
        } else {
            "unavailable"
        };
        let Value::Object(audit) = serde_json::to_value(state)? else {
            unreachable!("Evidence state serializes as an object");
        };
        card.as_object_mut()
            .context("Invalid evidence review card")?
            .extend(audit);
        card["content_origin"] = json!(content_origin);
        if show_preview {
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
        let selection = plan.and_then(|plan| plan.selection.as_ref()).or(selection);
        let mut selected = Value::Null;
        let mut resolved_paths = BTreeMap::new();
        let mut decode_hints = BTreeMap::new();
        let mut encoded_retries = BTreeMap::new();
        let mut unparsed_text = None;
        if show_preview || selection.is_some() {
            let parsed = if record.byte_length > ingest::MAX_CITATION_REVIEW_RECORD_BYTES {
                Err("record_too_large_for_review_use_lia_read")
            } else {
                projector.fields(conn, &record)?
            };
            selected = match (&parsed, selection) {
                (Ok(fields), Some(selection)) => {
                    let (result, paths) = selection.project_with_paths(fields)?;
                    resolved_paths = paths;
                    result
                }
                (Err(status), _) => projection::unavailable(status),
                (Ok(_), None) => Value::Null,
            };
            // A quote can acknowledge a limitation in extraction. Never use
            // the preview, a cached excerpt, or lossy or partial record text.
            if crate::architecture::enabled("checks")
                && plan.is_some()
                && content_origin == "verified_original"
                && record.payload_available
                && !record.truncated
                && record.raw_message.len() <= MAX_EXPECTED_BYTES + QUOTE_CONTEXT_BYTES
                && !record.raw_message.contains(char::REPLACEMENT_CHARACTER)
                && (matches!(&parsed, Err("parse_failed"))
                    || matches!(&parsed, Ok(Value::Object(map)) if map.is_empty()))
            {
                unparsed_text = Some(record.raw_message.clone());
            }
            if plan.is_some()
                && let Ok(fields) = &parsed
            {
                if content_origin == "verified_original" {
                    encoded_retries = projection::encoded_retries(fields, &selected, id);
                }
                for field in selected["missing_fields"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    if let Some(path) = missing_decoder(fields, &selected, field) {
                        decode_hints.insert(field.to_owned(), path.to_owned());
                    }
                }
            }
            if show_preview {
                attach_available_fields(&mut card, id, &parsed, &selected)?;
            }
        }
        if show_preview && selection.is_some() {
            let values = &selected["parsed_fields"];
            if query::has_unsafe_json_integer(values) {
                card["parsed_fields_json"] = json!(values.to_string());
            } else {
                card["parsed_fields"] = values.clone();
            }
            for name in [
                "projection_status",
                "missing_fields",
                "ambiguous_fields",
                "omitted_fields",
                "decode_json_status",
                "field_hint",
            ] {
                if let Some(value) = selected.get(name) {
                    card[name] = value.clone();
                }
            }
        }
        if plan.is_some() {
            projections.insert(
                id,
                CheckInput {
                    selected,
                    resolved_paths,
                    original_time: card["original_timestamp"]
                        .as_str()
                        .filter(|s| !s.is_empty() && card["original_timestamp_truncated"] != true)
                        .map(str::to_owned),
                    decode_hints,
                    encoded_retries,
                    verified_original: content_origin == "verified_original",
                    unparsed_text,
                },
            );
        }
        records.insert(id, card);
    }
    for (id, plan) in checks {
        if !plan.checks.is_empty()
            && let Some(card) = records.get_mut(id)
        {
            attach_checks(card, &plan.checks, &projections);
        }
    }
    Ok(records)
}

fn attach_available_fields(
    card: &mut Value,
    id: i64,
    parsed: &std::result::Result<Value, &str>,
    selected: &Value,
) -> Result<()> {
    let clocks = ReviewClock::ALL
        .into_iter()
        .filter(|clock| {
            !card[clock.key()].is_null()
                && (*clock != ReviewClock::OriginalTimestamp
                    || card["original_timestamp_truncated"] != true)
        })
        .map(|clock| json!({"clock":clock,"check":{"evidence_id":id,"clock":clock}}))
        .collect::<Vec<_>>();
    card["clock_checks"] = json!(clocks);
    let Ok(parsed) = parsed else {
        if let Err(status) = parsed {
            card["available_fields_status"] = json!(status);
        }
        return Ok(());
    };
    let mut fields = selected["parsed_fields"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.clone(), value))
        .take(OBSERVED_FIELDS + 1)
        .collect::<Vec<_>>();
    let mut remaining = OBSERVED_NODES;
    observe_fields(parsed, "", 0, &mut remaining, &mut fields);
    if fields.len() > OBSERVED_FIELDS || remaining == 0 {
        card["available_fields_sampled"] = json!(true);
        card["source_schema"] =
            json!({"tool":"lia_sources","arguments":{"source":card["source_id"],"schema":true}});
    }
    fields.truncate(OBSERVED_FIELDS);
    let rows = fields
        .into_iter()
        .map(|(field, value)| {
            let mut row = json!({"field":field,"type":json_type(value),"scope":"reviewed_record"});
            if !value.is_object() && !value.is_array() {
                row["check"] = json!({"evidence_id":id,"field":field});
            }
            let encoded = serde_json::to_string(value)?;
            if encoded.len() > OBSERVED_VALUE_BYTES {
                row["value_omitted"] = json!(true);
            } else if query::has_unsafe_json_integer(value) {
                row["value_json"] = json!(encoded);
            } else {
                row["value"] = value.clone();
            }
            Ok(row)
        })
        .collect::<Result<Vec<_>>>()?;
    card["available_fields"] = json!(rows);
    Ok(())
}

fn observe_fields<'a>(
    value: &'a Value,
    parent: &str,
    depth: usize,
    remaining: &mut usize,
    fields: &mut Vec<(String, &'a Value)>,
) {
    if *remaining == 0 || fields.len() > OBSERVED_FIELDS || depth > 12 {
        return;
    }
    *remaining -= 1;
    let mut observe = |key: &str, child: &'a Value| {
        if *remaining == 0 || fields.len() > OBSERVED_FIELDS {
            return;
        }
        *remaining -= 1;
        let escaped = key.replace('~', "~0").replace('/', "~1");
        let pointer = format!("{parent}/{escaped}");
        if pointer.len() > 256 {
            return;
        }
        if child.is_object() || child.is_array() {
            observe_fields(child, &pointer, depth + 1, remaining, fields);
        } else {
            let name = if parent.is_empty()
                && value.is_object()
                && !key.is_empty()
                && !key.starts_with('/')
            {
                key.to_owned()
            } else {
                pointer
            };
            if !fields.iter().any(|(previous, _)| *previous == name) {
                fields.push((name, child));
            }
        }
    };
    for (key, child) in value.as_object().into_iter().flatten().take(OBSERVED_NODES) {
        observe(key, child);
    }
    for (index, child) in value
        .as_array()
        .into_iter()
        .flatten()
        .take(OBSERVED_NODES)
        .enumerate()
    {
        observe(&index.to_string(), child);
    }
}

fn decode_status<'a>(selected: &'a Value, field: &str) -> Option<&'a str> {
    selected["decode_json_status"]
        .as_object()?
        .iter()
        .filter(|(path, _)| decoder_applies(field, path))
        .max_by_key(|(path, _)| path.len())
        .and_then(|(_, status)| status.as_str())
}

// A string can hide a path segment. Suggest the boundary without parsing
// unrequested data, guessing a value, or reinterpreting literal field names.
fn missing_decoder<'a>(fields: &Value, selected: &Value, field: &'a str) -> Option<&'a str> {
    if !field.starts_with('/') {
        return None;
    }
    // The projection can also see inside explicitly decoded parents. Its
    // sampled hint may refer to a sibling, so require a strict ancestor.
    let hints = selected["field_hint"]["possible_json_strings"].as_array();
    field
        .match_indices('/')
        .skip(1)
        .map(|(i, _)| &field[..i])
        .find(|&path| {
            selected["decode_json_status"].get(path).is_none()
                && (hints.is_some_and(|paths| paths.iter().any(|hint| hint == path))
                    || fields.pointer(path).is_some_and(projection::looks_encoded))
        })
}

fn listed_field(selected: &Value, list: &str, field: &str) -> bool {
    selected[list]
        .as_array()
        .is_some_and(|names| names.iter().any(|name| name == field))
}

const QUOTE_CONTEXT_BYTES: usize = 96;

// Accept a whole record or a unique sentence at a record boundary. Keep
// every omitted byte visible, including any qualification after the quote.
fn quote_span(text: &str, expected: &Value) -> Option<Value> {
    let quote = expected.as_str()?;
    if quote.trim().is_empty() || quote.trim() != quote {
        return None;
    }
    let start = text.find(quote)?;
    let end = start + quote.len();
    if start != text.rfind(quote)? {
        return None;
    }
    let mut span = json!({"record_byte_start":start,"record_byte_end_exclusive":end});
    if text != quote {
        if !quote.ends_with(['.', '!', '?']) || !quote.contains(char::is_whitespace) {
            return None;
        }
        let (name, context) = if start == 0 && text[end..].starts_with(char::is_whitespace) {
            ("omitted_suffix", &text[end..])
        } else if end == text.len()
            && text[..start].ends_with(char::is_whitespace)
            && chrono::DateTime::parse_from_rfc3339(text[..start].trim()).is_ok()
        {
            ("omitted_prefix", &text[..start])
        } else {
            return None;
        };
        if serde_json::to_string(context).ok()?.len() > QUOTE_CONTEXT_BYTES {
            return None;
        }
        span[name] = json!(context);
    }
    Some(span)
}

fn attach_checks(card: &mut Value, checks: &[FieldCheck], projections: &BTreeMap<i64, CheckInput>) {
    let missing = projection::unavailable("record_not_found");
    let mut results = Vec::with_capacity(checks.len());
    for check in checks {
        let mut row = check.comparison();
        let selected = projections
            .get(&check.evidence_id)
            .map_or(&missing, |input| &input.selected);
        if let Some(id) = check.check_id {
            row["check_id"] = json!(id);
        }
        let (actual, field) = if let Some(clock) = check.clock {
            row["actual_origin"] = json!("indexed_clock");
            let actual = card.get(clock.key()).filter(|value| {
                !value.is_null()
                    && (clock != ReviewClock::OriginalTimestamp
                        || card["original_timestamp_truncated"] != true)
            });
            (actual, None)
        } else {
            let field = check
                .field
                .as_deref()
                .expect("validated field check has one target");
            if let Some(path) = projections
                .get(&check.evidence_id)
                .and_then(|p| p.resolved_paths.get(field))
            {
                row["resolved_field"] = json!(path);
            }
            (selected["parsed_fields"].get(field), Some(field))
        };
        if let Some(actual) = actual {
            if query::has_unsafe_json_integer(actual) {
                row["actual_json"] = json!(actual.to_string());
            } else {
                row["actual"] = actual.clone();
            }
        }
        let decode_status = field.and_then(|name| decode_status(selected, name));
        let status = match (actual, &check.equals) {
            (Some(_), _)
                if check.role.is_some() && !projections[&check.evidence_id].verified_original =>
            {
                row["reason"] = json!("role_requires_verified_original");
                "original_unavailable"
            }
            (Some(actual), Expected::Field { evidence_id, field }) => compare_fields(
                &projections[&check.evidence_id],
                actual,
                *evidence_id,
                field,
                projections.get(evidence_id),
                &mut row,
            ),
            (Some(actual), Expected::Literal(expected))
                if check_matches(check, actual, expected) =>
            {
                "match"
            }
            (Some(actual), Expected::Literal(expected)) => {
                let actual_type = json_type(actual);
                let expected_type = json_type(expected);
                if actual_type != expected_type {
                    row["reason"] = json!("type_mismatch");
                    row["actual_type"] = json!(actual_type);
                    row["expected_type"] = json!(expected_type);
                }
                "mismatch"
            }
            (None, _)
                if field.is_some_and(|name| listed_field(selected, "missing_fields", name)) =>
            {
                "missing_field"
            }
            (None, _)
                if field.is_some_and(|name| listed_field(selected, "ambiguous_fields", name)) =>
            {
                row["reason"] = json!("ambiguous_field");
                row["next_action"] = json!(
                    "Multiple array items match. Inspect the original and use a unique selector or a verified index."
                );
                "not_checked"
            }
            (None, _) => {
                let reason = if check.clock.is_some() && card["status"] != "not_found" {
                    if check.clock == Some(ReviewClock::OriginalTimestamp)
                        && card["original_timestamp_truncated"] == true
                    {
                        "original_timestamp_truncated"
                    } else {
                        "clock_unavailable"
                    }
                } else {
                    selected["projection_status"]
                        .as_str()
                        .or(decode_status.filter(|status| *status != "decoded"))
                        .unwrap_or("field_omitted")
                };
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
        // Source fields may repeat the indexed clock under arbitrary names.
        // Keep those checks in the journal without inflating evidence coverage.
        if status == "match" && field.is_some() {
            let repeats_time = |id| {
                projections
                    .get(&id)
                    .and_then(|p| p.original_time.as_deref())
                    .is_some_and(|time| actual.and_then(Value::as_str) == Some(time))
            };
            if repeats_time(check.evidence_id) {
                row["matches_original_time"] = json!(true);
            }
            if let Expected::Field { evidence_id, .. } = check.equals
                && repeats_time(evidence_id)
            {
                row["compared_matches_original_time"] = json!(true);
            }
        }
        if status == "missing_field" || row["reason"] == "missing_field" {
            suggest_decoders(check, projections, &mut row);
        }
        if matches!(status, "missing_field" | "parse_failed")
            && check.role.is_none()
            && field.is_some_and(|s| {
                !s.trim_start_matches('/').is_empty()
                    && !s.strip_prefix('/').unwrap_or(s).contains('/')
            })
            && let Some(text) = projections
                .get(&check.evidence_id)
                .and_then(|p| p.unparsed_text.as_deref())
            && let Some(span) = quote_span(text, &row["expected"])
        {
            row["original_quote"] = span;
        }
        if row.get("next_action").is_none()
            && let Some(action) =
                check_next_action(card, status, row["reason"].as_str(), decode_status)
        {
            row["next_action"] = action;
        }
        results.push(row);
    }
    card["checks"] = json!(results);
}

fn suggest_decoders(check: &FieldCheck, projections: &BTreeMap<i64, CheckInput>, row: &mut Value) {
    // The same record may occur on both sides of a comparison.
    let failed_side = usize::from(row["failed_side"] == "expected");
    let mut hints = BTreeSet::new();
    for (side, (id, name)) in check.fields().enumerate() {
        let Some(input) = projections.get(&id) else {
            continue;
        };
        let Some(path) = input.decode_hints.get(name) else {
            if side == failed_side
                && let Some(args) = input.encoded_retries.get(name)
            {
                row["reason"] = json!("possible_encoded_field");
                row["next_action"] = json!({"tool":"lia_read","arguments":args});
            }
            continue;
        };
        hints.insert(path);
        if side == failed_side {
            row["reason"] = json!("decode_json_required");
            let mut paths = input.selected["decode_json_status"]
                .as_object()
                .into_iter()
                .flat_map(|map| map.keys())
                .filter(|parent| decoder_applies(name, parent))
                .collect::<Vec<_>>();
            if paths.len() < projection::MAX_DECODE_JSON_PATHS {
                paths.push(path);
                row["next_action"] = json!({"tool":"lia_read","arguments":{
                    "id":format!("E{id}"),"fields":[name],"decode_json":paths
                }});
            }
        }
    }
    if row["reason"] == "decode_json_required" {
        row["decode_json_hints"] = json!(hints);
    }
}

fn compare_fields(
    lhs: &CheckInput,
    actual: &Value,
    evidence_id: i64,
    field: &str,
    rhs: Option<&CheckInput>,
    row: &mut Value,
) -> &'static str {
    let Some(rhs) = rhs else {
        row["reason"] = json!("comparison_record_not_found");
        return "not_checked";
    };
    if !lhs.verified_original || !rhs.verified_original {
        row["reason"] = json!("comparison_requires_verified_originals");
        return "original_unavailable";
    }
    if let Some(path) = rhs.resolved_paths.get(field) {
        row["compared_resolved_field"] = json!(path);
    }
    if std::ptr::eq(lhs, rhs)
        && lhs.path(row["field"].as_str().expect("field comparison")) == rhs.path(field)
    {
        row["reason"] = json!("same_field");
        row["next_action"] = json!(
            "The two selectors resolve to the same field. Choose a distinct field or record."
        );
        return "not_checked";
    }
    let other = &rhs.selected;
    let Some(value) = other["parsed_fields"].get(field) else {
        let reason = if listed_field(other, "ambiguous_fields", field) {
            "ambiguous_field"
        } else if listed_field(other, "missing_fields", field) {
            "missing_field"
        } else {
            other["projection_status"]
                .as_str()
                .or(decode_status(other, field).filter(|status| *status != "decoded"))
                .unwrap_or("field_omitted")
        };
        row["reason"] = json!(reason);
        row["failed_side"] = json!("expected");
        row["next_action"] =
            json!({"tool":"lia_read","arguments":{"id":format!("E{evidence_id}")}});
        return "not_checked";
    };
    if query::has_unsafe_json_integer(value) {
        row["compared_actual_json"] = json!(value.to_string());
    } else {
        row["compared_actual"] = value.clone();
    }
    if [actual, value].iter().any(|v| {
        v.is_null()
            || v.is_object()
            || v.is_array()
            || v.as_str().is_some_and(|s| s.trim().is_empty())
            || query::has_unsafe_json_integer(v)
    }) {
        row["reason"] = json!("comparison_requires_nonempty_safe_scalars");
        return "not_checked";
    }
    if actual == value {
        "match"
    } else {
        row["reason"] = json!(if json_type(actual) != json_type(value) {
            "type_mismatch"
        } else {
            "different_values"
        });
        "mismatch"
    }
}

fn check_matches(check: &FieldCheck, actual: &Value, expected: &Value) -> bool {
    if actual == expected {
        return true;
    }
    let (Some(actual), Some(expected)) = (actual.as_str(), expected.as_str()) else {
        return false;
    };
    match check.clock {
        Some(ReviewClock::NormalizedTimestamp) => chrono::DateTime::parse_from_rfc3339(actual)
            .ok()
            .zip(chrono::DateTime::parse_from_rfc3339(expected).ok())
            .is_some_and(|(actual, expected)| actual == expected),
        Some(ReviewClock::LocalTimestamp) => {
            let parse = |value: &str| {
                value.parse::<chrono::NaiveDateTime>().ok().or_else(|| {
                    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S%.f").ok()
                })
            };
            parse(actual)
                .zip(parse(expected))
                .is_some_and(|(actual, expected)| actual == expected)
        }
        _ => false,
    }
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
            Some(
                "invalid_json"
                    | "byte_limit"
                    | "record_too_large_for_review_use_lia_read"
                    | "original_timestamp_truncated"
            )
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
    let basis = crate::report_measurement::measurement_basis(
        saved["kind"].as_str().unwrap_or_default(),
        measurement,
    );
    let mut card = json!({"kind":saved["kind"],"measurement_basis":basis,"captured_at":saved["captured_at"],"result_count":saved["result_count"],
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
            card["records"] = measurement["records"].clone();
            if let Some(bounds) = measurement.get("time_bounds") {
                card["time_bounds"] = bounds.clone();
            }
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

    fn read(
        conn: &Connection,
        state: &State,
        request: Request,
        draft: &str,
        cancelled: &AtomicBool,
    ) -> Result<Value> {
        let rendered = crate::report_measurement::render_with_map(state, draft)?;
        super::read(conn, state, request, draft, &rendered, cancelled)
    }

    #[test]
    fn first_page_shows_rendered_claims_and_open_tasks_without_altering_verification() -> Result<()>
    {
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let state = State::open(std::path::Path::new(":memory:"))?;
        state.save_query(
            "count",
            chrono::Utc::now(),
            3,
            true,
            &json!({"selector":{},"revision":{},"measurement":{"records":3}}),
        )?;
        let draft = "# Review\n\n| Investigation outcome | Undetermined |\n\n## 1. Executive Summary\n\n{{lia:count Q1}}\n";
        let inspect = || {
            let mut request: Request = serde_json::from_value(json!({"path":"draft.md"}))?;
            request.verify_all = true;
            read(&conn, &state, request, draft, &AtomicBool::new(false))
        };
        let mut original = inspect()?;
        let review = original["investigation_review"].take();
        let opening = review["rendered_opening"].as_str().unwrap();
        assert_eq!(opening, crate::report_measurement::render(&state, draft)?);
        assert!(opening.contains("Matching records: 3 [Q1]."));
        assert_eq!(review["opening_truncated"], false);
        assert_eq!(review["open_todos"], json!([]));

        state.record_finding("fact", "Unrelated finding", "Other objective", &[99])?;
        state.save_query("group", chrono::Utc::now(), 1, false, &json!({}))?;
        let pending = state.record_todo("Check later activity", "Private notes", None)?;
        let active = state.record_todo("Confirm scope", "", None)?;
        state.set_todo_status(active, "in_progress", None)?;
        let done = state.record_todo("Resolved", "", None)?;
        state.set_todo_status(done, "completed", Some("Checked"))?;
        let mut updated = inspect()?;
        let review = updated["investigation_review"].take();
        assert_eq!(
            review["open_todos"],
            json!([
                {"id":active,"status":"in_progress","title":"Confirm scope","title_truncated":false},
                {"id":pending,"status":"pending","title":"Check later activity","title_truncated":false}
            ])
        );
        assert_eq!(review["more_open_todos"], false);
        assert_eq!(
            review["saved_scope"],
            json!({
                "findings":{"saved":1,"uncited":1,"uncited_examples":["F1"]},
                "aggregates":{"saved":2,"uncited":1,"uncited_examples":["Q2"],"via_findings_only":0}
            })
        );
        assert!(!review.to_string().contains("Unrelated finding"));
        assert_eq!(updated, original);
        Ok(())
    }

    #[test]
    fn investigation_review_bounds_json_escapes_and_preserves_literal_utf8_prefixes() -> Result<()>
    {
        let state = State::open(std::path::Path::new(":memory:"))?;
        let title = "€\n\"\u{1}\\".repeat(48);
        for _ in 0..=OPEN_TODOS {
            state.record_todo(&title, "", None)?;
            state.record_entity("sample", "Excluded entity", "", &[])?;
            state.record_finding("fact", "Uncited", "", &[1])?;
            state.save_query("count", chrono::Utc::now(), 0, true, &json!({}))?;
            state.save_query("query", chrono::Utc::now(), 1, true, &json!({}))?;
        }
        let markdown = format!("# Café\r\n{}", title.repeat(20));
        let citations = Citations::scan(&markdown);
        let scope = ReviewScope::read(&state, &citations)?;
        let review = investigation_review(&state, &markdown, &citations, &scope);
        assert!(serde_json::to_vec(&review)?.len() <= 3 * 1024);
        let saved = &review["saved_scope"];
        assert_eq!(saved["findings"]["uncited"], 4);
        assert_eq!(
            saved["findings"]["uncited_examples"],
            json!(["F8", "F6", "F4"])
        );
        assert_eq!(saved["aggregates"]["uncited"], 4);
        assert_eq!(
            saved["aggregates"]["uncited_examples"],
            json!(["Q7", "Q5", "Q3"])
        );
        assert_eq!(review["opening_truncated"], true);
        let opening = review["rendered_opening"].as_str().unwrap();
        assert!(markdown.starts_with(opening) && !opening.is_empty());
        assert_eq!(review["more_open_todos"], true);
        let tasks = review["open_todos"].as_array().unwrap();
        assert_eq!(tasks.len(), OPEN_TODOS);
        for task in tasks {
            assert_eq!(task["title_truncated"], true);
            let prefix = task["title"].as_str().unwrap();
            assert!(title.starts_with(prefix) && !prefix.is_empty());
        }
        Ok(())
    }

    #[test]
    fn unlinked_finding_titles_never_suggest_an_unverified_link() -> Result<()> {
        let state = State::open(std::path::Path::new(":memory:"))?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let draft = "# Summary\n\n**F7 — Unexpected change.**";
        for args in [
            json!({"path":"draft.md"}),
            json!({"path":"draft.md","warning_offset":0}),
        ] {
            let page = read(
                &conn,
                &state,
                serde_json::from_value(args)?,
                draft,
                &AtomicBool::new(false),
            )?;
            assert_eq!(page["citation_warning_summary"]["blocking"], 1);
            let warning = &page["citation_warnings"][0];
            assert_eq!(warning["candidate"], "F7");
            assert_eq!(warning["draft_line"], 3);
            assert_eq!(warning["guidance"], report::FINDING_LABEL_GUIDANCE);
            assert!(warning.get("proposed_fix").is_none());
        }
        Ok(())
    }

    #[test]
    fn warning_batch_covers_many_explicit_ids_without_expanding_ranges() -> Result<()> {
        let state = State::open(std::path::Path::new(":memory:"))?;
        let draft = format!(
            "{}{}[E5–E9] [E1, 2] [E1, E1] [{}]",
            "Ordinary label E12345.\n".repeat(54),
            "Context (E12345, F23456, Q34567).\n".repeat(24),
            (100_000..100_020)
                .map(|n| format!("E{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let rendered = crate::report_measurement::render_with_map(&state, &draft)?;
        let citations = Citations::scan(&draft);
        let request = serde_json::from_value(json!({"path":"draft.md","warning_offset":0}))?;
        let page = read_warning_page(&request, &draft_sha256(&draft), &rendered, &citations, 0)?;
        assert!(serde_json::to_vec(&page)?.len() <= WARNING_PAGE_BYTES);
        assert_eq!(page["citation_warning_remaining"], 0);
        assert!(page.get("citation_warning_next_args").is_none());
        let warnings = page["citation_warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 82);
        assert_eq!(warnings[0]["blocking"], false);
        assert_eq!(warnings[54]["blocking"], true);
        assert_eq!(warnings[54]["draft_line"], 55);
        assert_eq!(
            warnings[54]["proposed_fix"],
            json!({"byte_offset":draft.find("(E12345").unwrap(),"references":["E12345","F23456","Q34567"]})
        );
        assert!(
            warnings[78..]
                .iter()
                .all(|item| item.get("proposed_fix").is_none())
        );
        assert_eq!(warnings[81]["candidate_truncated"], true);
        Ok(())
    }

    #[test]
    fn large_warning_lists_page_once_per_offset_with_bounded_bytes() -> Result<()> {
        let state = State::open(std::path::Path::new(":memory:"))?;
        let draft = "Mention [E12345678901, F98765432101, Q12345678901].\n".repeat(300);
        let rendered = crate::report_measurement::render_with_map(&state, &draft)?;
        let citations = Citations::scan(&draft);
        let mut args = json!({"path":"draft.md","warning_offset":0});
        let mut seen = 0;
        loop {
            let request: Request = serde_json::from_value(args)?;
            assert_eq!(request.warning_offset, Some(seen));
            let page =
                read_warning_page(&request, &draft_sha256(&draft), &rendered, &citations, seen)?;
            assert!(serde_json::to_vec(&page)?.len() <= WARNING_PAGE_BYTES);
            let shown = page["citation_warnings"].as_array().unwrap();
            assert!((1..=WORK_SPAN_EDITS).contains(&shown.len()));
            for warning in shown {
                seen += 1;
                assert_eq!(warning["draft_line"], seen);
            }
            assert_eq!(page["citation_warning_remaining"], 300 - seen);
            let Some(next) = page.get("citation_warning_next_args") else {
                break;
            };
            args = next.clone();
        }
        assert_eq!(seen, 300);
        Ok(())
    }

    #[test]
    fn warnings_page_and_map_only_editable_offsets_to_original_draft() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let conn = Connection::open_in_memory()?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let query = state.save_query(
            "count",
            chrono::Utc::now(),
            2,
            true,
            &json!({"measurement":{"records":2,"patterns":[{"pattern":"fixture","records":2}]}}),
        )?;
        let draft = format!(
            "# Café:\r\n\r\n{{{{lia:table Q{query} rows=1}}}}\r\n\r\n{}\r\n[E20–E22] [F7, Q9] `E80`\r\n",
            "Error E123. ".repeat(17)
        );
        let cancelled = AtomicBool::new(false);
        let page = read(
            &conn,
            &state,
            serde_json::from_value(json!({"path":"draft.md"}))?,
            &draft,
            &cancelled,
        )?;
        assert_eq!(
            page["citation_warning_summary"],
            json!({"total":19,"shown":16,"omitted":3,"blocking":2})
        );
        let first = &page["citation_warnings"][0];
        assert_eq!(first["draft_line"], 5);
        assert!(first["rendered_line"].as_u64().unwrap() > 5);
        assert_eq!(first["byte_offset"], draft.find("E123").unwrap());
        let generated = &page["items"][0]["draft_lines"][0];
        assert_eq!(generated["position"]["kind"], "generated");
        assert_eq!(generated["position"]["directive_line"], 3);
        assert!(generated.get("byte_offset").is_none());
        let next = page["citation_warning_next_args"].clone();
        let tail = read(
            &conn,
            &state,
            serde_json::from_value(next.clone())?,
            &draft,
            &cancelled,
        )?;
        assert_eq!(
            tail["citation_warning_summary"],
            json!({"total":19,"shown":3,"omitted":16,"blocking":2})
        );
        assert_eq!(tail["citation_warnings"][1]["kind"], "range");
        assert!(tail["citation_warnings"][1].get("suggested").is_none());
        assert!(tail["citation_warnings"][1].get("proposed_fix").is_none());
        assert_eq!(tail["citation_warnings"][2]["kind"], "group");
        assert_eq!(
            tail["citation_warnings"][2]["proposed_fix"],
            json!({"byte_offset":draft.find("[F7, Q9]").unwrap(),"references":["F7","Q9"]})
        );
        assert!(tail.get("investigation_review").is_none());
        assert!(tail.get("citation_warning_next_args").is_none());
        assert!(
            read(
                &conn,
                &state,
                serde_json::from_value(next)?,
                &format!("{draft} "),
                &cancelled
            )
            .is_err()
        );
        let audit = &page[WARNING_AUDIT_KEY];
        let body = crate::report_measurement::render(&state, &draft)?;
        let mut start = 0;
        let spans = audit["rendered_byte_spans_delta"].as_array().unwrap();
        assert_eq!(spans.len(), 19);
        for span in spans {
            start += span[0].as_u64().unwrap() as usize;
            let length = span[1].as_u64().unwrap() as usize;
            let kind = span[2].as_u64().unwrap() as usize;
            let literal = &body[start..start + length];
            assert_eq!(
                literal,
                match kind {
                    0 => "E123",
                    2 => "[E20–E22]",
                    3 => "[F7, Q9]",
                    _ => panic!("unexpected warning kind"),
                }
            );
        }
        Ok(())
    }

    #[test]
    fn finding_clock_preview_never_returns_partial_timestamps() {
        let ids = (1..=24).collect::<Vec<i64>>();
        let times = ids.iter().map(|&i| (i, json!({
            "source_id":2, "original_timestamp":if i == 1 {"\u{0001}".repeat(200)} else {format!("2025-01-01T00:00:00.{i:09}Z")}
        }))).collect::<HashMap<_, _>>();
        let card = finding_card(&json!({"evidence":ids}), &times);
        let preview = &card["linked_original_times"];
        assert!(preview.to_string().len() <= FINDING_TIME_BYTES + 2);
        assert!(preview.get("E1").is_none());
        assert_eq!(preview["E2"]["time"], times[&2]["original_timestamp"]);
        assert_eq!(
            card["linked_times_not_shown"],
            ids.len() - preview.as_object().unwrap().len()
        );
    }

    #[test]
    fn clock_targets_distinguish_literal_wall_and_normalized_values() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let jsonl = fixture.path().join("records.jsonl");
        std::fs::write(
            &jsonl,
            concat!(
                "{\"timestamp\":\"2026-12-10T12:11:00.000000123+09:00\",\"result\":{\"state\":\"ready\"}}\n",
                "{\"timestamp\":\"2026-12-10 12:11:00.001\",\"result\":{\"state\":\"ready\"}}\n",
            ),
        )?;
        let csv = fixture.path().join("configured.csv");
        std::fs::write(&csv, "timestamp,name\n2026-12-10 12:11:00.001,Δ\n")?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[jsonl], &ImportOptions::default())?;
        let options = serde_json::from_value(
            json!({"parser":{"type":"native","timestamp_offset":"+02:00"}}),
        )?;
        ingest::import(&mut conn, &[csv], &options)?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let request = serde_json::from_value(json!({"path":"draft.md","checks":[
            {"evidence_id":1,"clock":"original_timestamp","equals":"2026-12-10T12:11:00.000000123+09:00"},
            {"evidence_id":1,"clock":"local_timestamp","equals":"2026-12-10 12:11:00.000000123"},
            {"evidence_id":1,"clock":"normalized_timestamp","equals":"2026-12-10T03:11:00.000000123+00:00"},
            {"evidence_id":2,"clock":"normalized_timestamp","equals":"2026-12-10T03:11:00Z"},
            {"evidence_id":3,"clock":"timestamp_basis","equals":"configured_offset"},
        ]}))?;
        let page = read(
            &conn,
            &state,
            request,
            "Fixture quotes [E1], [E2], and [E3].",
            &AtomicBool::new(false),
        )?;
        let cards = page["items"].as_array().unwrap();
        assert_eq!(
            cards[0]["normalized_timestamp"],
            "2026-12-10T03:11:00.000000123Z"
        );
        assert_eq!(cards[0]["timestamp_basis"], "source");
        assert_eq!(
            cards[0]["clock_checks"][2]["check"],
            json!({"evidence_id":1,"clock":"normalized_timestamp"})
        );
        assert!(cards[0]["raw_preview"].as_str().unwrap().contains("ready"));
        let state = cards[0]["available_fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["field"] == "/result/state")
            .unwrap();
        assert_eq!(
            state["check"],
            json!({"evidence_id":1,"field":"/result/state"})
        );
        assert_eq!(state["value"], "ready");
        assert!(
            cards[0]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|check| check["status"] == "match")
        );
        assert!(cards[1]["normalized_timestamp"].is_null());
        assert_eq!(cards[1]["timestamp_basis"], "unknown");
        assert_eq!(cards[1]["checks"][0]["reason"], "clock_unavailable");
        assert_eq!(
            cards[2]["normalized_timestamp"],
            "2026-12-10T10:11:00.001000Z"
        );
        assert_eq!(cards[2]["checks"][0]["status"], "match");
        assert_eq!(page["unpassed_checks"], 1);
        Ok(())
    }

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
        assert_eq!(cards["Q1"]["measurement_basis"], "matching_records");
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
        std::fs::write(&original, format!("ordinary {}\n", "€".repeat(46_000)))?;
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
            format!("ordinary {}", "€".repeat(RAW_PREVIEW_CHARS - 9))
        );
        assert_eq!(item["raw_preview_truncated"], true);
        Ok(())
    }

    #[test]
    fn missing_string_boundaries_offer_explicit_checks_on_both_sides() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("records.jsonl");
        let left = json!({"label":"ok","a/b":[{"~inner":" {\"key\":\"ok\"}"}]});
        let right = json!({"items":"[{\"key\":\"ok\"}]",
            "outer":json!({"child":"invalid","more":"{\"key\":1}"}).to_string()});
        std::fs::write(&original, format!("{left}\n{right}\n"))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[original], &ImportOptions::default())?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let inspect = |args| {
            read(
                &conn,
                &state,
                serde_json::from_value(args)?,
                "[E1] [E2]",
                &AtomicBool::new(false),
            )
        };
        let pointer = "/a~1b/0/~0inner/key";
        let rhs = json!({"evidence_id":2,"field":"/items/0/key"});
        let mut args = json!({"path":"report.md","checks":[
            {"evidence_id":1,"field":pointer,"equals":"ok"},
            {"evidence_id":1,"field":"label","equals":rhs},
            {"evidence_id":1,"field":pointer,"equals":rhs},
            {"evidence_id":1,"field":"/label/child","equals":"ok"},
            {"evidence_id":1,"field":"/a~1b/0/absent","equals":"ok"}
        ]});
        let page = inspect(args.clone())?;
        let checks = &page["items"][0]["checks"];
        assert_eq!(checks[0]["status"], "missing_field");
        assert_eq!(checks[0]["reason"], "decode_json_required");
        assert!(checks[0].get("actual").is_none());
        assert_eq!(
            checks[0]["next_action"],
            json!({"tool":"lia_read","arguments":{
            "id":"E1","fields":[pointer],"decode_json":["/a~1b/0/~0inner"]}})
        );
        assert_eq!(checks[1]["status"], "not_checked");
        assert_eq!(checks[1]["failed_side"], "expected");
        assert_eq!(checks[1]["reason"], "decode_json_required");
        assert_eq!(checks[1]["next_action"]["arguments"]["id"], "E2");
        assert_eq!(
            checks[2]["decode_json_hints"],
            json!(["/a~1b/0/~0inner", "/items"])
        );
        for idx in [3, 4] {
            assert_eq!(checks[idx]["next_action"]["tool"], "lia_sources");
            assert!(checks[idx].get("decode_json_hints").is_none());
        }
        args["decode_json"] = checks[2]["decode_json_hints"].clone();
        let corrected = inspect(args)?;
        for idx in 0..3 {
            assert_eq!(corrected["items"][0]["checks"][idx]["status"], "match");
        }
        let nested = inspect(
            json!({"path":"report.md","decode_json":["/outer/child","/outer"],
            "checks":[{"evidence_id":2,"field":"/outer/child/key","equals":1}]}),
        )?;
        assert_eq!(nested["items"][1]["checks"][0]["reason"], "invalid_json");
        let partial = inspect(json!({"path":"report.md","decode_json":["/outer"],
            "checks":[{"evidence_id":2,"field":"/outer/more/key","equals":1}]}))?;
        let check = &partial["items"][1]["checks"][0];
        assert_eq!(check["decode_json_hints"], json!(["/outer/more"]));
        assert_eq!(
            check["next_action"]["arguments"]["decode_json"],
            json!(["/outer", "/outer/more"])
        );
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
        let warning = &reviewed["citation_warnings"][0];
        assert_eq!(warning["line"], 1);
        assert_eq!(warning["draft_line"], 1);
        assert_eq!(warning["candidate"], "E123");
        assert_eq!(warning["suggested"], "[E123]");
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
    fn comparisons_require_two_cited_verified_values_even_across_pages() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let state = State::open(&fixture.path().join("case.sqlite"))?;
        let left = fixture.path().join("first.jsonl");
        let right = fixture.path().join("second.jsonl");
        let mut key = json!({"key":"x","sequence":7,"blank":"","missing":null,"tags":[1]});
        key["identifier"] = serde_json::from_str("18446744073709551616")?;
        let mut detail = json!({"key":"x","alternative":"y","sequence":"7","blank":"", "missing":null,
            "tags":[1],"large":"x".repeat(1024)});
        detail["identifier"] = serde_json::from_str("18446744073709551617")?;
        let encoded = json!({"payload":detail.to_string()});
        std::fs::write(&left, format!("{key}\n").repeat(16))?;
        std::fs::write(&right, format!("{encoded}\n"))?;
        ingest::import(&mut conn, &[left], &ImportOptions::default())?;
        ingest::import(
            &mut conn,
            std::slice::from_ref(&right),
            &ImportOptions::default(),
        )?;
        let draft = (1..=17).map(|id| format!("[E{id}] ")).collect::<String>();
        let check = |name: &str, rhs: &str| {
            json!({"evidence_id":1,"field":name,
            "equals":{"evidence_id":17,"field":format!("/payload/{rhs}")}})
        };
        let cancelled = AtomicBool::new(false);
        let mut request: Request =
            serde_json::from_value(json!({"path":"test.md","decode_json":["/payload"],
            "checks":[check("key","key"),check("key","alternative"),check("sequence","sequence"),
                check("key","absent"),check("missing","missing"),check("blank","blank"),
                check("tags","tags"),check("key","large")]}))?;
        request.verify_all = true;
        let page = read(&conn, &state, request.clone(), &draft, &cancelled)?;
        let rows = &page["items"][0]["checks"];
        assert!(page["next_offset"].is_number());
        assert_eq!(rows[0]["status"], "match");
        assert_eq!(rows[0]["compared_actual"], "x");
        assert_eq!(rows[1]["status"], "mismatch");
        assert_eq!(rows[1]["actual"], "x");
        assert_eq!(rows[1]["compared_actual"], "y");
        assert_eq!(rows[2]["reason"], "type_mismatch");
        assert_eq!(rows[3]["reason"], "missing_field");
        for index in 4..=6 {
            assert_eq!(rows[index]["status"], "not_checked");
        }
        assert_eq!(rows[7]["reason"], "field_omitted");
        let audit = &page[MECHANICAL_AUDIT_KEY]["checks"];
        assert_eq!(audit["items"][0]["checks"], *rows);
        assert_eq!(audit["items"][1]["record_id"], 17);
        assert_eq!(audit["unpassed_checks"], 7);
        let mut oversized = request.clone();
        oversized.checks = serde_json::from_value(json!([check("identifier", "identifier")]))?;
        let skipped = read(&conn, &state, oversized, &draft, &cancelled)?;
        assert_eq!(skipped["items"][0]["checks"][0]["status"], "not_checked");
        assert_eq!(
            skipped["items"][0]["checks"][0]["reason"],
            "comparison_requires_nonempty_safe_scalars"
        );
        assert!(read(&conn, &state, request.clone(), "[E1]", &cancelled).is_err());
        for invalid in [
            json!({"evidence_id":1,"field":"key"}),
            json!({"evidence_id":17,"field":"key","other":true}),
            json!({"field":"foo"}),
        ] {
            let bad = serde_json::from_value(
                json!({"path":"test.md","checks":[{"evidence_id":1,"field":"key","equals":invalid}]}),
            )?;
            assert!(read(&conn, &state, bad, &draft, &cancelled).is_err());
        }
        conn.execute(
            "UPDATE records SET raw_message = ? WHERE id = 17",
            [encoded.to_string()],
        )?;
        std::fs::remove_file(right)?;
        request.checks.truncate(1);
        request.add_checks = true;
        let offline = read(&conn, &state, request, &draft, &cancelled)?;
        assert_eq!(offline["items"][1]["content_origin"], "cached_excerpt");
        assert_eq!(
            offline["items"][0]["checks"][0]["status"],
            "original_unavailable"
        );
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
        assert!(result.get("investigation_review").is_none());
        assert_eq!(result["unpassed_checks"], 1);
        assert_eq!(
            result["items"][0]["checks"][0],
            json!({
                "check_id":7,"field":"outcome","expected":"ready","status":"match","actual":"ready",
                "literal_gaps":{"total":1,"items":[{"line":1,"draft_line":1,"table_row":false}]}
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
                    "key":"€☁".repeat(32), "count":id, "representative_id":id,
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
                "measurement":{"total_groups":40,"items":buckets,
                "capture_range":{"start_offset":10,"end_offset":39,"captured_buckets":29,
                "groups_before":10,"groups_after":1},
                "omitted":{"unavailable_records":2},"inventory_scope":{"complete":false,"stale":1}}
            }),
        )?;
        let saved_page = state.save_query("query", chrono::Utc::now(), 1, true, &json!({
            "selector":{"source":6,"after_id":30},"measurement":{"items":[{"id":31}],"truncated":true,"next_after_id":31}
        }))?;
        let large = state.save_query(
            "count",
            chrono::Utc::now(),
            0,
            true,
            &json!({
                "selector":{"text":"x".repeat(4000)},"measurement":{"records":0}
            }),
        )?;
        let pattern_counts = state.save_query(
            "count",
            chrono::Utc::now(),
            10,
            true,
            &json!({"selector":{"source":6},"measurement":{"records":10,
                "patterns":[{"pattern":"sample","records":1}]}}),
        )?;
        assert_eq!(
            query_card(&state, pattern_counts)?["measurement_basis"],
            "scope_records"
        );
        let body = format!("[Q{saved_page}] [Q{large}]");
        let citations = Citations::scan(&body);
        let (_, index) = ReviewScope::read(&state, &citations)?.verify(
            &conn,
            &state,
            &body,
            &citations,
            &AtomicBool::new(false),
        )?;
        let entry = &index["entries"][format!("Q{saved_page}")];
        assert_eq!(entry["page_rows"], 1);
        assert_eq!(entry["more_matching_records"], true);
        assert!(entry.get("matching_records").is_none());
        assert_eq!(index["omitted"], 1);
        assert!(index["entries"].get(format!("Q{large}")).is_none());
        let body = "Check details and evidence €€\n".repeat(232);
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
        let visible = format!("Café: [F{finding}] and [F{finding}] [Q{saved_group}]\n\n")
            + &format!("Café: [F{finding}] [Q{saved_group}] [Q{saved_page}]. ").repeat(45);
        let markdown =
            format!("{visible}\n\n`[F{finding}]` `[Q{large}]`\n\n```\n[Q{saved_group}]\n```\n");
        let expected_occurrences = 3 + 45 * 3;
        let cancelled = AtomicBool::new(false);
        let mut offset = 0;
        let mut markers = BTreeSet::new();
        let mut pages = 0;
        loop {
            let request = serde_json::from_value(json!({"path":"draft.md","offset":offset}))?;
            let page = read(&conn, &state, request, &markdown, &cancelled)?;
            assert_eq!(page.get("investigation_review").is_some(), pages == 0);
            assert_eq!(page["occurrences"], expected_occurrences);
            assert_eq!(
                page["direct_citations"]["queries"],
                json!([saved_group, saved_page])
            );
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
                            assert_eq!(item["measurement_basis"], "observed_groups");
                            assert_eq!(item["captured_buckets"], 29);
                            assert_eq!(item["total_groups"], 40);
                            assert_eq!(
                                item["capture_range"],
                                json!({"start_offset":10,"end_offset":39,
                                "captured_buckets":29,"groups_before":10,"groups_after":1})
                            );
                            assert_eq!(item["buckets"][0]["count"], 1);
                            assert_eq!(item["buckets"][0]["capture_row"], 1);
                            assert_eq!(item["more_uncaptured_buckets"], true);
                            assert_eq!(item["omitted"]["unavailable_records"], 2);
                            assert_eq!(item["inventory_scope"]["stale"], 1);
                        }
                        _ => {
                            assert_eq!(item["measurement_basis"], "page_rows");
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
                assert!(page.get("investigation_review").is_none());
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
