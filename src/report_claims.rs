//! Independent, bounded checks on the *rendered* report. The investigator's
//! selected checks and confidence labels are deliberately not inputs. A match
//! applies only to the predicate recorded here, never to arbitrary prose.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use anyhow::Result;
use duckdb::Connection;
use pulldown_cmark::{Event, Options, Parser, Tag};
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    ingest::Evidence,
    projection::EvidenceProjection,
    query,
    report::{Citations, parse_reference, physical_line_starts},
    report_review::{ReviewScope, evidence_audit},
    state::State,
};

mod coverage;
mod predicates;
#[cfg(test)]
mod tests;

// Share the original authentication pass, including its per-record limits.
// Bound extraction, joins, query reads, and the serialized ledger separately.
pub(crate) const SAMPLE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) fn needs_samples(markdown: &str) -> bool {
    // A narrative with no recognized predicate may still quote exact fields.
    markdown.contains("[E") || markdown.contains("[F")
}
const MAX_CLAIMS: usize = 256;
const MAX_RECORDS: usize = 192;
const MAX_LINKS: usize = 12;
const LEDGER_BYTES: usize = 128 * 1024;
const LIMITATIONS: &str = "Only tested predicates are supported. Scalar mentions show exact values present in a cited original, without verifying their meaning or role. English cues, field paths, selected identifier scopes, normalized clocks and saved counts are checked within limits. Review attribution, causation, collection continuity, other schemas and uncited counterexamples separately. No check proves real-world absence.";

#[derive(Default, Serialize)]
struct Summary {
    supported: usize,
    contradicted: usize,
    unresolved: usize,
    not_assessed: usize,
    omitted: usize,
}

#[derive(Default, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Supported,
    Contradicted,
    Unresolved,
    #[default]
    NotAssessed,
}

#[derive(Serialize)]
struct Claim<'a> {
    line: usize,
    text: &'a str,
    citations: Vec<String>,
    kind: &'static str,
    status: Status,
    reasons: Vec<&'static str>,
    checks: Vec<Value>,
    blocking: bool,
    #[serde(skip)]
    records: Vec<i64>,
    #[serde(skip)]
    queries: BTreeSet<i64>,
    #[serde(skip)]
    direct: Vec<(usize, i64)>,
}

impl Claim<'_> {
    fn issue(&mut self, status: Status, reason: &'static str) {
        self.status = status;
        self.reasons.push(reason);
    }
}

struct Record {
    fields: Value,
    clock: Option<(chrono::DateTime<chrono::Utc>, &'static str)>,
}

type Originals = BTreeMap<i64, Record>;

#[derive(Serialize)]
pub(crate) struct Ledger<'a> {
    version: u8,
    summary: Summary,
    claims: Vec<Claim<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    possible_gap_records: Vec<String>,
    limitations: &'static str,
}

static END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[.!?。！？](?:\s+|$)").unwrap());

// Only trust byte ranges recognized by the existing visibility-aware scanner.
// Repeated references keep their positions for directional comparisons.
fn statements<'a>(
    markdown: &'a str,
    citations: &Citations,
    findings: &BTreeMap<i64, Value>,
) -> (Vec<Claim<'a>>, usize) {
    let lines = physical_line_starts(markdown);
    let mut visible = BTreeSet::new();
    let mut code = BTreeMap::new();
    let mut skip = 0;
    for (event, span) in Parser::new_ext(markdown, Options::ENABLE_TABLES).into_offset_iter() {
        if span.start < skip {
            continue;
        }
        match event {
            Event::Start(
                Tag::CodeBlock(_) | Tag::BlockQuote(_) | Tag::Image { .. } | Tag::TableHead,
            ) => {
                skip = span.end;
                continue;
            }
            Event::Code(_) => {
                code.insert(span.start, span.end);
            }
            Event::Text(_) => {}
            _ => continue,
        }
        visible.insert(lines.partition_point(|&p| p <= span.start));
    }
    let refs: BTreeMap<_, _> = citations
        .review_occurrences(markdown)
        .map(|(label, at)| (at.byte_start, label))
        .collect();
    let mut claims = Vec::new();
    let mut omitted = 0;
    for line in visible {
        let start = lines[line - 1];
        let stop = lines.get(line).copied().unwrap_or(markdown.len());
        let mut left = start;
        for right in END
            .find_iter(&markdown[start..stop])
            .map(|m| start + m.end())
            .filter(|&end| {
                !code
                    .range(..end)
                    .next_back()
                    .is_some_and(|(_, &close)| end < close)
            })
            .chain([stop])
        {
            let span = left..right;
            left = right;
            let text = markdown[span.clone()].trim_end();
            if text.trim().is_empty() {
                continue;
            }
            let mut labels = Vec::new();
            let mut direct = Vec::new();
            let mut records = BTreeSet::new();
            let mut queries = BTreeSet::new();
            for (&pos, label) in refs.range(span.clone()).take(MAX_LINKS + 1) {
                labels.push(label.clone());
                match parse_reference(label) {
                    Some(('E', id)) => {
                        direct.push((pos - span.start, id));
                        records.insert(id);
                    }
                    Some(('Q', id)) => {
                        queries.insert(id);
                    }
                    Some(('F', id)) => {
                        if let Some(finding) = findings.get(&id) {
                            let ids = |key: &str| {
                                finding[key]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .filter_map(Value::as_i64)
                                    .take(MAX_LINKS + 1)
                            };
                            records.extend(ids("evidence"));
                            queries.extend(ids("query_ids"));
                        }
                    }
                    _ => {}
                }
            }
            let kind = predicates::kind(text, !queries.is_empty());
            if labels.is_empty()
                && kind == "observation"
                && (text.trim_start().starts_with('#') || text.split_whitespace().count() < 4)
            {
                continue;
            }
            if claims.len() >= MAX_CLAIMS
                || labels.len() > MAX_LINKS
                || records.len() > MAX_LINKS
                || queries.len() > MAX_LINKS
                || text.len() > 4096
            {
                omitted += 1;
                continue;
            }
            claims.push(Claim {
                line,
                text,
                kind,
                citations: labels,
                records: records.into_iter().collect(),
                queries,
                direct,
                status: Status::NotAssessed,
                reasons: vec![],
                checks: vec![],
                blocking: false,
            });
        }
    }
    (claims, omitted)
}

impl<'a> Ledger<'a> {
    pub(crate) fn inspect(
        conn: &Connection,
        state: &State,
        markdown: &'a str,
        citations: &Citations,
        scope: &ReviewScope,
        samples: &[Evidence],
        changed: &BTreeSet<i64>,
    ) -> Result<Self> {
        let (claims, omitted) = statements(markdown, citations, &scope.findings);
        // Give explicit predicates first use of the bounded record budget.
        let mut needed = BTreeSet::new();
        for claim in claims
            .iter()
            .filter(|c| !matches!(c.kind, "observation" | "negative"))
            .chain(&claims)
        {
            for &id in &claim.records {
                if needed.len() == MAX_RECORDS {
                    break;
                }
                needed.insert(id);
            }
        }
        let times = query::citation_times(conn, &needed.iter().copied().collect::<Vec<_>>())?;
        let mut projector = EvidenceProjection::default();
        let mut originals = Originals::new();
        for record in samples {
            let id = record.record_id;
            if !needed.contains(&id)
                || changed.contains(&id)
                || !evidence_audit(record).is_verified()
                || record.truncated
                || !record.payload_available
            {
                continue;
            }
            let Ok(fields) = projector.fields(conn, record)? else {
                continue;
            };
            let parser = projector.parser_for(conn, record.source_id)?;
            let clock = times.get(&id).and_then(|row| {
                let normalized = row["timestamp"].as_str()?;
                let basis =
                    parser.indexed_timestamp_basis(row["original_timestamp"].as_str()?, normalized);
                if basis == "unknown" {
                    return None;
                }
                Some((
                    chrono::DateTime::parse_from_rfc3339(normalized)
                        .ok()?
                        .to_utc(),
                    basis,
                ))
            });
            originals.insert(id, Record { fields, clock });
        }
        let counts = coverage::Counts::read(conn, state, &claims, &scope.queries, samples)?;
        Ok(Self::evaluate(claims, omitted, &originals, &counts))
    }

    fn evaluate(
        claims: Vec<Claim<'a>>,
        omitted: usize,
        originals: &Originals,
        counts: &coverage::Counts,
    ) -> Self {
        let mut ledger = Self {
            version: 1,
            summary: Summary {
                omitted,
                ..Default::default()
            },
            claims: vec![],
            possible_gap_records: if crate::architecture::enabled("gate") {
                counts.gap_records().to_vec()
            } else {
                Vec::new()
            },
            limitations: LIMITATIONS,
        };
        let mut remaining = LEDGER_BYTES;
        for mut claim in claims {
            if claim.kind == "negative" {
                counts.assess(&mut claim);
            } else {
                predicates::assess(&mut claim, originals);
            }
            predicates::scalar_mentions(&mut claim, originals);
            let size = serde_json::to_vec(&claim).map_or(usize::MAX, |v| v.len() + 1);
            if size > remaining {
                ledger.summary.omitted += 1;
                continue;
            }
            remaining -= size;
            match claim.status {
                Status::Supported => ledger.summary.supported += 1,
                Status::Contradicted => ledger.summary.contradicted += 1,
                Status::Unresolved => ledger.summary.unresolved += 1,
                Status::NotAssessed => ledger.summary.not_assessed += 1,
            }
            ledger.claims.push(claim);
        }
        ledger
    }

    pub(crate) fn preview(&self) -> Value {
        let mut issues: Vec<_> = self
            .claims
            .iter()
            .filter(|c| matches!(c.status, Status::Contradicted | Status::Unresolved))
            .collect();
        issues.sort_by_key(|c| (!c.blocking, c.status != Status::Contradicted));
        let preview: Vec<_> = issues.iter().take(4).map(|c|
            json!({"line":c.line,"kind":c.kind,"status":c.status,"blocking":c.blocking,
                "citations":c.citations.iter().take(3).collect::<Vec<_>>(),"reasons":c.reasons.iter().take(2).collect::<Vec<_>>(),
                "conflict_field":c.checks.iter().find(|check|check["status"]=="conflict").and_then(|check|check["field"].as_str())})
        ).collect();
        let mut result = json!({"summary":self.summary,"blocking":issues.iter().filter(|c| c.blocking).count(),
            "issues":preview,"issues_omitted":issues.len()-preview.len(),
            "guidance":"Correct direct contradictions. Check the cited values and competing explanations. Split combined claims, scope zero counts to the recorded selector and qualify unresolved links or effects. Supported applies only to tested predicates."});
        if crate::architecture::enabled("gate") {
            result["guidance"] = json!(
                "Only blocking conflicts require a claim repair. Qualify uncertain links and effects. A matching field verifies that value only. Once scoped, do not repeat reviews to clear advisories."
            );
            if !self.possible_gap_records.is_empty() {
                result["coverage_advisory"] = json!({
                    "possible_gaps":self.possible_gap_records,
                    "blocking":false,
                    "guidance":"Check entity and interval overlap. If an unobserved event could change the answer, distinguish first observed from first actual, and leave the conclusion unresolved. Update the verdict too."
                });
            }
        }
        result
    }
}
