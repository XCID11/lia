//! A zero is a property of one selector and capture, never evidence of a
//! real-world absence. Look for competing counts even outside the citations.
use super::{Claim, Status::*};
use crate::{
    core_tools::aggregate_revision,
    inventory, query, report, report_measurement,
    state::{State, StateItemNotFound},
};
use crate::{ingest::Evidence, report_review::evidence_audit};
use anyhow::Result;
use duckdb::Connection;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

// These markers are reasons to investigate discontinuity, never independent
// proof that the collector failed. Silence between events is also ambiguous.
static GAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
    r"(?i)(?:collection|coverage|visibility|logging|ingest(?:ion)?|telemetry|data|audit|log|sensor|collector|capture)",
    r"[ _-]+(?:gap|outage|offline|loss|unavailable|interrupted|paused|disabled|stopped|missing)",
    r"|(?:dropped|lost|missing)[ _-]+(?:events|logs|records|telemetry|interval|period)",
    r"|(?:gap|outage)[ _-]+(?:start|end|in (?:collection|logging|coverage|telemetry))"
)).unwrap()
});

#[derive(Default)]
pub(super) struct Counts {
    measurements: BTreeMap<i64, Count>,
    gap_lines: Vec<usize>,
    gap_records: Vec<String>,
}

struct Count {
    check: Value,
    exact: String,
    gap: Option<&'static str>,
    positive: bool,
}

fn bounded(selector: &Value) -> bool {
    [
        "from",
        "to",
        "local_from",
        "local_to",
        "interval",
        "local_interval",
        "within",
    ]
    .iter()
    .any(|key| !selector[key].is_null())
}

fn outside_period(selector: &Value, bounds: Option<&Value>) -> bool {
    [("from", "to", "utc"), ("local_from", "local_to", "local")]
        .into_iter()
        .any(|(start, end, clock)| {
            let parse = |v: &Value| {
                let raw = v.as_str()?;
                if clock == "utc" {
                    Some(chrono::DateTime::parse_from_rfc3339(raw).ok()?.naive_utc())
                } else {
                    raw.parse::<chrono::NaiveDateTime>().ok()
                }
            };
            let range = bounds.map(|v| &v[clock]);
            (!selector[start].is_null()
                && parse(&selector[start])
                    .zip(range.and_then(|r| parse(&r["min"])))
                    .is_none_or(|(a, b)| a < b))
                || (!selector[end].is_null()
                    && parse(&selector[end])
                        .zip(range.and_then(|r| parse(&r["max"])))
                        .is_none_or(|(a, b)| a > b))
        })
}

impl Counts {
    pub(super) fn read(
        conn: &Connection,
        state: &State,
        claims: &[Claim<'_>],
        cited: &BTreeSet<i64>,
        samples: &[Evidence],
    ) -> Result<Self> {
        let ids: BTreeSet<_> = claims
            .iter()
            .filter(|c| c.kind == "negative")
            .flat_map(|c| c.queries.iter().copied())
            .take(64)
            .collect();
        let mut results = Self::default();
        if !claims.iter().any(|c| c.kind == "negative") {
            return Ok(results);
        }
        results.gap_lines = claims
            .iter()
            .filter(|c| GAP.is_match(c.text))
            .map(|c| c.line)
            .take(5)
            .collect();
        results.gap_records = samples
            .iter()
            .filter(|r| {
                !r.truncated
                    && r.payload_available
                    && evidence_audit(r).is_verified()
                    && GAP.is_match(&r.raw_message)
            })
            .map(|r| format!("E{}", r.record_id))
            .take(5)
            .collect();
        if ids.is_empty() {
            return Ok(results);
        }
        let mut saved = BTreeMap::new();
        let mut sources = BTreeSet::new();
        for &id in &ids {
            match report::saved_query_evidence(state, id) {
                Ok(q) => {
                    if bounded(&q["selector"])
                        && let Some(source) = q["selector"]["source"].as_i64()
                    {
                        sources.insert(source);
                    }
                    saved.insert(id, q);
                }
                Err(e) if e.is::<StateItemNotFound>() => {}
                Err(e) => return Err(e),
            }
        }
        let bounds = query::indexed_source_bounds(conn, &sources.into_iter().collect::<Vec<_>>())?;
        let mut current = BTreeMap::new();
        let mut inventory_by_source = BTreeMap::new();

        // Compare only identical selectors. Different scopes or revisions may
        // explain a discrepancy and must never silently cancel a saved result.
        let mut positive = BTreeMap::new();
        for item in state.saved_queries(64, None)?["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                row["kind"] == "count" && row["result_count"].as_u64().is_some_and(|n| n > 0)
            })
            .take(16)
        {
            let Some(other) = item["id"].as_i64() else {
                continue;
            };
            let q = state.saved_query(other)?;
            let payload = &q["payload"];
            if payload["measurement"]["patterns"].is_null() && payload["selector"].is_object() {
                positive
                    .entry(payload["selector"].to_string())
                    .or_insert(other);
            }
        }
        for (id, q) in saved {
            let selector = &q["selector"];
            let source = selector["source"].as_i64();
            let classified = !q["revision"]["classifications"].is_null();
            if let std::collections::btree_map::Entry::Vacant(entry) = current.entry(classified) {
                entry.insert(aggregate_revision(conn, state, classified)?);
            }
            let fresh = current[&classified] == q["revision"];
            if let std::collections::btree_map::Entry::Vacant(entry) =
                inventory_by_source.entry(source)
            {
                // Historical or unavailable sources are a review gap, not a
                // reason to turn an old report into an operation failure.
                entry.insert(inventory::coverage(conn, source).is_ok_and(|v| {
                    v["complete"] == true
                        && v["historical"] != true
                        && v["archived"] != true
                        && v["present"].as_i64().is_some_and(|n| n > 0)
                }));
            }
            let inventory_ok = inventory_by_source[&source]
                && q["inventory_scope"]["complete"] == true
                && q["source_scope"]["complete"] == true
                && q["source_scope"]["sources"].as_i64().is_some_and(|n| n > 0);
            let exact_zero = report_measurement::zero_for_selector(&q);
            let positive_count = q["kind"] == "count"
                && q["measurement"]["patterns"].is_null()
                && q["measurement"]["records"].as_u64().is_some_and(|n| n > 0);
            let period_gap = bounded(selector)
                && (source.is_none()
                    || outside_period(
                        selector,
                        bounds
                            .iter()
                            .find(|row| row["source_id"] == selector["source"]),
                    ));
            let competing = positive
                .get(&selector.to_string())
                .filter(|&&other| other != id);
            let gap = if q["kind"] != "count" || !exact_zero {
                Some(
                    "No complete zero count for this selector. Check positive hits, pages, omissions and field diagnostics.",
                )
            } else if competing.is_some() {
                Some(
                    "Another saved count returned hits for the same selector. Reconcile revisions and rerun the search.",
                )
            } else if !fresh {
                Some(
                    "The index or classification revision differs or is unavailable. Recount the exact selector.",
                )
            } else if !inventory_ok {
                Some("Source or inventory coverage is missing, filtered, stale or incomplete.")
            } else if period_gap {
                Some(
                    "The requested interval extends beyond known source times or lacks per-source bounds. Identify missing periods.",
                )
            } else {
                None
            };
            let exact = format!(
                "No records matched {} in the saved indexed scope [Q{id}].",
                report_measurement::inline_literal(&selector.to_string())
            );
            results.measurements.insert(id, Count {
                exact,gap,positive:positive_count,
                check:json!({"test":"coverage","query":format!("Q{id}"),"complete_zero":exact_zero,
                    "inventory_complete":inventory_ok,"index_revision_matches":fresh,"time_bounded":bounded(selector),
                    "period_gap_or_unknown":period_gap,"continuity_verified":false,
                    "competing_count":competing.map(|other|format!("Q{other}")),
                    "competing_count_cited":competing.is_some_and(|other|cited.contains(other)),
                    "positive_count":positive_count})
            });
        }
        Ok(results)
    }

    pub(super) fn assess(&self, claim: &mut Claim<'_>) {
        let mut gap = None;
        let mut exact = false;
        let mut positive = false;
        for id in &claim.queries {
            let Some(count) = self.measurements.get(id) else {
                gap = Some("A saved measurement was missing or outside the review budget.");
                continue;
            };
            claim.checks.push(count.check.clone());
            gap = gap.or(count.gap);
            exact |= count.exact == claim.text.trim();
            positive |= count.positive;
        }
        let continuity_unknown = !self.gap_lines.is_empty() || !self.gap_records.is_empty();
        if continuity_unknown {
            claim.checks.push(
                json!({"test":"collection_continuity","status":"possible_gap",
                "lines":self.gap_lines,"records":self.gap_records}),
            );
            claim.reasons.push("A possible collection gap is visible. Check whether it overlaps these sources and this period.");
        }
        if claim.queries.is_empty() {
            claim.issue(Unresolved,"Absence needs a complete saved zero count for the subject, event, sources and period. State coverage gaps.");
        } else if positive && exact && claim.queries.len() == 1 {
            claim.issue(Contradicted,"The cited selector returned records. Narrow the claim or cite the exact zero count.");
        } else if let Some(reason) = gap {
            claim.issue(Unresolved, reason);
        } else if exact && claim.queries.len() == 1 && !continuity_unknown {
            claim.status = Supported;
        } else {
            claim.issue(Unresolved,"A selector zero cannot establish broader absence or continuity. Use the exact saved zero insert and describe blind spots.");
        }
    }
}
