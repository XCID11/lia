//! A zero is a property of one selector and capture, never evidence of a
//! real-world absence. Look for competing counts even outside the citations.
use super::{Claim, Originals, Status::*, quantity};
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
    r"[ _-]+(?:(?:was|is|has been) )?(?:gap|outage|offline|loss|unavailable|interrupted|paused|disabled|stopped|missing)",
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
    total: Option<u64>,
    examples: BTreeMap<i64, bool>,
    selector: Value,
}

fn inherited_scope(selector: &Value) -> &Value {
    if selector["within"]["scope"].is_object() {
        &selector["within"]["scope"]
    } else {
        selector
    }
}

fn scoped_source(selector: &Value) -> Option<i64> {
    selector["source"]
        .as_i64()
        .or_else(|| inherited_scope(selector)["source"].as_i64())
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
    // A bucket digest alone cannot reconstruct its time interval.
    if matches!(
        selector["within"]["grouping"]["mode"].as_str(),
        Some("time" | "local_time")
    ) || !selector["interval"].is_null()
        || !selector["local_interval"].is_null()
        || (!selector["within"].is_null() && !selector["within"]["scope"].is_object())
    {
        return true;
    }
    let selector = inherited_scope(selector);
    [("from", "to", "utc"), ("local_from", "local_to", "local")]
        .into_iter()
        .any(|(start, end, clock)| {
            let parse = |v: &Value| {
                let raw = v.as_str()?;
                if clock == "utc" {
                    Some(chrono::DateTime::parse_from_rfc3339(raw).ok()?.naive_utc())
                } else {
                    query::parse_local_bound(raw).ok()
                }
            };
            if selector[start].is_null() && selector[end].is_null() {
                return false;
            }
            let Some((min, max)) =
                bounds.and_then(|v| parse(&v[clock]["min"]).zip(parse(&v[clock]["max"])))
            else {
                return true;
            };
            // The search includes the lower bound and excludes the upper
            // bound at nanosecond precision. Check one-sided ranges too.
            (!selector[start].is_null()
                && parse(&selector[start]).is_none_or(|t| t < min || t > max))
                || (!selector[end].is_null()
                    && parse(&selector[end])
                        .is_none_or(|t| t <= min || t - max > chrono::TimeDelta::nanoseconds(1)))
        })
}

impl Counts {
    pub(super) fn read(
        conn: &Connection,
        state: &State,
        claims: &[Claim<'_>],
        cited: &BTreeSet<i64>,
        samples: &[Evidence],
        originals: &Originals,
    ) -> Result<Self> {
        let ids: BTreeSet<_> = claims
            .iter()
            .filter(|c| c.kind == "negative" || c.quantity.is_some())
            .flat_map(|c| c.queries.iter().copied())
            .collect();
        let gap_lines = claims
            .iter()
            .filter(|c| {
                GAP.find_iter(c.text).any(|m| {
                    let prefix = c.text[..m.start()].trim_end().to_ascii_lowercase();
                    !matches!(
                        prefix.split_whitespace().next_back(),
                        Some("no" | "without")
                    )
                })
            })
            .map(|c| c.line)
            .take(5)
            .collect();
        let gap_records = samples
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
        let mut results = Self {
            gap_lines,
            gap_records,
            ..Default::default()
        };
        if ids.is_empty() {
            return Ok(results);
        }
        let mut saved = BTreeMap::new();
        let mut sources = BTreeSet::new();
        for &id in ids.iter().take(64) {
            match report::saved_query_evidence(state, id) {
                Ok(q) => {
                    if bounded(&q["selector"])
                        && let Some(source) = scoped_source(&q["selector"])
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
            let source = scoped_source(selector);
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
            let total = q["measurement"]["records"].as_u64().filter(|&n| {
                fresh
                    && q["kind"] == "count"
                    && q["complete"] == true
                    && selector.is_object()
                    && selector["patterns"].is_null()
                    && q["measurement"]["patterns"].is_null()
                    && q["result_count"] == n
                    && q["measurement"]["complete"] == true
                    && q["omitted"]
                        .as_object()
                        .is_some_and(|m| m.values().all(|v| v == 0))
                    && (n > 0 || exact_zero)
            });
            let examples = if fresh && q["kind"] == "count" {
                quantity::replay(conn, state, selector, id, claims, originals).unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            let period_gap = bounded(selector)
                && (source.is_none()
                    || outside_period(
                        selector,
                        bounds
                            .iter()
                            .find(|row| row["source_id"].as_i64() == source),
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
                exact,gap,positive:positive_count,total,examples,selector:selector.clone(),
                check:json!({"test":"coverage","query":format!("Q{id}"),"complete_zero":exact_zero,
                    "capture_sha256":q["capture_sha256"],"complete_current_total":total,
                    "inventory_complete":inventory_ok,"index_revision_matches":fresh,"time_bounded":bounded(selector),
                    "period_gap_or_unknown":period_gap,"continuity_verified":false,
                    "competing_count":competing.map(|other|format!("Q{other}")),
                    "competing_count_cited":competing.is_some_and(|other|cited.contains(other)),
                    "positive_count":positive_count,
                    "matching_records":if q["kind"]=="count" && q["measurement"]["patterns"].is_null() {q["measurement"]["records"].as_u64()} else {None}})
            });
        }
        Ok(results)
    }

    pub(super) fn possible_gap(&self) -> bool {
        !self.gap_lines.is_empty() || !self.gap_records.is_empty()
    }

    pub(super) fn assess_quantity(&self, claim: &mut Claim<'_>) {
        let Some(assertion) = claim.quantity else {
            return;
        };
        let Some((&id, count)) = claim
            .queries
            .first()
            .and_then(|id| self.measurements.get_key_value(id))
            .filter(|_| claim.queries.len() == 1)
        else {
            if assertion.number.is_some() && assertion.explicit && claim.queries.len() <= 1 {
                claim.issue(Unresolved,"Cite one saved [Q#] from lia_count next to the total, including zero. Use the exact fields, source and time window.");
                claim.blocking = true;
            }
            return;
        };
        if assertion.number.is_some()
            && assertion.explicit
            && !claim.citations.iter().any(|c| c.starts_with('Q'))
        {
            claim.issue(Unresolved,"Cite the complete [Q#] directly beside this total. A Finding alone can refer to a different scope.");
            claim.blocking = true;
            return;
        }
        if claim.kind != "negative" {
            claim.checks.push(count.check.clone());
        }
        if assertion.example {
            for &(_, record) in &claim.direct {
                let matched = count.examples.get(&record);
                claim.checks.push(
                    json!({"test":"selector_membership","query":format!("Q{id}"),
                    "record":format!("E{record}"),"status":match matched {
                        Some(true) => "match", Some(false) => "conflict", None => "unavailable"
                    }}),
                );
                if matched != Some(&true) {
                    if matched == Some(&false) {
                        claim.issue(Contradicted,"The cited example fails the saved selector. Check the record ID, field vs path, value types and time bounds. Rerun lia_count or correct the example.");
                    } else {
                        claim.issue(Unresolved,"A matching example needs a complete verified original and a current, replayable count.");
                    }
                    claim.blocking = true;
                    return;
                }
            }
        }
        if let Some(number) = assertion.number {
            if let Some(total) = count.total {
                if total != number {
                    claim.issue(Contradicted,"The reported total differs from the cited count. Check the selector and correct the quantity or citation.");
                    claim.blocking = true;
                    return;
                }
                if let Some(reason) = quantity::scope_conflict(claim.text, &count.selector) {
                    claim.issue(Unresolved, reason);
                    claim.blocking = true;
                    return;
                }
            } else {
                claim.issue(Unresolved,"This citation does not establish a complete, current total. Save a complete lia_count for the exact selector or state the limitation.");
                claim.blocking |= assertion.explicit;
                return;
            }
        }
        if claim.status == NotAssessed {
            claim.status = Supported;
        }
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
        let continuity_unknown = self.possible_gap();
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
            claim.blocking = true;
        } else if let Some(reason) = gap {
            claim.issue(Unresolved, reason);
        } else if exact && claim.queries.len() == 1 && !continuity_unknown {
            claim.status = Supported;
        } else {
            claim.issue(Unresolved,"A selector zero cannot establish broader absence or continuity. Use the exact saved zero insert and describe blind spots.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_extrema_cover_half_open_ranges_at_nanosecond_precision() {
        let bounds = json!({
            "utc":{"min":"2023-01-02T00:00:00Z", "max":"2023-01-02T01:00:00Z"},
            "local":{"min":"2023-01-02T08:00:00","max":"2023-01-02T09:00:00"}
        });
        let gap = |scope: Value| outside_period(&scope, Some(&bounds));
        assert!(!gap(
            json!({"from":"2023-01-02T01:00:00+01:00","to":"2023-01-02T01:00:00.000000001Z"})
        ));
        assert!(gap(json!({"to":"2023-01-02T01:00:00.000000002Z"})));
        assert!(gap(json!({"from":"2023-01-02T01:00:00.000000001Z"})));
        assert!(gap(json!({"to":"2023-01-02T00:00:00Z"})));
        assert!(!gap(
            json!({"local_from":"2023-01-02T08:00:00","local_to":"2023-01-02T09:00:00"})
        ));
        let bucket = json!({"within":{"scope":{"source":17,"local_from":"2023-01-02T07:00:00"},"grouping":{"mode":"field"}}});
        assert_eq!(scoped_source(&bucket), Some(17));
        assert!(gap(bucket));
        assert!(gap(
            json!({"within":{"scope":{"source":17},"grouping":{"mode":"time"}}})
        ));
    }
}
