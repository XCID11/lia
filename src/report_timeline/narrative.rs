//! Prose can refer to other times in an event. Warn about likely discrepancies
//! without treating them as failed timeline checks.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use chrono::SubsecRound;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde_json::{Value, json};

use super::{Timeline, TimelineReview, parse_time};
use crate::report::Citations;

// Keyed by byte offset, with one-based line number and evidence ID.
type References = BTreeMap<usize, (usize, i64)>;

pub(super) fn references(markdown: &str, citations: &Citations) -> References {
    citations
        .review_occurrences(markdown)
        .filter_map(|(label, at)| {
            let id = label.strip_prefix('E')?.parse::<i64>().ok()?;
            Some((at.byte_start, (at.line, id)))
        })
        .collect()
}

pub(super) struct Mention {
    id: i64,
    line: usize,
    finding: Option<i64>,
    reported: String,
}

// Recognize shorter clocks too, so a range with a short endpoint cannot
// accidentally look like a standalone timestamp. Compare only when the
// seconds component is present.
static CLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[T ])?",
        r"[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?",
        r"(?:[Zz]|[+-][0-9]{2}:?[0-9]{2}| (?:UTC|GMT|[+-][0-9]{2}:?[0-9]{2}))?\b"
    ))
    .unwrap()
});
static BREAK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[;\r\n]|[.!?]\s").unwrap());

impl Timeline {
    pub(crate) fn scan_findings(&mut self, findings: &BTreeMap<i64, Value>) {
        for (&id, finding) in findings {
            let Some(body) = finding["body"].as_str().filter(|s| s.contains(':')) else {
                continue;
            };
            let linked: BTreeSet<_> = finding["evidence"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_i64)
                .collect();
            if linked.is_empty() {
                continue;
            }
            let citations = Citations::scan(body);
            let mut refs = references(body, &citations);
            // Findings may use bare E labels. They are hints only for records
            // already linked to that Finding. Never add new review evidence.
            for warning in citations.warnings() {
                if let Some(label) = warning.suggested.as_deref()
                    && let Some(token) = label.strip_prefix("[E").and_then(|s| s.strip_suffix(']'))
                    && let Ok(record) = token.parse::<i64>()
                    && let Some(relative) = warning.candidate.find('E')
                {
                    refs.insert(warning.byte_start + relative, (warning.line, record));
                }
            }
            self.scan_text(body, refs, Some((id, &linked)));
        }
    }

    pub(super) fn scan_text(
        &mut self,
        text: &str,
        refs: References,
        finding: Option<(i64, &BTreeSet<i64>)>,
    ) {
        if refs.is_empty() || !text.contains(':') {
            return;
        }
        let mut times = BTreeMap::new();
        let mut hidden = 0;
        for (event, span) in Parser::new_ext(text, Options::ENABLE_TABLES).into_offset_iter() {
            match event {
                Event::Start(
                    Tag::Table(_)
                    | Tag::BlockQuote(_)
                    | Tag::CodeBlock(_)
                    | Tag::Link { .. }
                    | Tag::Image { .. },
                ) => hidden += 1,
                Event::End(
                    TagEnd::Table
                    | TagEnd::BlockQuote(_)
                    | TagEnd::CodeBlock
                    | TagEnd::Link
                    | TagEnd::Image,
                ) => hidden -= 1,
                Event::Text(_) if hidden == 0 => {
                    for m in CLOCK.find_iter(&text[span.clone()]) {
                        times.insert(span.start + m.start(), m.as_str());
                    }
                }
                _ => {}
            }
        }

        // Associate only a single time and reference per clause. Several
        // events in one clause require an explicit group after each clock,
        // e.g. "12:10:42 (E3, start) ... 12:11:08 (E4, end)".
        let mut start = 0;
        for end in BREAK.find_iter(text).map(|m| m.end()).chain([text.len()]) {
            let clause = start..end;
            start = end;
            let records = refs.range(clause.clone()).collect::<Vec<_>>();
            if records.is_empty() || text[clause.clone()].contains('<') {
                continue;
            }
            let clocks = times.range(clause).collect::<Vec<_>>();
            if records.len() != clocks.len() {
                continue;
            }
            if records.len() > 1
                && !records
                    .iter()
                    .zip(&clocks)
                    .all(|((pos, _), (time, stamp))| {
                        let after = **time + stamp.len();
                        text.get(after..**pos).is_some_and(|gap| {
                            gap.trim_start().starts_with('(') && !gap.contains(')')
                        })
                    })
            {
                continue;
            }
            for ((_, &(line, id)), (&pos, &stamp)) in records.into_iter().zip(clocks) {
                if text[..pos].ends_with('~')
                    || stamp.len() > 40
                    || finding.is_some_and(|(_, linked)| !linked.contains(&id))
                {
                    continue;
                }
                self.clocks.entry(id).or_default();
                self.mentions.push(Mention {
                    id,
                    line,
                    finding: finding.map(|(id, _)| id),
                    reported: stamp.to_owned(),
                });
            }
        }
    }

    pub(super) fn warn_about_timestamps(
        &self,
        review: &mut TimelineReview,
        order: impl Iterator<Item = Value>,
    ) {
        // Reserve space for the table checks and draft line mappings within
        // the Pi preview. Always report how many other warnings remain.
        let mut remaining =
            super::PREVIEW_BYTES.saturating_sub(serde_json::to_vec(review).unwrap().len());
        if review.mismatched > 0 {
            // Keep the first blocking row visible even in a long list of advisories.
            remaining = remaining.saturating_sub(512);
        }
        let narrative = self.mentions.iter().filter_map(|mention| {
            let record = &self.clocks[&mention.id];
            if mention.matches(record) != Some(false) {
                return None;
            }
            let mut issue = json!({
                "citation":format!("E{}",mention.id), "reason":"possible_timestamp_mismatch",
                "reported":mention.reported, "actual":record["original_timestamp"],
            });
            if let Some(id) = mention.finding {
                issue["finding"] = json!(format!("F{id}"));
                issue["finding_line"] = json!(mention.line);
            } else {
                issue["line"] = json!(mention.line);
            }
            Some(issue)
        });
        for issue in order.chain(narrative) {
            let size = serde_json::to_vec(&issue).unwrap().len() + 32;
            if size <= remaining {
                remaining -= size;
                review.timestamp_warnings.push(issue);
            } else {
                review.timestamp_warnings_omitted += 1;
            }
        }
    }
}

impl Mention {
    fn matches(&self, record: &Value) -> Option<bool> {
        let abbreviated = self.reported.as_bytes().get(2) == Some(&b':');
        let full = if abbreviated {
            // Compare just wall-clock time. Never infer a date or UTC offset.
            let date = record["local_timestamp"].as_str()?.get(..10)?;
            format!("{date}T{}", self.reported)
        } else {
            self.reported.clone()
        };
        let (time, digits, key) = parse_time(&full)?;
        if abbreviated && key != "local_timestamp" {
            return None;
        }
        let (actual, _, _) = parse_time(record[key].as_str()?)?;
        Some(time == actual.trunc_subsecs(digits))
    }
}
