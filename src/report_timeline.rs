//! Cross-check timestamp columns against the indexed clocks of direct citations.
//! This covers displayed times only. It cannot validate an event description.
mod narrative;

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDateTime, SubsecRound};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{query, report::Citations};

const MAX_ISSUES: usize = 6;
// Leave room below Pi's 4 KiB preview for the physical line numbers.
pub(crate) const PREVIEW_BYTES: usize = 3600;

// Keep the complete issue summary below Pi's 4 KiB per-field preview
// even when a selected clock field contains escaped, non-time text.
fn timestamp_preview(text: &str) -> Option<&str> {
    (text.len() <= 96 && !text.chars().any(char::is_control)).then_some(text)
}

struct Row {
    line: usize,
    reported: String,
    ids: Vec<i64>,
}

#[derive(Default)]
pub(crate) struct Timeline {
    rows: Vec<Row>,
    clocks: BTreeMap<i64, Value>,
    mentions: Vec<narrative::Mention>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct TimelineReview {
    pub(crate) rows: usize,
    pub(crate) matched: usize,
    pub(crate) mismatched: usize,
    pub(crate) unassessed: usize,
    pub(crate) issues: Vec<Value>,
    pub(crate) issues_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) timestamp_warnings: Vec<Value>,
    #[serde(default)]
    pub(crate) timestamp_warnings_omitted: usize,
}

impl Timeline {
    pub(crate) fn scan(markdown: &str, citations: &Citations) -> Self {
        let mut timeline = Self::default();
        if citations.ids.evidence.is_empty() {
            return timeline;
        }
        // Reuse the citation scanner's visibility rules for escaped, linked,
        // and literal examples. Associate by byte span, never by ID proximity.
        let direct = narrative::references(markdown, citations);
        let mut quoted = 0;
        let mut header = false;
        let mut columns = Vec::new();
        let mut column = 0;
        let mut row = 0..0;
        for (event, span) in Parser::new_ext(markdown, Options::ENABLE_TABLES).into_offset_iter() {
            match event {
                Event::Start(Tag::BlockQuote(_)) => quoted += 1,
                Event::End(TagEnd::BlockQuote(_)) => quoted -= 1,
                Event::Start(Tag::TableHead) => {
                    header = true;
                    columns.clear();
                    column = 0;
                }
                Event::Start(Tag::TableRow) => {
                    header = false;
                    row = span;
                    column = 0;
                }
                Event::Start(Tag::TableCell) if quoted == 0 => {
                    let cell = markdown[span].trim();
                    if header {
                        if matches!(
                            cell.trim_matches('*').to_ascii_lowercase().as_str(),
                            "time" | "timestamp" | "event time" | "event timestamp"
                        ) {
                            columns.push(column);
                        }
                    } else if columns == [column] && !cell.contains('`') {
                        let mut refs = direct.range(row.clone()).map(|(_, pair)| *pair);
                        if let Some((line, first)) = refs.next() {
                            let mut ids = vec![first];
                            ids.extend(refs.map(|(_, id)| id));
                            ids.sort_unstable();
                            ids.dedup();
                            for id in &ids {
                                timeline.clocks.entry(*id).or_default();
                            }
                            timeline.rows.push(Row {
                                line,
                                reported: cell.trim_matches('*').to_owned(),
                                ids,
                            });
                        }
                    }
                    column += 1;
                }
                _ => {}
            }
        }
        timeline.scan_text(markdown, direct, None);
        timeline
    }

    // Consume the full verification batches, independent of preview limits.
    pub(crate) fn observe(&mut self, id: i64, record: &Value) {
        if let Some(clocks) = self.clocks.get_mut(&id) {
            *clocks = json!({
                "local_timestamp":record["local_timestamp"], "timestamp":record["timestamp"],
                "original_timestamp":record["original_timestamp"].as_str().and_then(timestamp_preview),
            });
        }
    }

    pub(crate) fn finish(self) -> TimelineReview {
        let mut mismatched = 0;
        let mut unassessed = 0;
        let mut failures = Vec::new();
        let mut skipped = Vec::new();
        for row in &self.rows {
            let reported = parse_time(&row.reported);
            let problem = row.ids.iter().find_map(|id| {
                let record = &self.clocks[id];
                let comparison = reported.and_then(|(time, digits, key)| {
                    let indexed = record[key].as_str()?;
                    let (actual, _, _) = parse_time(indexed)?;
                    Some(time == actual.trunc_subsecs(digits))
                });
                (comparison != Some(true)).then_some((id, record, comparison))
            });
            let Some((id, record, comparison)) = problem else {
                continue;
            };
            // A group can legitimately cite context records at other times.
            // Only one unambiguous association can establish a mismatch.
            let (issues, reason) = if row.ids.len() == 1 && comparison == Some(false) {
                mismatched += 1;
                (&mut failures, "timestamp_mismatch")
            } else {
                unassessed += 1;
                let reason = if row.ids.len() > 1 {
                    "multiple_references"
                } else if reported.is_none() {
                    "unsupported_timestamp"
                } else {
                    "clock_unavailable"
                };
                (&mut skipped, reason)
            };
            if issues.len() < MAX_ISSUES {
                issues.push(json!({
                    "line":row.line, "citation":format!("E{id}"), "reason":reason,
                    "reported":timestamp_preview(&row.reported),
                    "actual":record["original_timestamp"],
                }));
            }
        }
        failures.extend(skipped.into_iter().take(MAX_ISSUES - failures.len()));
        let rows = self.rows.len();
        let mut review = TimelineReview {
            rows,
            matched: rows - mismatched - unassessed,
            mismatched,
            unassessed,
            issues_omitted: mismatched + unassessed - failures.len(),
            issues: failures,
            ..TimelineReview::default()
        };
        self.warn_about_timestamps(&mut review);
        review
    }
}

// A bare wall time never acquires an offset. Compare instants only when
// the draft supplies an offset and the index has a normalized timestamp.
pub(crate) fn parse_time(text: &str) -> Option<(NaiveDateTime, u16, &'static str)> {
    let suffix = text.get(19..)?;
    let digits = suffix.strip_prefix('.').map_or(0, |fraction| {
        fraction.bytes().take_while(u8::is_ascii_digit).count()
    });
    if digits > 9 {
        return None;
    }
    if let Ok(instant) = DateTime::parse_from_rfc3339(text) {
        Some((instant.naive_utc(), digits as u16, "timestamp"))
    } else {
        let local = query::parse_local_bound(&text.replacen(' ', "T", 1)).ok()?;
        Some((local, digits as u16, "local_timestamp"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(body: &str) -> TimelineReview {
        let mut timeline = Timeline::scan(body, &Citations::scan(body));
        timeline.observe(
            1,
            &json!({
                "original_timestamp":"2025-02-03 04:05:06.7890123",
                "local_timestamp":"2025-02-03T04:05:06.789012300",
            }),
        );
        timeline.observe(
            2,
            &json!({
                "original_timestamp":"2025-02-03T04:05:06.456+01:00",
                "local_timestamp":"2025-02-03T04:05:06.456000",
                "timestamp":"2025-02-03T03:05:06.456000Z",
            }),
        );
        timeline.finish()
    }

    #[test]
    fn checks_each_occurrence_at_displayed_precision() {
        let result = check(concat!(
            "| Timestamp | Event | Evidence reference |\r\n",
            "| --- | --- | --- |\r\n",
            "| 2025-02-03 04:05:06.7890123 | a | [E1] |\r\n",
            "| 2025-02-03T04:05:06.789 | b | [E1] |\r\n",
            "| 2025-02-03 04:05:06 | c | [E1][E2] |\r\n",
            "| 2025-02-03 04:05:06.7890124 | d | [E1] |\r\n",
            "| 2025-02-03 04:05:11 | e | [E1] [E1] |\r\n",
        ));
        assert_eq!(result.rows, 5);
        assert_eq!(result.matched, 3);
        assert_eq!(result.mismatched, 2);
        assert_eq!(
            result.issues[0],
            json!({
                "reason":"timestamp_mismatch", "line":6, "citation":"E1",
                "reported":"2025-02-03 04:05:06.7890124", "actual":"2025-02-03 04:05:06.7890123",
            })
        );
        assert_eq!(result.issues[1]["line"], 7);
    }

    #[test]
    fn compares_only_like_clocks_and_flags_ambiguous_rows() {
        let result = check(concat!(
            "Evidence | **Time**\n---|---\n",
            "[E2] | 2025-02-03T03:05:06Z\n",
            "[E2] | 2025-02-03T05:05:06.456+02:00\n",
            "[E1] | 2025-02-03T04:05:06.7890123Z\n",
            "[E1] [E2] | 2025-02-03T04:05:06.456\n",
            "[E3] | 2025-02-03 04:05:06\n",
            "[E1] | Unknown\n",
        ));
        assert_eq!(result.matched, 2);
        assert_eq!(result.mismatched, 0);
        assert_eq!(result.unassessed, 4);
        assert_eq!(result.issues[0]["reason"], "clock_unavailable");
        assert_eq!(result.issues[1]["reason"], "multiple_references");
        assert_eq!(result.issues[3]["reason"], "unsupported_timestamp");
    }

    #[test]
    fn ignores_non_event_columns_and_literal_examples() {
        let result = check(concat!(
            "Date due | Evidence\n---|---\n2025-02-03 04:05:11 | [E1]\n\n",
            "> Time | Evidence\n> ---|---\n> 2025-02-03 04:05:11 | [E1]\n\n",
            "```\nTime | Evidence\n---|---\n2025-02-03 04:05:11 | [E1]\n```\n\n",
            "Time | Evidence\n---|---\n",
            "2025-02-03 04:05:11 | `[E1]` \\[E1] [E2](url) [F1] [Q2]\n",
            "`2025-02-03 04:05:11` | [E1]\n",
        ));
        assert_eq!(result.rows, 0);
    }

    #[test]
    fn bounded_preview_prioritizes_mismatches_after_unassessed_rows() {
        let mut body = String::from("Timestamp | Ref\n---|---\n");
        body.push_str(&"Unknown | [E2]\n".repeat(MAX_ISSUES + 2));
        body.push_str("2025-02-03 04:05:11 | [E1]\n");
        let result = check(&body);
        assert_eq!(result.unassessed, MAX_ISSUES + 2);
        assert_eq!(result.mismatched, 1);
        assert_eq!(result.issues[0]["citation"], "E1");
        assert_eq!(result.issues_omitted, 3);
    }

    #[test]
    fn narrative_warnings_locate_repeated_claims_without_blocking_rows() {
        let review = check(concat!(
            "| Timestamp | Evidence |\n| --- | --- |\n| 2025-02-03 04:05:06.7890123 | [E1] |\n\n",
            "Changed at 04:05:06.7890124 [E1]. Processed at 04:05:06.456 [E2].\n\n",
            "### Evidence\n\n- [E1] Change, 2025-02-03 04:05:07.\n",
            "- [E2] Processed at 2025-02-03T03:05:06Z.\n",
        ));
        assert_eq!((review.rows, review.matched, review.mismatched), (1, 1, 0));
        assert_eq!(review.timestamp_warnings.len(), 2);
        let first = &review.timestamp_warnings[0];
        assert_eq!(first["citation"], "E1");
        assert_eq!(first["reported"], "04:05:06.7890124");
        assert_eq!(first["actual"], "2025-02-03 04:05:06.7890123");
        assert_eq!(first["line"], 5);
        assert_eq!(review.timestamp_warnings[1]["line"], 9);
    }

    #[test]
    fn finding_warnings_use_only_linked_records_and_finding_coordinates() {
        let mut timeline = Timeline::default();
        timeline.scan_findings(&BTreeMap::from([(
            5,
            json!({
                "body":concat!(
                    "Other references at 08:04:18 [E3] and E7.\n",
                    "08:01:00 submitted [E7]; acknowledgment at 08:03:00 [E3].\n",
                    "First at 08:02:00 (id, E7, ordered) then 08:02:01 (E8).\n",
                    "At 08:03:00 [E8] [E3].\n"
                ),
                "evidence":[7,8]
            }),
        )]));
        for id in [3, 7, 8] {
            timeline.observe(
                id,
                &json!({
                    "original_timestamp":"2025-06-10T08:00:00",
                    "local_timestamp":"2025-06-10T08:00:00",
                }),
            );
        }
        let review = timeline.finish();
        assert_eq!(review.timestamp_warnings.len(), 3);
        for (i, item) in review.timestamp_warnings.iter().enumerate() {
            assert_eq!(item["finding"], "F5");
            assert!(item.get("line").is_none());
            assert_eq!(item["finding_line"], [2, 3, 3][i]);
            assert_eq!(item["citation"], ["E7", "E7", "E8"][i]);
        }
    }

    #[test]
    fn ambiguous_or_literal_prose_clocks_do_not_raise_warnings() {
        let review = check(concat!(
            "At 03:00:00 [E1] [E2]. From 02:00:00 to 05:00:00 [E1].\n",
            "At 03:00:00 and 04:00:00 [E1] [E2].\n",
            "> 03:00:00 [E1].\n\n",
            "Example `03:00:00` [E1]. <code>04:00:00</code> [E2].\n",
            "Estimate ~03:00:00 [E1]. The link is [04:00:00](url) [E2].\n",
            "At 2025-02-03T01:02:03Z [E1]. At 2025-02-03 03:05:06 UTC [E2].\n",
            "| Time | Evidence |\n| --- | --- |\n| 2025-02-03 04:05:07 | [E1] |\n",
        ));
        assert_eq!(review.mismatched, 1);
        assert!(review.timestamp_warnings.is_empty());
    }

    #[test]
    fn advisory_preview_discloses_omissions() {
        let review = check(&"At 04:05:11 [E1].\n".repeat(100));
        assert!(review.timestamp_warnings_omitted > 0);
        assert_eq!(
            review.timestamp_warnings.len() + review.timestamp_warnings_omitted,
            100
        );
        assert!(serde_json::to_vec(&review).unwrap().len() < 4096);
    }
}
