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
    column_clock: Clock,
    ids: Vec<i64>,
}

struct MatchedRow<'a> {
    row: &'a Row,
    time: NaiveDateTime,
    digits: u16,
    // None denotes a normalized instant. Local clocks always need a source.
    local_source: Option<i64>,
}

impl MatchedRow<'_> {
    fn before(&self, other: &Self) -> bool {
        let digits = self.digits.min(other.digits);
        self.time.trunc_subsecs(digits) < other.time.trunc_subsecs(digits)
    }
}

fn order_warnings(rows: &[MatchedRow<'_>]) -> impl Iterator<Item = Value> {
    // Consecutive physical lines exclude uncited rows, failed comparisons,
    // and table boundaries (each new table requires a header and separator).
    rows.chunk_by(|a, b| a.row.line + 1 == b.row.line && a.local_source == b.local_source)
        // A newest-first sequence is legitimate. Warn only on mixed order.
        .filter(|run| run.windows(2).any(|pair| pair[0].before(&pair[1])))
        .flat_map(|run| run.windows(2))
        .filter(|pair| pair[1].before(&pair[0]))
        .map(|pair| {
            let (previous, current) = (pair[0].row, pair[1].row);
            json!({
                "reason":"out_of_order", "line":current.line,
                "citation":format!("E{}", current.ids[0]), "reported":timestamp_preview(&current.reported),
                "previous_citation":format!("E{}", previous.ids[0]), "previous_reported":timestamp_preview(&previous.reported),
            })
        })
}

#[derive(Clone, Copy, PartialEq)]
enum Clock {
    Unspecified,
    Local,
    Utc,
    Unknown,
}

fn clock_label(label: &str) -> Clock {
    match label.trim().to_ascii_lowercase().as_str() {
        "local" | "local time" | "local clock" | "source-local" | "source local"
        | "source-local time" | "source local time" => Clock::Local,
        "utc" => Clock::Utc,
        _ => Clock::Unknown,
    }
}

fn annotated(text: &str) -> (&str, Clock) {
    if let Some((base, label)) = text.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
        return (base.trim_end(), clock_label(label));
    }
    if let Some((base, label)) = text.rsplit_once(' ')
        && let clock @ (Clock::Local | Clock::Utc) = clock_label(label)
    {
        return (base.trim_end(), clock);
    }
    (text, Clock::Unspecified)
}

fn time_column(header: &str) -> Option<Clock> {
    let header = header.trim_matches('*').to_ascii_lowercase();
    let (name, clock) = annotated(&header);
    match name.trim_matches('*') {
        "time" | "timestamp" | "event time" | "event timestamp" => Some(clock),
        _ => {
            let prefix = name
                .strip_suffix(" time")
                .or_else(|| name.strip_suffix(" timestamp"))?;
            let basis = clock_label(prefix);
            (basis != Clock::Unknown).then_some(basis.combine(clock))
        }
    }
}

fn time_cell(cell: &str, event_table: bool) -> Option<String> {
    let text = cell.trim_matches('*');
    if !text.contains('`') {
        return Some(text.to_owned());
    }
    // In an explicit event table a timestamp can be typeset as code, with
    // its clock annotation outside the span. Leave literal examples alone.
    if !event_table {
        return None;
    }
    let (stamp, suffix) = text.strip_prefix('`')?.split_once('`')?;
    if stamp.is_empty() || suffix.contains('`') {
        return None;
    }
    let reported = format!("{stamp}{suffix}");
    parse_time(annotated(&reported).0)?;
    Some(reported)
}

impl Clock {
    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, clock) | (clock, Self::Unspecified) => clock,
            (a, b) if a == b => a,
            _ => Self::Unknown,
        }
    }
}

impl Row {
    // A free-form annotation can obscure the clock basis. An offset in
    // whole seconds cannot account for a different fractional second.
    // A matching fraction alone never validates an ambiguous timestamp.
    fn conflicting_fraction(&self, record: &Value) -> bool {
        let (stamp, clock) = annotated(&self.reported);
        if clock != Clock::Unknown
            || !matches!(self.column_clock, Clock::Unspecified | Clock::Local)
        {
            return false;
        }
        let Some((time, digits, "local_timestamp")) = parse_time(stamp) else {
            return false;
        };
        let Some((local, _, _)) = record["local_timestamp"].as_str().and_then(parse_time) else {
            return false;
        };
        digits > 0
            && time.trunc_subsecs(0) == local.trunc_subsecs(0)
            && time != local.trunc_subsecs(digits)
    }

    fn time(&self) -> Option<(NaiveDateTime, u16, &'static str)> {
        let (stamp, clock) = annotated(&self.reported);
        let (time, digits, key) = parse_time(stamp)?;
        // An explicit UTC label supplies the clock, never an offset for the
        // source. A missing normalized record clock stays unassessed.
        match self.column_clock.combine(clock) {
            Clock::Unknown => None,
            Clock::Local if key == "timestamp" => None,
            Clock::Utc if key == "local_timestamp" => Some((time, digits, "timestamp")),
            Clock::Utc if !stamp.ends_with(['Z', 'z']) && !stamp.ends_with("+00:00") => None,
            _ => Some((time, digits, key)),
        }
    }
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
    // Subset of unassessed rows. An indirect citation cannot establish
    // which individual record supplies a displayed event time.
    #[serde(default)]
    pub(crate) missing_record_citations: usize,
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
        // Reuse the citation scanner's visibility rules for escaped, linked,
        // and literal examples. Associate by byte span, never by ID proximity.
        let direct = narrative::references(markdown, citations);
        let mut lines = None;
        let mut quoted = 0;
        let mut header = false;
        let mut event_table = false;
        let mut reference_table = false;
        let mut columns = Vec::new();
        let mut column = 0;
        let mut row = 0..0;
        for (event, span) in Parser::new_ext(markdown, Options::ENABLE_TABLES).into_offset_iter() {
            match event {
                Event::Start(Tag::BlockQuote(_)) => quoted += 1,
                Event::End(TagEnd::BlockQuote(_)) => quoted -= 1,
                Event::Start(Tag::TableHead) => {
                    header = true;
                    event_table = false;
                    reference_table = false;
                    columns.clear();
                    column = 0;
                }
                Event::Start(Tag::TableRow) => {
                    header = false;
                    row = span;
                    column = 0;
                }
                Event::Start(Tag::TableCell) if quoted == 0 => {
                    let index = column;
                    column += 1;
                    let cell = markdown[span].trim();
                    if header {
                        if let Some(clock) = time_column(cell) {
                            columns.push((index, clock));
                        }
                        let name = cell.trim_matches('*').to_ascii_lowercase();
                        event_table |= matches!(
                            name.as_str(),
                            "event" | "event description" | "event time" | "event timestamp"
                        );
                        reference_table |= matches!(
                            name.as_str(),
                            "evidence" | "evidence reference" | "reference" | "ref"
                        );
                    } else if let &[(time_index, column_clock)] = columns.as_slice()
                        && index == time_index
                        && let Some(reported) = time_cell(cell, event_table)
                    {
                        let mut refs = direct.range(row.clone()).map(|(_, pair)| *pair);
                        let (line, ids) = if let Some((line, first)) = refs.next() {
                            let mut ids = vec![first];
                            ids.extend(refs.map(|(_, id)| id));
                            ids.sort_unstable();
                            ids.dedup();
                            for id in &ids {
                                timeline.clocks.entry(*id).or_default();
                            }
                            (line, ids)
                        } else {
                            // Do not infer a record from an arbitrary link or
                            // from a Finding or query attached to this row.
                            let source = &markdown[row.clone()];
                            let example = source.contains('`') || source.contains("\\[");
                            if !(event_table || (reference_table && !example))
                                || parse_time(annotated(&reported).0).is_none()
                            {
                                continue;
                            }
                            let line = lines
                                .get_or_insert_with(|| {
                                    crate::report::physical_line_starts(markdown)
                                })
                                .partition_point(|&start| start <= row.start);
                            (line, Vec::new())
                        };
                        timeline.rows.push(Row {
                            line,
                            reported,
                            column_clock,
                            ids,
                        });
                    }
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
                "source_id":record["source_id"],
                "local_timestamp":record["local_timestamp"], "timestamp":record["timestamp"],
                "original_timestamp":record["original_timestamp"].as_str().and_then(timestamp_preview),
            });
        }
    }

    pub(crate) fn finish(self) -> TimelineReview {
        let mut mismatched = 0;
        let mut unassessed = 0;
        let mut missing_record_citations = 0;
        let mut failures = Vec::new();
        let mut skipped = Vec::new();
        let mut matched_rows = Vec::new();
        for row in &self.rows {
            if row.ids.is_empty() {
                missing_record_citations += 1;
                unassessed += 1;
                if skipped.len() < MAX_ISSUES {
                    skipped.push(json!({
                        "line":row.line, "reason":"missing_record_citation",
                        "reported":timestamp_preview(&row.reported),
                    }));
                }
                continue;
            }
            let reported = row.time();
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
                // All citations matched at the displayed precision. A group
                // on a local clock must also share one source.
                if let Some((time, digits, key)) = reported {
                    let local_source = self.clocks[&row.ids[0]]["source_id"].as_i64();
                    if key == "timestamp"
                        || local_source.is_some_and(|source| {
                            row.ids
                                .iter()
                                .all(|id| self.clocks[id]["source_id"] == source)
                        })
                    {
                        matched_rows.push(MatchedRow {
                            row,
                            time,
                            digits,
                            local_source: if key == "timestamp" {
                                None
                            } else {
                                local_source
                            },
                        });
                    }
                }
                continue;
            };
            // A group can legitimately cite context records at other times.
            // Only one unambiguous association can establish a mismatch.
            let fraction_conflict =
                reported.is_none() && row.ids.len() == 1 && row.conflicting_fraction(record);
            let (issues, reason) =
                if row.ids.len() == 1 && (comparison == Some(false) || fraction_conflict) {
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
                let mut issue = json!({
                    "line":row.line, "citation":format!("E{id}"), "reason":reason,
                    "reported":timestamp_preview(&row.reported),
                    "actual":record["original_timestamp"],
                });
                if fraction_conflict {
                    issue["comparison"] = json!("fraction_only");
                }
                issues.push(issue);
            }
        }
        failures.extend(skipped.into_iter().take(MAX_ISSUES - failures.len()));
        let rows = self.rows.len();
        let mut review = TimelineReview {
            rows,
            matched: rows - mismatched - unassessed,
            mismatched,
            unassessed,
            missing_record_citations,
            issues_omitted: mismatched + unassessed - failures.len(),
            issues: failures,
            ..TimelineReview::default()
        };
        self.warn_about_timestamps(&mut review, order_warnings(&matched_rows));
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
    fn event_rows_check_local_fragment_citations_at_displayed_precision() {
        let result = check(concat!(
            "## Timeline\n\n",
            "Timestamp | Event | Evidence reference\n---|---|---\n",
            "2025-02-03 04:05:06.789 | received | [E1](#evidence) [F4](#analysis)\n",
            "`2025-02-03 04:05:06.7890124` (local) | posted | [E1](#records)\n",
            "2025-02-03 04:05:07 | closed | [E2](#references)\n",
            "`2025-02-03T03:05:06Z` | verified | [E2](#references)\n",
            "2025-02-03 04:05:06 (unspecified basis) | changed | [E2](#references)\n",
        ));
        assert_eq!((result.rows, result.matched, result.mismatched), (5, 2, 2));
        assert_eq!(result.missing_record_citations, 0);
        assert_eq!(result.issues[0]["line"], 6);
        assert_eq!(result.issues[0]["citation"], "E1");
        assert_eq!(result.issues[1]["citation"], "E2");
        assert_eq!(result.issues[2]["reason"], "unsupported_timestamp");
    }

    #[test]
    fn prose_in_time_cells_cannot_hide_conflicting_fractions_or_establish_a_clock() {
        let review = check(concat!(
            "Time | Event | Ref\n---|---|---\n",
            "2025-02-03 04:05:06.781 (next item) | posted | [E1](#details)\n",
            "2025-02-03 04:05:06.789 (first item) | sent | [E1](#details)\n",
            "2025-02-03 04:05:06 (another time) | edited | [E1](#details)\n",
        ));
        assert_eq!(
            (review.mismatched, review.unassessed, review.matched),
            (1, 2, 0)
        );
        assert_eq!(review.issues[0]["comparison"], "fraction_only");
    }

    #[test]
    fn dated_rows_without_direct_citations_are_unassessed_even_without_any_records() {
        let result = check(concat!(
            "## Timeline\r\n\r\n",
            "Event | Timestamp | Evidence reference\r\n---|---|---\r\n",
            "received | 2025-02-03 04:05:06 | [E1](other.md#records)\r\n",
            "posted | 2025-02-03 04:05:07 | [F2](#analysis)\r\n",
            "closed | 2025-02-03 04:05:08 | [Q2]\r\n",
            "verified | 2025-02-03 04:05:09 (local) | —\r\n",
            "pending | unknown | [Q3]\r\n\r\n",
            "Time | Evidence\r\n---|---\r\n",
            "2025-02-03 04:05:10 | [record](#E1)\r\n",
        ));
        assert_eq!((result.rows, result.matched, result.mismatched), (5, 0, 0));
        assert_eq!(result.missing_record_citations, 5);
        assert_eq!(result.unassessed, 5);
        for (issue, line) in result.issues.iter().zip([5, 6, 7, 8, 13]) {
            assert_eq!(issue["line"], line);
            assert_eq!(issue["reason"], "missing_record_citation");
            assert!(issue.get("citation").is_none());
        }
        assert_eq!(result.issues[0]["reported"], "2025-02-03 04:05:06");
    }

    #[test]
    fn missing_references_are_bounded_and_do_not_hide_a_later_conflict() {
        let mut body = String::from("Timestamp | Event\n---|---\n");
        body.push_str(&"2025-02-03 04:05:06 | changed\n".repeat(MAX_ISSUES + 2));
        body.push_str("2025-02-03 04:05:11 | posted [E1]\n");
        let result = check(&body);
        assert_eq!(result.missing_record_citations, MAX_ISSUES + 2);
        assert_eq!(result.mismatched, 1);
        assert_eq!(result.issues[0]["reason"], "timestamp_mismatch");
        assert_eq!(result.issues_omitted, 3);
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
    fn annotated_times_use_the_declared_clock_at_displayed_precision() {
        let review = check(concat!(
            "Timestamp | Ref\n---|---\n",
            "2025-02-03 04:05:06.7890123 (local) | [E1]\n",
            "2025-02-03 04:05:06.7890124 (local) | [E1]\n",
            "2025-02-03T04:05:06.45 (source-local) | [E2]\n",
            "2025-02-03 03:05:06 UTC | [E2]\n",
            "2025-02-03T03:05:06.456+00:00 (UTC) | [E2]\n\n",
            "**Event time** (local) | Ref\n---|---\n",
            "2025-02-03 04:05:06 | [E2]\n\n",
            "Timestamp (UTC) | Ref\n---|---\n",
            "2025-02-03 03:05:06 | [E2]\n",
            "2025-02-03 04:05:06 | [E2]\n\n",
            "UTC time | Ref\n---|---\n",
            "2025-02-03 03:05:06 (utc) | [E2]\n",
        ));
        assert_eq!((review.rows, review.matched, review.mismatched), (9, 7, 2));
        assert_eq!(
            review.issues[0]["reported"],
            "2025-02-03 04:05:06.7890124 (local)"
        );
        assert_eq!(review.issues[1]["line"], 16);
    }

    #[test]
    fn unknown_missing_or_conflicting_table_clocks_stay_unassessed() {
        let review = check(concat!(
            "Time | Ref\n---|---\n",
            "2025-02-03 04:05:06 (UTC) | [E1]\n",
            "2025-02-03 04:05:06 (unknown local zone) | [E1]\n",
            "2025-02-03 04:05:06 (UTC+03) | [E2]\n",
            "2025-02-03T04:05:06+01:00 (utc) | [E2]\n\n",
            "Time (UTC) | Ref\n---|---\n",
            "2025-02-03 04:05:06 (local) | [E2]\n\n",
            "Source-local timestamp | Ref\n---|---\n",
            "2025-02-03T03:05:06Z | [E2]\n\n",
            "Event timestamp (PST) | Ref\n---|---\n",
            "2025-02-03 04:05:06 | [E2]\n",
        ));
        assert_eq!(
            (review.rows, review.unassessed, review.mismatched),
            (7, 7, 0)
        );
        assert_eq!(review.issues[0]["reason"], "clock_unavailable");
        assert_eq!(review.issues[1]["reason"], "unsupported_timestamp");
    }

    #[test]
    fn ignores_non_event_columns_and_literal_examples() {
        let result = check(concat!(
            "Time | Count\n---|---\n2025-02-03 04:05:11 | 4 [Q1]\n\n",
            "Event time | Event\n---|---\nunknown | not observed\n\n",
            "> Timestamp | Event\n> ---|---\n> 2025-02-03 04:05:11 | example\n\n",
            "Date due | Evidence\n---|---\n2025-02-03 04:05:11 | [E1]\n\n",
            "> Time | Evidence\n> ---|---\n> 2025-02-03 04:05:11 | [E1]\n\n",
            "```\nTime | Evidence\n---|---\n2025-02-03 04:05:11 | [E1]\n```\n\n",
            "Time | Evidence\n---|---\n",
            "2025-02-03 04:05:11 | `[E1]` \\[E1] [E2](url) [F1] [Q2]\n",
            "`2025-02-03 04:05:11` | [E1]\n",
        ));
        assert_eq!(result.rows, 0);
    }

    fn sequence(rows: &str) -> TimelineReview {
        let body = format!("Timestamp | Ref\n---|---\n{rows}");
        let mut timeline = Timeline::scan(&body, &Citations::scan(&body));
        for (id, source, seconds) in [
            (1, 1, "01.1"),
            (2, 1, "02.2"),
            (3, 1, "01.9"),
            (4, 2, "00.1"),
        ] {
            let local = format!("2025-02-03T04:05:{seconds}");
            timeline.observe(
                id,
                &json!({
                    "source_id":source, "local_timestamp":local, "timestamp":format!("{local}Z"),
                }),
            );
        }
        timeline.finish()
    }

    #[test]
    fn mixed_order_advisories_compare_verified_peers_on_the_displayed_clock() {
        let grouped = sequence(concat!(
            "2025-02-03 04:05:02 | [E2]\n",
            "2025-02-03 04:05:01 | [E1] [E3]\n",
            "2025-02-03 04:05:02 | [E2]\n",
        ));
        assert_eq!(grouped.timestamp_warnings.len(), 1);
        assert_eq!(grouped.timestamp_warnings[0]["line"], 4);
        let review = sequence(concat!(
            "2025-02-03 04:05:01.1 (local) | [E1]\n",
            "2025-02-03 04:05:02 | [E2]\n",
            "2025-02-03 04:05:01.9 | [E3]\n",
            "2025-02-03 04:05:01.1 | [E1]\n\n",
            "Time | Ref\n---|---\n",
            "2025-02-03T04:05:01.1Z | [E1]\n",
            "2025-02-03T03:05:01.9-01:00 | [E3]\n",
            "2025-02-03 04:05:00 (UTC) | [E4]\n",
        ));
        assert_eq!((review.rows, review.matched, review.mismatched), (7, 7, 0));
        assert_eq!(review.timestamp_warnings.len(), 3);
        for (warning, line) in review.timestamp_warnings.iter().zip([5, 6, 12]) {
            assert_eq!(warning["reason"], "out_of_order");
            assert_eq!(warning["line"], line);
        }
        assert_eq!(review.timestamp_warnings[0]["citation"], "E3");
        assert_eq!(review.timestamp_warnings[0]["previous_citation"], "E2");
    }

    #[test]
    fn order_skips_gaps_ties_mixed_clocks_and_descending_tables() {
        let prefix = "2025-02-03 04:05:01.1 | [E1]\n2025-02-03 04:05:01.9 | [E3]\n";
        for tail in [
            "2025-02-03 04:05:01 | [E1]\n",
            "2025-02-03 04:05:00 | [E4]\n",
            "2025-02-03T04:05:01.1Z | [E1]\n",
            "2025-02-03 04:05:00 | [E1]\n",
            "Uncited | ...\n2025-02-03 04:05:01.1 | [E1]\n",
            "\nTime | Ref\n---|---\n2025-02-03 04:05:02 | [E2]\n2025-02-03 04:05:01 | [E1]\n",
        ] {
            assert!(
                sequence(&format!("{prefix}{tail}"))
                    .timestamp_warnings
                    .is_empty(),
                "{tail}"
            );
        }
        let many = sequence(&prefix.repeat(80));
        assert!(many.timestamp_warnings_omitted > 0);
        assert_eq!(
            many.timestamp_warnings.len() + many.timestamp_warnings_omitted,
            79
        );
        assert!(serde_json::to_vec(&many).unwrap().len() < 4096);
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
