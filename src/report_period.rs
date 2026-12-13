//! Render scoped time ranges and compare hand-written periods with evidence.
use std::{cmp::Ordering, collections::BTreeMap, sync::LazyLock};

use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, NaiveDateTime, SubsecRound, TimeDelta, Timelike};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use regex::{Match, Regex};
use serde_json::{Value, json};

use crate::{query, report, report_timeline::parse_time, state::State};

fn period_cell(markdown: &str) -> Option<(usize, &str)> {
    let mut period = false;
    for (event, span) in report::summary_table_events(markdown)? {
        match event {
            Event::End(TagEnd::Table) => break,
            Event::Start(Tag::TableRow) => period = false,
            Event::Start(Tag::TableCell) => {
                let raw = &markdown[span.clone()];
                let cell = raw.trim();
                if period {
                    return Some((span.start + raw.len() - raw.trim_start().len(), cell));
                }
                period = cell
                    .trim_matches('*')
                    .trim_end_matches(':')
                    .eq_ignore_ascii_case("Investigation time range");
            }
            _ => {}
        }
    }
    None
}

const RANGE_HELP: &str = "Use {{lia:range}} for one indexed source, {{lia:range S2}} for a specific source, or {{lia:range Q3}} for a complete saved count. Use actual IDs. For a manual period replace the entire cell.";

/// Never override a period supplied by the investigator. Source bounds cover
/// indexed records only. A subset must use its own saved count or manual text.
pub(crate) fn range_insert(
    conn: &duckdb::Connection,
    state: &State,
    draft: &str,
) -> Result<Option<(std::ops::Range<usize>, String)>> {
    if !draft.contains("{{lia:range") {
        return Ok(None);
    }
    let Some((offset, cell)) =
        period_cell(draft).filter(|(_, value)| value.starts_with("{{lia:range"))
    else {
        // Do not publish a placeholder copied into a translated or misplaced
        // table. Code examples and ordinary prose remain literal.
        for (event, span) in
            Parser::new_ext(draft, pulldown_cmark::Options::ENABLE_TABLES).into_offset_iter()
        {
            if matches!(event, Event::Start(Tag::TableCell)) {
                ensure!(
                    !draft[span].trim_start().starts_with("{{lia:range"),
                    "Place the range marker in the opening Field / Value table under Investigation time range or write the period manually."
                );
            }
        }
        return Ok(None);
    };
    let rest = &cell["{{lia:range".len()..];
    let arg = rest.strip_suffix("}}").context(RANGE_HELP)?.trim();
    let id = |text: &str| -> Result<i64> {
        let id = text
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0 && v.to_string() == text);
        id.context(RANGE_HELP)
    };
    let (label, total, clocks) = if let Some(value) = arg.strip_prefix('Q') {
        let q = id(value)?;
        let saved = report::saved_query_evidence(state, q)?;
        let measurement = &saved["measurement"];
        ensure!(
            saved["kind"] == "count"
                && saved["complete"] == true
                && measurement["patterns"].is_null(),
            "Use a complete saved count without patterns for the matching period of [Q{q}]."
        );
        let count = measurement["records"].as_u64().context(RANGE_HELP)?;
        ensure!(
            count > 0 || crate::report_measurement::zero_for_selector(&saved),
            "Cannot assert zero matches from [Q{q}] with missing fields or incomplete coverage."
        );
        (
            format!("Matches in [Q{q}]"),
            count,
            measurement["time_bounds"].clone(),
        )
    } else {
        let selected = if arg.is_empty() {
            None
        } else {
            Some(id(arg.strip_prefix('S').context(RANGE_HELP)?)?)
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT id FROM sources WHERE {} AND records > 0 AND (? IS NULL OR id = ?) LIMIT 2",
            query::CURRENT_SOURCE
        ))?;
        let ids = stmt
            .query_map([selected, selected], |row| row.get::<_, i64>(0))?
            .collect::<duckdb::Result<Vec<_>>>()?;
        ensure!(
            ids.len() == 1,
            "The range needs one active indexed source. {RANGE_HELP}"
        );
        let clocks = query::indexed_source_bounds(conn, &ids)?
            .pop()
            .context(RANGE_HELP)?;
        let count = clocks["records"].as_u64().context(RANGE_HELP)?;
        (format!("Indexed source {}", ids[0]), count, clocks)
    };
    let mut ranges = Vec::new();
    for (key, name) in [("utc", "UTC"), ("local", "source-local")] {
        let clock = &clocks[key];
        let Some(known) = clock["known"].as_u64() else {
            continue;
        };
        let start = clock["min"].as_str().context(RANGE_HELP)?;
        let end = clock["max"].as_str().context(RANGE_HELP)?;
        let first = clock["min_ref"].as_str().context(RANGE_HELP)?;
        let last = clock["max_ref"].as_str().context(RANGE_HELP)?;
        let mut text = format!("{start} through {end} ({name}, {known}/{total} dated) [{first}]");
        if first != last {
            text.push_str(&format!(" [{last}]"));
        }
        ranges.push(text);
        if known == total {
            break;
        }
    }
    let period = if total == 0 {
        "no matching records".to_owned()
    } else if ranges.is_empty() {
        format!("no comparable time range for {total} records")
    } else {
        ranges.join(" / ")
    };
    Ok(Some((
        offset..offset + cell.len(),
        format!("{label} — {period}"),
    )))
}

pub(crate) fn review(markdown: &str, sources: &Value) -> Option<Value> {
    let [source] = sources["items"].as_array()?.as_slice() else {
        return None;
    };
    if sources["omitted_sources"] != 0 {
        return None;
    }
    let (offset, cell) = period_cell(markdown)?;
    if cell.len() > 512 || cell.contains('`') {
        return None;
    }
    let (range, note) = cell
        .split_once(" (")
        .or_else(|| cell.split_once(", "))
        .unwrap_or((cell, ""));
    let (start, end) = [" through ", " to ", " – ", " — ", " - ", " .. "]
        .iter()
        .find_map(|sep| range.split_once(sep))?;
    let (from, left, basis) = parse_time(start.trim())?;
    let (to, right, other) = parse_time(end.trim())?;
    if basis != other {
        return None;
    }
    let clock = if basis == "timestamp" { "utc" } else { "local" };
    // Never infer an offset from prose. Bare dates with a zone annotation
    // are comparable only if that annotation explicitly says local.
    if clock == "local" && !note.is_empty() && !note.to_ascii_lowercase().contains("local") {
        return None;
    }
    let indexed = &source[clock];
    let mut differences = Vec::new();
    let mut suspect = from.trunc_subsecs(left.min(right)) > to.trunc_subsecs(left.min(right));
    for (key, text, time, digits, edge) in [
        ("min", start, from, left, "first_record_timestamp"),
        ("max", end, to, right, "last_record_timestamp"),
    ] {
        let actual = parse_time(indexed[key].as_str()?)?.0.trunc_subsecs(digits);
        if actual == time {
            continue;
        }
        // Narrower intervals can be intentional. Call attention to an
        // outside bound or the specific mistake of copying a file edge.
        let at_edge = indexed[edge]
            .as_str()
            .and_then(parse_time)
            .is_some_and(|(date, _, _)| date.trunc_subsecs(digits) == time);
        suspect |= at_edge
            || if key == "min" {
                time < actual
            } else {
                time > actual
            };
        differences.push(
            json!({"bound":key,"reported":text.trim(),"indexed":indexed[key],
            "ref":indexed[format!("{key}_ref")],"matches_file_edge":at_edge}),
        );
    }
    suspect.then(|| json!({
        "line":report::physical_line_starts(&markdown[..offset]).len(),
        "source_id":source["source_id"],"clock":clock,"differences":differences,
        "guidance":"Check the stated interval against known indexed min/max. For a subset or requested window, state its scope and cite the matching Q."
    }))
}

// A correct summary range says nothing about claims elsewhere that rely on
// file order. Pair each flagged physical endpoint with a dated counterexample
// from that source and clock, independently of the reported interval.
pub(crate) fn file_order_warnings(sources: &Value) -> Option<Value> {
    let mut items = Vec::new();
    let mut total = 0;
    for source in sources["items"].as_array()? {
        for clock in ["local", "utc"] {
            for (edge, edge_ref, bound, bound_ref) in [
                (
                    "first_record_timestamp",
                    "first_record_ref",
                    "min",
                    "min_ref",
                ),
                ("last_record_timestamp", "last_record_ref", "max", "max_ref"),
            ] {
                let Some(reason) = source["file_order_warnings"][clock][edge].as_str() else {
                    continue;
                };
                total += 1;
                if items.len() < 2 {
                    items.push(json!({
                        "source_id":source["source_id"], "clock":clock, "reason":reason,
                        (edge):source[clock][edge], (edge_ref):source[edge_ref],
                        (bound):source[clock][bound], (bound_ref):source[clock][bound_ref],
                    }));
                }
            }
        }
    }
    (total > 0).then(|| {
        json!({
            "advisory":true, "scope":sources["scope"], "omitted_sources":sources["omitted_sources"],
            "total":total, "omitted":total-items.len(), "items":items
        })
    })
}

// Read dates and clocks before looking for separate numbers. A date or a
// citation identifier alone is a poor indication of a quantitative claim.
static PERIOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[T ])?",
        r"[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?",
        r"(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?|[0-9]{4}-[0-9]{2}-[0-9]{2})\b"
    ))
    .unwrap()
});
static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s=*|(])[0-9]+(?:,[0-9]{3})*(?:$|[\s*|,)]|\.(?:\s|$))").unwrap()
});
static BREAK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[;\r\n]|[!?]\s|[^.]\.\s").unwrap());
static ZONE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:UTC|GMT)\b").unwrap());

// Compare at the displayed precision. Use the bound's own date for a bare
// wall clock on each comparison, so only the time of day can differ.
fn compare_clock(raw: &str, mut bound: NaiveDateTime, local: bool) -> Option<Ordering> {
    let mut stamp = if raw.as_bytes().get(2) == Some(&b':') {
        if !local || raw.contains(['+', '-', 'Z', 'z']) {
            return None;
        }
        format!("{}T{raw}", bound.date())
    } else {
        raw.to_owned()
    };
    if stamp.len() == 16 {
        stamp.push_str(":00");
        bound = bound.with_second(0)?;
    }
    let (reported, digits, basis) = parse_time(&stamp)?;
    (local == (basis == "local_timestamp")).then(|| reported.cmp(&bound.trunc_subsecs(digits)))
}

fn clock_hint(
    clause: &str,
    first: Match<'_>,
    last: Option<Match<'_>>,
    local: bool,
    bounds: [Option<NaiveDateTime>; 2],
) -> Option<bool> {
    let [Some(from), Some(to)] = bounds else {
        // A single clock can suggest a different cutoff. Avoid pairing
        // multiple clocks with a one-sided filter.
        if last.is_some() {
            return None;
        }
        let cutoff = bounds[0].or(bounds[1])?;
        return Some(compare_clock(first.as_str(), cutoff, local)? != Ordering::Equal);
    };
    let left = first.as_str();
    let right = last.unwrap_or(first).as_str();
    let start = compare_clock(left, from, local)?;
    let end = compare_clock(right, to, local)?;
    let same_day = from.date() == to.checked_sub_signed(TimeDelta::nanoseconds(1))?.date();
    if let Some(last) = last {
        let gap = &clause[first.end()..last.start()];
        if matches!(gap.trim(), "-" | "–" | "—" | "..") {
            return Some(start != Ordering::Equal || end != Ordering::Equal);
        }
        // With prose between clocks, look only for a quantity bracketed
        // by times in the context of a single-day selector.
        if !same_day || !NUMBER.is_match(gap) {
            return None;
        }
    }
    // A point inside a window might describe an individual event. A bare
    // clock cannot exceed a cutoff at the following midnight.
    if right.as_bytes()[2] == b':' && from.date() != to.date() {
        return same_day.then_some(start == Ordering::Less);
    }
    Some(start == Ordering::Less || end == Ordering::Greater)
}

fn query_hint(clause: &str, selector: &Value) -> Option<Value> {
    // A group may supply time buckets or inherit additional constraints.
    // Do not infer a window from those, from a record ID, or from free text.
    if !selector.is_object()
        || ["within", "interval", "local_interval", "id"]
            .iter()
            .any(|key| !selector[key].is_null())
        || clause.contains('<')
    {
        return None;
    }
    let mut times = PERIOD.find_iter(clause);
    let first = times.next()?;
    let last = times.next();
    if times.next().is_some()
        || clause[..first.start()].ends_with(['~', '/'])
        || first.len() > 35
        || last.is_some_and(|m| m.len() > 35)
    {
        return None;
    }
    let local = !selector["local_from"].is_null() || !selector["local_to"].is_null();
    if local && (!selector["from"].is_null() || !selector["to"].is_null() || ZONE.is_match(clause))
    {
        return None;
    }
    let keys = if local {
        ["local_from", "local_to"]
    } else {
        ["from", "to"]
    };
    let mut bounds = json!({});
    let mut parsed = [None; 2];
    for (i, key) in keys.into_iter().enumerate() {
        if selector[key].is_null() {
            continue;
        }
        let raw = selector[key].as_str().filter(|s| s.len() <= 35)?;
        let (time, _, basis) = parse_time(raw)?;
        if local != (basis == "local_timestamp") {
            return None;
        }
        bounds[key] = json!(raw);
        parsed[i] = Some(time);
    }
    let [from, to] = parsed;
    let reported = first.as_str();
    let mismatch = if last.is_none() && !reported.contains(':') {
        // A complete local day ends at the *next* midnight, exclusively.
        let day = NaiveDate::parse_from_str(reported, "%Y-%m-%d").ok()?;
        let quantity =
            NUMBER.is_match(&clause[..first.start()]) || NUMBER.is_match(&clause[first.end()..]);
        let last_included = to.and_then(|end| end.checked_sub_signed(TimeDelta::nanoseconds(1)));
        let another_day = from.is_some_and(|start| start.date() != day)
            || last_included.is_some_and(|end| end.date() != day);
        quantity && (from.is_none() && to.is_none() || local && another_day)
    } else {
        clock_hint(clause, first, last, local, parsed)?
    };
    mismatch.then(|| json!({
        "reason":if from.is_none() && to.is_none() {"no_explicit_time_bounds"} else {"possible_period_mismatch"},
        "reported":last.map_or_else(|| reported.to_owned(), |m| format!("{reported} … {}", m.as_str())),
        "bounds":bounds
    }))
}

pub(crate) fn query_warnings(
    markdown: &str,
    citations: &report::Citations,
    selectors: &BTreeMap<i64, Value>,
) -> Option<Value> {
    if citations.ids.queries.is_empty() || selectors.is_empty() {
        return None;
    }
    // Preserve the scanner's byte coordinates while hiding literal examples,
    // link destinations and quoted material in both prose and table rows.
    let mut visible = markdown.as_bytes().to_vec();
    let mut masked_until = 0;
    for (event, span) in Parser::new(markdown).into_offset_iter() {
        if span.start >= masked_until
            && matches!(
                event,
                Event::Code(_)
                    | Event::Start(
                        Tag::CodeBlock(_)
                            | Tag::BlockQuote(_)
                            | Tag::Link { .. }
                            | Tag::Image { .. }
                    )
            )
        {
            masked_until = span.end;
            visible[span].fill(b' ');
        }
    }
    let visible = std::str::from_utf8(&visible).ok()?;
    let mut refs = citations.review_occurrences(markdown).peekable();
    let mut items = Vec::new();
    let mut total = 0;
    let mut start = 0;
    for end in BREAK
        .find_iter(markdown)
        .map(|part| part.end())
        .chain([markdown.len()])
    {
        let mut previous = start;
        let mut claim = "";
        while let Some((label, at)) = refs.next_if(|(_, at)| at.byte_start < end) {
            // Adjacent citations share the preceding text. If there's only
            // one citation, its period can also follow it (e.g. in a table).
            let before = &visible[previous..at.byte_start];
            if previous == start && refs.peek().is_none_or(|(_, at)| at.byte_start >= end) {
                claim = &visible[start..end];
            } else if !before.trim().is_empty() {
                claim = before;
            }
            previous = at.byte_end;
            if claim.len() <= 512
                && let Some(('Q', id)) = report::parse_reference(&label)
                && let Some(selector) = selectors.get(&id)
                && let Some(mut hint) = query_hint(claim, selector)
            {
                total += 1;
                if items.len() < 4 {
                    hint["line"] = json!(at.line);
                    hint["citation"] = json!(label);
                    items.push(hint);
                }
            }
        }
        start = end;
    }
    (total > 0).then(|| json!({
        "advisory":true, "total":total, "omitted":total-items.len(), "items":items,
        "guidance":"Check whether the nearby date or time describes the saved query's scope. Compare counts with the intended window and remember that the upper bound is exclusive."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(body: &str, first: Value) -> Option<Value> {
        query_warnings(
            body,
            &report::Citations::scan(body),
            &BTreeMap::from([(1, first), (2, json!({"source":8}))]),
        )
    }

    #[test]
    fn checks_the_period_of_each_nearby_quantity() {
        let body = concat!(
            "# Deliveries\r\n\r\n",
            "17 parcels on 2025-03-16 [Q1] [Q2]; 41 parcels overall [Q1].\r\n",
            "Other dates were examined [Q2]."
        );
        let hints = scope(body, json!({})).unwrap();
        assert_eq!(hints["advisory"], true);
        assert_eq!(hints["total"], 2);
        for (i, item) in hints["items"].as_array().unwrap().iter().enumerate() {
            assert_eq!(item["line"], 3);
            assert_eq!(item["citation"], ["Q1", "Q2"][i]);
            assert_eq!(item["reported"], "2025-03-16");
            assert_eq!(item["reason"], "no_explicit_time_bounds");
        }

        let selector = json!({"local_from":"2025-03-16T09:12:30","local_to":"2025-03-17T00:00:00"});
        let body = "After opening (08:45), 22 parcels arrived through 2025-03-16 17:10 [Q1] and other totals (67 overall [Q2]);";
        let hints = scope(body, selector.clone()).unwrap();
        assert_eq!(hints["total"], 1);
        assert_eq!(hints["items"][0]["citation"], "Q1");
        assert_eq!(hints["items"][0]["bounds"], selector);
        assert!(scope(&body.replace("08:45", "09:12"), selector).is_none());
    }

    #[test]
    fn compares_table_rows_and_respects_display_precision_and_exclusive_midnight() {
        let body = concat!(
            "Time | Parcels | Ref\n---|---|---\n",
            "2025-03-16 | 17 | [Q1]\n",
            "2025-03-17 | 8 | [Q1]\n",
            "09:12 | 4 | [Q1]\n",
            "08:00 | 5 | [Q1]\n",
            "09:12 – 00:00 | 6 | [Q1]\n",
            "09:12 – 20:00 | 7 | [Q1]\n",
        );
        let hints = scope(
            body,
            json!({
                "local_from":"2025-03-16T09:12:30.152","local_to":"2025-03-17T00:00:00"
            }),
        )
        .unwrap();
        let lines: Vec<_> = hints["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["line"].as_u64().unwrap())
            .collect();
        assert_eq!(lines, [4, 6, 8]);
    }

    #[test]
    fn ignores_literals_inherited_buckets_and_ambiguous_clocks() {
        let body = concat!(
            "> 5 on 2025-03-16 [Q2]\n\n",
            "5 on `2025-03-16` [Q2]. <code>08:45</code> [Q1].\n",
            "5 on [2025-03-16](url) [Q2]. 5 on 2025-03-16 \\[Q2].\n",
            "5 on 2025-03-16 [Q8]. 5 on 2025-02-31 [Q2]. 2025-03-16 [Q2].\n",
            "At 09:12:30.15 [Q1]. At 08:45 UTC [Q1]. At 2025-03-16T08:45:00Z [Q1].\n",
            "At 03:00 and 04:00 [Q1]. At ~09:10 [Q1]. 5 at 29:45 [Q1].\n"
        );
        assert!(scope(body, json!({"local_from":"2025-03-16T09:12:30.152"})).is_none());
        for selector in [
            json!({"within":{}}),
            json!({"local_interval":"hour"}),
            json!({"id":1}),
            Value::Null,
        ] {
            assert!(scope("17 parcels on 2025-03-16 [Q1]", selector).is_none());
        }
        let body =
            "At 08:45 [Q1]. At 2025-03-16T11:45:00+03:00 [Q1]. At 2025-03-16T08:50:00Z [Q1].";
        let hints = scope(body, json!({"from":"2025-03-16T08:45:00Z"})).unwrap();
        assert_eq!(hints["total"], 1);
        assert_eq!(hints["items"][0]["reported"], "2025-03-16T08:50:00Z");
    }

    #[test]
    fn query_advisories_disclose_omitted_items_and_only_echo_bounds() {
        let hints = scope(
            &"At 09:00 [Q1].\n".repeat(60),
            json!({"local_from":"2025-03-16T09:12:30","text":"x".repeat(2000)}),
        )
        .unwrap();
        assert_eq!(hints["total"], 60);
        assert_eq!(hints["items"].as_array().unwrap().len(), 4);
        assert_eq!(hints["omitted"], 56);
        assert!(hints.to_string().len() < 1400);
    }

    fn bounds() -> Value {
        json!({"omitted_sources":0,"items":[{"source_id":7,
            "local":{"min":"2025-06-01T10:00:01.123456789","min_ref":"E2",
                "max":"2025-06-01T10:00:10.123456700","max_ref":"E5",
                "first_record_timestamp":"2025-06-01T10:00:02.000000000"},
            "utc":{"min":"2025-06-01T08:00:01.123456789Z","max":"2025-06-01T08:00:10.123456700Z"}
        }]})
    }

    fn draft(value: &str) -> String {
        format!(
            "# Review\r\n\r\n| Field | Value |\r\n|---|---|\r\n| Investigation time range | {value} |"
        )
    }

    #[test]
    fn range_marker_requires_a_known_scope_and_preserves_undated_coverage() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let mut conn = duckdb::Connection::open_in_memory()?;
        crate::ingest::init(&conn)?;
        let state = State::open(&root.join("case.sqlite"))?;
        let auto = draft("{{lia:range}}");
        assert!(range_insert(&conn, &state, &auto).is_err());
        let first = root.join("sequence.log");
        let second = root.join("messages.log");
        std::fs::write(
            &first,
            "2025-06-01T12:10:30Z open\n2025-06-01T12:10:00Z ready\n",
        )?;
        std::fs::write(&second, "pending\nunknown\n")?;
        crate::ingest::import(&mut conn, &[first], &Default::default())?;
        crate::ingest::import(&mut conn, &[second], &Default::default())?;
        let render = |value: &str| range_insert(&conn, &state, &draft(value));
        assert!(render("{{lia:range}}").is_err());
        assert!(render("{{lia:range S0}}").is_err());
        assert!(render("{{lia:range S3}}").is_err());
        assert!(render("{{lia:range Q1}}").is_err());
        assert!(render("{{lia:range S1}} extra").is_err());
        assert!(
            range_insert(
                &conn,
                &state,
                &auto.replace("Investigation time range", "Other")
            )
            .is_err()
        );
        assert!(render("`{{lia:range}}`")?.is_none());
        let utc = render("{{lia:range S1}}")?.unwrap().1;
        assert!(utc.contains("(UTC, 2/2 dated) [E2] [E1]"), "{utc}");
        assert!(!utc.contains("source-local"));
        let undated = render("{{lia:range S2}}")?.unwrap().1;
        assert!(
            undated.contains("no comparable time range for 2 records"),
            "{undated}"
        );
        assert!(!undated.contains("[E"));
        Ok(())
    }

    #[test]
    fn file_order_is_advisory_even_when_the_summary_period_is_correct() {
        let mut sources = bounds();
        sources["scope"] = json!("whole_index_of_cited_records");
        let source = &mut sources["items"][0];
        source["first_record_ref"] = json!("E8");
        source["last_record_ref"] = json!("E3");
        source["utc"]["last_record_timestamp"] = Value::Null;
        source["utc"]["max_ref"] = json!("E4");
        source["file_order_warnings"] = json!({
            "local":{"first_record_timestamp":"earlier_records_exist"},
            "utc":{"last_record_timestamp":"undated"}
        });
        let range = draft("2025-06-01 10:00:01.123456789 through 2025-06-01 10:00:10.123456700");
        assert!(review(&range, &sources).is_none());
        let warnings = file_order_warnings(&sources).unwrap();
        assert_eq!(warnings["advisory"], true);
        assert_eq!(warnings["scope"], "whole_index_of_cited_records");
        assert_eq!(
            warnings["items"],
            json!([
                {"source_id":7,"clock":"local","reason":"earlier_records_exist",
                 "first_record_ref":"E8","first_record_timestamp":"2025-06-01T10:00:02.000000000",
                 "min_ref":"E2","min":"2025-06-01T10:00:01.123456789"},
                {"source_id":7,"clock":"utc","reason":"undated",
                 "last_record_ref":"E3","last_record_timestamp":null,
                 "max_ref":"E4","max":"2025-06-01T08:00:10.123456700Z"}
            ])
        );
        let mut other = sources["items"][0].clone();
        other["source_id"] = json!(9);
        sources["items"].as_array_mut().unwrap().push(other);
        sources["omitted_sources"] = json!(3);
        let bounded = file_order_warnings(&sources).unwrap();
        assert_eq!(bounded["total"], 4);
        assert_eq!(bounded["omitted"], 2);
        assert_eq!(bounded["omitted_sources"], 3);
        assert_eq!(bounded["items"], warnings["items"]);
        assert!(bounded.to_string().len() < 800);
        assert!(file_order_warnings(&json!({"items":[{"source_id":9}]})).is_none());
    }

    #[test]
    fn compares_observed_period_and_flags_file_order_at_reported_precision() {
        let range = draft("2025-06-01 10:00:02 through 2025-06-01 10:00:11 (local clock)");
        let warning = review(&range, &bounds()).unwrap();
        assert_eq!(warning["line"], 5);
        assert_eq!(warning["differences"][0]["matches_file_edge"], true);
        assert_eq!(warning["differences"][0]["ref"], "E2");
        assert_eq!(warning["differences"][1]["bound"], "max");
        let annotated = draft(
            "2025-06-01 10:00:02 to 2025-06-01 10:00:11, source-local clock, offset unknown [E1] [E4]",
        );
        assert_eq!(
            review(&annotated, &bounds()).unwrap()["differences"],
            warning["differences"]
        );
        for range in [
            "2025-06-01 10:00:01.1234567 through 2025-06-01 10:00:10",
            "2025-06-01T10:00:03 to 2025-06-01T10:00:05",
            "2025-06-01T10:00:01+02:00 – 2025-06-01T08:00:10Z",
        ] {
            assert!(review(&draft(range), &bounds()).is_none());
        }
    }

    #[test]
    fn ignores_examples_and_ambiguous_clocks() {
        let utc = "2025-06-01T08:00:00Z to 2025-06-01T08:00:10Z";
        let table = draft(utc);
        assert_eq!(review(&table, &bounds()).unwrap()["clock"], "utc");
        for text in [
            format!("~~~\n{table}\n~~~"),
            format!("> {}", table.replace('\n', "\n> ")),
            draft(&format!("`{utc}`")),
            draft("2025-06-01 08:00:00 to 2025-06-01 08:00:10Z"),
            draft("2025-06-01 08:00:00 to 2025-06-01 08:00:10 (UTC)"),
            draft("2025-06-01 08:00:00 to 2025-06-01 08:00:10, UTC [E1]"),
        ] {
            assert!(review(&text, &bounds()).is_none());
        }
        let mut sources = bounds();
        sources["omitted_sources"] = json!(1);
        assert!(review(&table, &sources).is_none());
        sources["omitted_sources"] = json!(0);
        sources["items"].as_array_mut().unwrap().push(json!({}));
        assert!(review(&table, &sources).is_none());
    }
}
