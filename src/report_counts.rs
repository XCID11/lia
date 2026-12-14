//! Advisory cross-check for uncited quantities. A shared number cannot establish
//! a query's scope. Never add a citation or expose an uncited query's contents.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use anyhow::Result;
use pulldown_cmark::{Event, Options, Parser, Tag};
use regex::Regex;
use serde_json::{Value, json};

use crate::{report::physical_line_starts, state::State};

const PREVIEW: usize = 4;
const INSPECT: usize = 8;
static INTEGER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[1-9][0-9]{0,2}(?:,[0-9]{3})+|[1-9][0-9]*|0)\b").unwrap());
static SMALL_QUANTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:(?:matching|indexed|successful|failed|accepted|denied|recorded)\s+)?(?:records?|matches|entries|rows?|events?|hits?|sign[ -]?ins?|logins?|requests?)\b").unwrap()
});

pub(crate) fn review(
    state: &State,
    markdown: &str,
    cited: &BTreeSet<i64>,
) -> Result<Option<Value>> {
    // Read lightweight metadata first. A page length or number of buckets
    // says nothing about the number of matching records.
    let recent = state.saved_queries(100, None)?;
    let mut candidates = BTreeMap::new();
    for row in recent["items"].as_array().into_iter().flatten() {
        if row["kind"] == "count"
            && row["complete"] == true
            && let (Some(id), Some(count)) = (row["id"].as_i64(), row["result_count"].as_i64())
            && count >= 0
            && !(1900..=2199).contains(&count)
        {
            // Repeated totals with different filters are ambiguous, even if
            // one of the saved counts is already linked through a Finding.
            candidates
                .entry(count)
                .and_modify(|value| *value = None)
                .or_insert(Some(id));
        }
    }
    candidates.retain(|_, id| id.is_some_and(|id| !cited.contains(&id)));
    if candidates.is_empty() {
        return Ok(None);
    }

    let hits = prose_hits(markdown, candidates);
    if hits.is_empty() {
        return Ok(None);
    }

    let lines = physical_line_starts(markdown);
    let mut total = 0;
    let mut items = Vec::new();
    for &(offset, count, id) in hits.iter().take(INSPECT) {
        let saved = state.saved_query(id)?;
        let selector = &saved["payload"]["selector"];
        let measured = &saved["payload"]["measurement"];
        if !selector.is_object()
            || !selector["patterns"].is_null()
            || !measured["patterns"].is_null()
            || measured["complete"] != true
            || measured["records"] != count
            || measured["inventory_scope"]["complete"] == false
            || measured["inventory_scope"]["archived"] == true
            || measured["inventory_scope"]["historical"] == true
            || measured["omitted"]
                .as_object()
                .is_some_and(|m| m.values().any(|v| v != 0))
        {
            continue;
        }
        total += 1;
        if items.len() < PREVIEW {
            let line = lines.partition_point(|&n| n <= offset);
            items.push(json!({"line":line, "count":count, "candidate":format!("Q{id}")}));
        }
    }
    Ok((total > 0).then(|| json!({
        "advisory":true,"total":total,"items":items,"omitted":total-items.len(),
        "scan_truncated":recent["truncated"] == true || hits.len() > INSPECT,
        "guidance":"These quantities equal uncited saved counts. Check the selector, period and data revision in lia_case_state before citing. Reconcile repeated totals and absence claims throughout the report. Equal numbers alone are insufficient."
    })))
}

fn prose_hits(
    markdown: &str,
    mut candidates: BTreeMap<i64, Option<i64>>,
) -> Vec<(usize, i64, i64)> {
    let mut hits = Vec::new();
    let mut skip_until = 0;
    'prose: for (event, span) in
        Parser::new_ext(markdown, Options::ENABLE_TABLES).into_offset_iter()
    {
        if span.start < skip_until {
            continue;
        }
        match event {
            Event::Start(
                Tag::BlockQuote(_)
                | Tag::CodeBlock(_)
                | Tag::Table(_)
                | Tag::Heading { .. }
                | Tag::Link { .. }
                | Tag::Image { .. },
            ) => {
                skip_until = span.end;
                continue;
            }
            Event::Text(_) => {}
            _ => continue,
        }
        for token in INTEGER.find_iter(&markdown[span.clone()]) {
            let start = span.start + token.start();
            let before = markdown[..start].trim_end_matches(['*', '_']);
            let after = markdown[span.start + token.end()..].trim_start_matches(['*', '_']);
            // Only standalone quantities followed by a word. Skip clocks,
            // identifiers, decimals, ranges and numbered headings.
            if (!before.is_empty() && !before.ends_with(char::is_whitespace))
                || !after.starts_with([' ', '\t'])
                || !after
                    .trim_start_matches([' ', '\t'])
                    .starts_with(char::is_alphabetic)
            {
                continue;
            }
            if let Ok(count) = token.as_str().replace(',', "").parse::<i64>()
                && (count >= 10 || SMALL_QUANTITY.is_match(after.trim_start()))
                && let Some(Some(id)) = candidates.remove(&count)
            {
                hits.push((start, count, id));
                if hits.len() > INSPECT || candidates.is_empty() {
                    break 'prose;
                }
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::path::Path;

    fn save(state: &State, kind: &str, count: i64) -> Result<i64> {
        state.save_query(
            kind,
            Utc::now(),
            count,
            true,
            &json!({"selector":{"text":"private selector"},
                "measurement":{"complete":true,"records":count}}),
        )
    }

    #[test]
    fn zero_and_single_digits_require_a_count_context() -> Result<()> {
        let state = State::open(Path::new(":memory:"))?;
        save(&state, "count", 0)?;
        save(&state, "count", 1)?;
        let draft = "0 hours and 1 second.\n0 successful logins and **1** matching record.";
        assert_eq!(
            review(&state, draft, &BTreeSet::new())?.unwrap()["items"],
            json!([
                {"line":2,"count":0,"candidate":"Q1"},
                {"line":2,"count":1,"candidate":"Q2"}
            ])
        );
        Ok(())
    }

    #[test]
    fn suggests_only_unambiguous_uncited_counts_in_visible_prose() -> Result<()> {
        let state = State::open(Path::new(":memory:"))?;
        save(&state, "count", 42)?;
        save(&state, "count", 12345)?;
        let cited = save(&state, "count", 77)?;
        save(&state, "count", 88)?;
        save(&state, "count", 88)?;
        save(&state, "count", 2)?;
        save(&state, "count", 2031)?;
        let body = concat!(
            "## 42 entries\r\n\r\n",
            "42.1 units, E42 here, #42 here, 10:42 local, 2031 first.\r\n",
            "> 42 records\r\n\r\n",
            "~~~\r\n42 rows\r\n~~~\r\n\r\n",
            "| Amount |\r\n| --- |\r\n| 42 items |\r\n\r\n",
            "`42 records` and [42 records](somewhere).\r\n\r\n",
            "Of 12,345 records, **42** were unusual.\r\n",
            "Another 42 items. Then 2 cases, 77 records and 88 entries."
        );
        let candidates = review(&state, body, &BTreeSet::from([cited]))?.unwrap();
        assert_eq!(
            candidates["items"],
            json!([
                {"line":16,"count":12345,"candidate":"Q2"},
                {"line":16,"count":42,"candidate":"Q1"}
            ])
        );
        assert_eq!(candidates["advisory"], true);
        assert!(!candidates.to_string().contains("private selector"));
        Ok(())
    }

    #[test]
    fn ignores_page_lengths_buckets_and_unsuitable_measurements() -> Result<()> {
        let state = State::open(Path::new(":memory:"))?;
        save(&state, "query", 31)?;
        save(&state, "group", 32)?;
        state.save_query(
            "count",
            Utc::now(),
            33,
            false,
            &json!({"selector":{},"measurement":{"records":33,"complete":true}}),
        )?;
        for (count, extra) in [
            (34, json!({"patterns":[{"pattern":"word","records":19}]})),
            (35, json!({"omitted":{"truncated":1}})),
            (36, json!({"inventory_scope":{"archived":true}})),
            (37, json!({"records":16})),
            (38, json!({"inventory_scope":{"historical":true}})),
            (39, json!({"inventory_scope":{"complete":false}})),
        ] {
            let mut measurement = json!({"complete":true,"records":count});
            measurement
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            state.save_query(
                "count",
                Utc::now(),
                count,
                true,
                &json!({"selector":{},"measurement":measurement}),
            )?;
        }
        let draft =
            "31 rows, 32 groups, 33 rows, 34 rows, 35 rows, 36 rows, 37 rows, 38 rows and 39 rows.";
        assert!(review(&state, draft, &BTreeSet::new())?.is_none());
        Ok(())
    }

    #[test]
    fn hints_stay_bounded_and_disclose_skipped_matches() -> Result<()> {
        let state = State::open(Path::new(":memory:"))?;
        let mut draft = String::new();
        for count in 100..120 {
            save(&state, "count", count)?;
            draft.push_str(&format!("{count} entries. "));
        }
        let response = review(&state, &draft, &BTreeSet::new())?.unwrap();
        assert_eq!(response["items"].as_array().unwrap().len(), PREVIEW);
        assert_eq!(response["total"], INSPECT);
        assert_eq!(response["omitted"], INSPECT - PREVIEW);
        assert_eq!(response["scan_truncated"], true);
        Ok(())
    }
}
