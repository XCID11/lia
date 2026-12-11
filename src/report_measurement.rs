use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Context, Result, bail, ensure};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use serde_json::{Value, json};

use crate::{
    report::saved_query_evidence,
    state::{MAX_REPORT_BYTES, State},
};

const DIRECTIVE_PREFIX: &str = "{{lia:";
const MAX_INSERTS: usize = 20;
const MAX_TABLE_ROWS: usize = 20;

pub(crate) fn render<'a>(state: &State, draft: &'a str) -> Result<Cow<'a, str>> {
    let body = draft.trim_end();
    if !body.contains(DIRECTIVE_PREFIX) {
        return Ok(Cow::Borrowed(body));
    }

    let mut rendered = String::new();
    let mut copied = 0;
    let mut inserts = 0;
    let mut nested = 0;
    for (event, range) in Parser::new(body).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_)) => nested += 1,
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_)) => nested -= 1,
            Event::Start(Tag::Paragraph) if nested == 0 => {
                let paragraph = &body[range.clone()];
                let leading = paragraph.len() - paragraph.trim_start().len();
                let Some(directive) = paragraph.trim().strip_prefix(DIRECTIVE_PREFIX) else {
                    continue;
                };
                inserts += 1;
                ensure!(
                    inserts <= MAX_INSERTS,
                    "A report accepts up to {MAX_INSERTS} measurement inserts"
                );
                let start = range.start + leading;
                let end = range.start + paragraph.trim_end().len();
                let line = body[..start].bytes().filter(|&byte| byte == b'\n').count() + 1;
                let block = render_insert(state, directive).with_context(|| {
                    format!("Invalid saved measurement insert on draft line {line}")
                })?;
                rendered.push_str(&body[copied..start]);
                rendered.push_str(&block);
                copied = end;
                ensure!(
                    rendered.len() <= MAX_REPORT_BYTES,
                    "Rendered report exceeds its size limit"
                );
            }
            _ => {}
        }
    }
    if inserts == 0 {
        return Ok(Cow::Borrowed(body));
    }
    rendered.push_str(&body[copied..]);
    ensure!(
        rendered.len() <= MAX_REPORT_BYTES,
        "Rendered report exceeds its size limit"
    );
    Ok(Cow::Owned(rendered))
}

fn render_insert(state: &State, directive: &str) -> Result<String> {
    let parts: Vec<_> = directive
        .strip_suffix("}}")
        .filter(|text| !text.contains(['\r', '\n']))
        .context("Put the complete insert on its own line between blank lines")?
        .split_whitespace()
        .collect();
    let (mode, reference, rows) = match parts.as_slice() {
        ["count", reference] => ("count", *reference, None),
        ["table", reference, rows] => ("table", *reference, Some(*rows)),
        _ => bail!(
            "Use {} or {} with an actual saved query ID",
            "{{lia:count Q3}}",
            "{{lia:table Q3 rows=1,2}}"
        ),
    };
    let id = reference
        .strip_prefix('Q')
        .and_then(canonical_number)
        .and_then(|id| i64::try_from(id).ok())
        .context("Expected a positive saved Q reference")?;
    let saved = saved_query_evidence(state, id)?;
    let measurement = &saved["measurement"];
    let mut result = String::new();
    if mode == "count" {
        ensure!(
            saved["kind"] == "count",
            "This Q does not contain a saved count"
        );
        let count = measurement["records"]
            .as_u64()
            .context("Saved count has no matching-record count")?;
        let label = if measurement["patterns"].is_array() {
            "Records in the pattern search scope"
        } else {
            "Matching records"
        };
        write!(result, "{label}: {count} [Q{id}].")?;
    } else {
        let (items, column, number, label) = match saved["kind"].as_str() {
            Some("group") => (
                &measurement["items"],
                "Saved group key",
                "count",
                "Saved groups",
            ),
            Some("count") => (
                &measurement["patterns"],
                "Saved search pattern",
                "records",
                "Saved pattern counts",
            ),
            _ => bail!("A table requires a saved group or a saved count with patterns"),
        };
        let items = items
            .as_array()
            .context("This Q has no saved rows of the requested kind")?;
        let indexes = selected_rows(rows.expect("table includes rows"), items.len())?;
        let row_list = indexes
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            result,
            "{label}, capture rows {row_list} [Q{id}].\n\n| Saved row | {column} | Matching records |\n| ---: | --- | ---: |"
        )?;
        for index in indexes {
            let row = &items[index - 1];
            let count = row[number]
                .as_u64()
                .context("Saved row has no matching-record count")?;
            let cell = if saved["kind"] == "group" {
                group_key(row)
            } else {
                markdown_literal(&row["pattern"])
            };
            write!(result, "\n| {index} | {cell} | {count} |")?;
        }
    }

    let selector = selector_preview(&saved["selector"]);
    let scope = scope_preview(
        saved["kind"].as_str().unwrap_or_default(),
        saved["complete"] == true,
        measurement,
    );
    write!(
        result,
        "\n\nSelector: {}. {scope}",
        markdown_literal(&json!(selector))
    )?;
    Ok(result)
}

fn canonical_number(text: &str) -> Option<usize> {
    if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn selected_rows(argument: &str, captured: usize) -> Result<Vec<usize>> {
    let list = argument
        .strip_prefix("rows=")
        .context("Specify capture-relative rows as rows=1,2")?;
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    for item in list.split(',') {
        ensure!(
            selected.len() < MAX_TABLE_ROWS,
            "Select at most {MAX_TABLE_ROWS} rows per table"
        );
        let index = canonical_number(item).context("Saved row numbers start at 1")?;
        ensure!(
            index <= captured,
            "Row {index} was not captured in this saved Q ({captured} captured)"
        );
        ensure!(seen.insert(index), "Select each saved row only once");
        selected.push(index);
    }
    Ok(selected)
}

fn markdown_literal(value: &Value) -> String {
    // JSON escapes line breaks and other control characters. Escape the GFM
    // table separator and choose a code fence longer than any run in the value.
    let label = value.to_string().replace('|', "\\|");
    let ticks = "`".repeat(
        label
            .split(|character| character != '`')
            .map(str::len)
            .max()
            .unwrap_or(0)
            + 1,
    );
    format!("{ticks} {label} {ticks}")
}

fn group_key(row: &Value) -> String {
    if !row["key"].is_null() {
        let mut key = markdown_literal(&row["key"]);
        if row["key_type"].is_string() {
            key.push_str(&format!(" ({})", markdown_literal(&row["key_type"])));
        }
        if row["key_truncated"] == true {
            key.push_str(" (clipped label)");
        }
        return key;
    }
    let mut description = "Label unavailable".to_owned();
    if row["key_sha256"].is_string() {
        description.push_str(&format!(
            " (SHA-256 {})",
            markdown_literal(&row["key_sha256"])
        ));
    }
    if let Some(representative) = row["representative_id"].as_u64() {
        description.push_str(&format!("; representative record {representative}"));
    }
    description
}

fn selector_preview(selector: &Value) -> String {
    let Some(fields) = selector.as_object() else {
        return "saved selector unavailable".into();
    };
    const FIRST: [&str; 12] = [
        "source",
        "from",
        "to",
        "local_from",
        "local_to",
        "text",
        "field",
        "fields",
        "paths",
        "interval",
        "local_interval",
        "where",
    ];
    let mut parts = Vec::new();
    let mut length = 0;
    for key in FIRST.into_iter().chain(
        fields
            .keys()
            .map(String::as_str)
            .filter(|key| !FIRST.contains(key)),
    ) {
        let Some(value) = fields.get(key) else {
            continue;
        };
        if value.is_null()
            || matches!(
                key,
                "details"
                    | "decode_json"
                    | "save"
                    | "limit"
                    | "offset"
                    | "after_id"
                    | "snapshot"
                    | "capture"
            )
        {
            continue;
        }
        let Some(part) = preview_part(key, value) else {
            continue;
        };
        length += usize::from(!parts.is_empty()) * 2 + part.chars().count();
        if length > 160 {
            parts.push("…".into());
            break;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        "all indexed records in the saved scope".into()
    } else {
        parts.join(", ")
    }
}

fn preview_part(key: &str, value: &Value) -> Option<String> {
    let data = match key {
        "where" => {
            let field = value.get("field").and_then(Value::as_str);
            match field {
                Some(field) if value.get("value").is_some() => format!(
                    "{}={}",
                    short(field, 24),
                    short(&value["value"].to_string(), 28)
                ),
                Some(field) => short(field, 48),
                None => short(&value.to_string(), 54),
            }
        }
        _ => short(&value.to_string(), 54),
    };
    (!data.is_empty()).then(|| format!("{} {data}", short(key, 18)))
}

fn short(text: &str, limit: usize) -> String {
    let mut chars = text.chars();
    let mut result: String = chars
        .by_ref()
        .take(limit)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

fn scope_preview(kind: &str, complete: bool, measurement: &Value) -> String {
    let mut parts = vec![if complete {
        "Coverage complete within saved scope".into()
    } else {
        "Coverage incomplete or unspecified".into()
    }];
    if kind == "group" {
        let start = measurement["start_offset"].as_u64().unwrap_or(0);
        let captured = measurement["items"].as_array().map_or(0, Vec::len);
        parts.push(format!("{captured} groups captured at offset {start}"));
        if start > 0 || measurement["more_uncaptured_buckets"] == true {
            parts.push("some groups are outside this saved window".into());
        }
    } else if kind == "query" {
        let start = measurement["offset"].as_u64().unwrap_or(0);
        parts.push(format!("captured query page at offset {start}"));
        if measurement["truncated"] == true {
            parts.push("more rows beyond this page".into());
        }
    }
    if let Some(omitted) = measurement["omitted"].as_object() {
        for (key, count) in omitted
            .iter()
            .filter_map(|(name, count)| {
                count
                    .as_u64()
                    .filter(|&count| count > 0)
                    .map(|count| (name, count))
            })
            .take(4)
        {
            parts.push(format!("{} {count}", short(key, 28)));
        }
    }
    format!("{}.", parts.join("; "))
}

pub(crate) fn summarize(saved: &Value) -> Value {
    let kind = saved["kind"].as_str().unwrap_or_default();
    let payload = &saved["payload"];
    let measurement = &payload["measurement"];
    let basis = match kind {
        "count" if measurement["patterns"].is_array() => "scope_records",
        "count" => "matching_records",
        "group" => "observed_groups",
        "query" => "page_rows",
        _ => "unknown",
    };
    json!({
        "id":saved["id"],"kind":kind,"result_count":saved["result_count"],"complete":saved["complete"],
        "captured_at":saved["captured_at"],"measurement_basis":basis,
        "selector_preview":selector_preview(&payload["selector"]),
        "scope_preview":scope_preview(kind, saved["complete"] == true, measurement),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_render_saved_counts_and_selected_captured_rows_with_exact_citations() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("fixture.sqlite"))?;
        let now = chrono::Utc::now();
        state.save_query("count", now, 29, true,
            &json!({"selector":{"source":2,"text":"fixture"},"revision":{},"measurement":{"records":29}}))?;
        state.save_query("group", now, 2, false,
            &json!({"selector":{"source":2,"field":"test","offset":4},"revision":{},"measurement":{
                "start_offset":4,"more_uncaptured_buckets":true,"omitted":{"unavailable_records":3},"items":[
                    {"key":"a|b \u{0060} [F90]\n{{lia:count Q95}}","count":9},
                    {"key_sha256":"digest","representative_id":31,"count":4},
                ]}}))?;
        let draft = "# Saved evidence\n\n{{lia:count Q1}}\n\n{{lia:table Q2 rows=2,1}}\n\n```\n{{lia:count Q98}}\n```\n\n> {{lia:count Q99}}\n";
        let output = render(&state, draft)?;
        assert_eq!(render(&state, draft)?, output);
        assert!(output.contains("Matching records: 29 [Q1]."), "{output}");
        assert!(
            output.contains("Saved groups, capture rows 2, 1 [Q2]."),
            "{output}"
        );
        assert!(
            output.contains("| Label unavailable") || output.contains("| 2 | Label unavailable")
        );
        assert!(
            output.contains(" | 4 |") && output.contains(" | 9 |"),
            "{output}"
        );
        assert!(
            output.contains("2 groups captured at offset 4")
                && output.contains("outside this saved window")
        );
        assert!(output.contains("unavailable_records 3") && output.contains("Coverage incomplete"));
        let parsed = crate::report::Citations::parse(&output)?;
        assert_eq!(parsed.ids.queries, BTreeSet::from([1, 2]));
        assert!(parsed.ids.findings.is_empty());
        assert!(output.contains("{{lia:count Q98}}") && output.contains("{{lia:count Q99}}"));
        let error = render(&state, "{{lia:table Q2 rows=3}}").unwrap_err();
        assert!(format!("{error:#}").contains("Row 3 was not captured"));
        assert!(render(&state, "{{lia:table Q2 rows=1,1}}").is_err());
        assert!(render(&state, "{{lia:count Q2}}").is_err());
        assert!(render(&state, "{{lia:count Q77}}").is_err());
        let summary = summarize(&state.saved_query(2)?);
        assert_eq!(summary["measurement_basis"], "observed_groups");
        assert_eq!(summary["result_count"], 2);
        assert!(
            summary["selector_preview"]
                .as_str()
                .unwrap()
                .contains("source 2")
        );
        assert!(
            !summary["selector_preview"]
                .as_str()
                .unwrap()
                .contains("offset")
        );
        Ok(())
    }
}
