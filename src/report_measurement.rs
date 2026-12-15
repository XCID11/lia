use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result, bail, ensure};
use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag, TagEnd};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{
    report::saved_query_evidence,
    state::{MAX_REPORT_BYTES, State},
};

#[path = "report_assembly.rs"]
mod assembly;
#[path = "report_sections.rs"]
mod report_sections;

const DIRECTIVE_PREFIX: &str = "{{lia:";
const MAX_INSERTS: usize = 20;
const MAX_TABLE_ROWS: usize = 20;

pub(crate) fn group_capture_fields(measurement: &Value) -> Map<String, Value> {
    let range = &measurement["capture_range"];
    let Value::Object(fields) = json!({
        "matching_records": measurement["matching_records"],
        "grouped_records": measurement["grouped_records"],
        "excluded_records": measurement["excluded_records"],
        "total_groups": measurement["total_groups"],
        "start_offset": range["start_offset"],
        "captured_buckets": range["captured_buckets"],
        "has_groups_before": range["groups_before"].as_u64().map(|count| count > 0),
        "more_uncaptured_buckets": range["groups_after"].as_u64().map(|count| count > 0),
        "capture_range": range,
    }) else {
        unreachable!("group capture metadata is an object")
    };
    fields
}

/// Annotate the saved measurement before applying any response-page offset.
pub(crate) fn annotate_saved_measurement(
    id: i64,
    kind: &str,
    measurement: &mut Value,
) -> Option<Value> {
    let (rows, count_field) = match kind {
        "group" => {
            let fields = group_capture_fields(measurement);
            measurement.as_object_mut()?.extend(fields);
            ("items", "count")
        }
        "count" => ("patterns", "records"),
        _ => return None,
    };
    let mut hint = Map::new();
    if kind == "count" && measurement["records"].as_u64().is_some() {
        hint.insert("count".into(), json!(format!("{{{{lia:count Q{id}}}}}")));
        if complete_zero(measurement) {
            hint.insert("zero".into(), json!(format!("{{{{lia:zero Q{id}}}}}")));
        }
    }
    if let Some(rows) = measurement.get_mut(rows).and_then(Value::as_array_mut) {
        let examples: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row[count_field].as_u64().is_some())
            .take(2)
            .map(|(index, _)| (index + 1).to_string())
            .collect();
        if !examples.is_empty() {
            hint.insert(
                "table".into(),
                json!(format!(
                    "{{{{lia:table Q{id} rows={}}}}}",
                    examples.join(",")
                )),
            );
            hint.insert(
                "capture_rows".into(),
                json!({"first":1,"last":rows.len(),"max_per_table":MAX_TABLE_ROWS}),
            );
        }
        annotate_capture_rows(rows);
    }
    (!hint.is_empty()).then_some(Value::Object(hint))
}

pub(crate) fn annotate_capture_rows(rows: &mut [Value]) {
    for (index, row) in rows.iter_mut().enumerate() {
        if let Some(fields) = row.as_object_mut() {
            fields.insert("capture_row".into(), json!(index + 1));
        }
    }
}

pub(crate) struct RenderedReport<'a> {
    pub(crate) markdown: Cow<'a, str>,
    pub(crate) section_numbers_corrected: usize,
    pub(crate) answer_assembly: Option<assembly::Answers>,
    draft: &'a str,
    draft_lines: Vec<usize>,
    inserts: Vec<MeasurementInsert>,
}

struct MeasurementInsert {
    draft: Range<usize>,
    rendered: Range<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ReportPosition {
    Draft {
        line: usize,
        byte_start: usize,
        byte_end: usize,
        line_start: usize,
        line_end: usize,
    },
    Generated {
        directive_line: usize,
        directive_byte_start: usize,
        directive_byte_end: usize,
    },
}

impl RenderedReport<'_> {
    pub(crate) fn generated_range(&self) -> Option<&str> {
        let first = self.inserts.first()?;
        self.draft[first.draft.clone()]
            .starts_with("{{lia:range")
            .then(|| &self.markdown[first.rendered.clone()])
    }

    pub(crate) fn position(&self, span: Range<usize>) -> Option<ReportPosition> {
        if span.start >= span.end
            || !self.markdown.is_char_boundary(span.start)
            || !self.markdown.is_char_boundary(span.end)
        {
            return None;
        }
        let mut draft_after = 0;
        let mut rendered_after = 0;
        for insert in &self.inserts {
            if span.end <= insert.rendered.start {
                break;
            }
            if span.start < insert.rendered.end {
                return Some(ReportPosition::Generated {
                    directive_line: self
                        .draft_lines
                        .partition_point(|&start| start <= insert.draft.start),
                    directive_byte_start: insert.draft.start,
                    directive_byte_end: insert.draft.end,
                });
            }
            draft_after = insert.draft.end;
            rendered_after = insert.rendered.end;
        }
        let byte_start = draft_after + (span.start - rendered_after);
        let byte_end = draft_after + (span.end - rendered_after);
        let line = self
            .draft_lines
            .partition_point(|&start| start <= byte_start);
        let line_start = self.draft_lines[line - 1];
        let next_line = self
            .draft_lines
            .get(line)
            .copied()
            .unwrap_or(self.draft.len());
        let physical = &self.draft[line_start..next_line];
        let body = physical
            .strip_suffix("\r\n")
            .or_else(|| physical.strip_suffix('\n'))
            .unwrap_or(physical);
        let line_end = line_start + body.len();
        Some(ReportPosition::Draft {
            line,
            byte_start,
            byte_end,
            line_start,
            line_end,
        })
    }
}

// The same expansion and position map serve citation edits, review and
// publication. A changed range must produce a different reviewed hash.
pub(crate) fn render_for_review<'a>(
    conn: &duckdb::Connection,
    state: &State,
    draft: &'a str,
    cancelled: &AtomicBool,
) -> Result<RenderedReport<'a>> {
    let period = crate::report_period::range_insert(conn, state, draft)?;
    let mut report = expand(state, draft, period, Some((conn, cancelled)))?;
    report.section_numbers_corrected = report_sections::correct_numbering(&mut report.markdown);
    // HTML comments and other opaque Markdown can hide an opening marker
    // from the parser. No standalone directive may survive into publication.
    if crate::architecture::enabled("assembly") && report.markdown.contains(assembly::MARKER) {
        ensure!(
            !report.markdown.split(['\r', '\n']).any(|line| {
                let line = line.trim();
                (line.starts_with("```") || line.starts_with("~~~"))
                    && line.trim_start_matches(['`', '~']).trim() == assembly::MARKER
            }),
            "Unexpanded lia-answers block. Close any HTML comments or code blocks and use one top-level answer block."
        );
    }
    Ok(report)
}

#[cfg(test)]
pub(crate) fn render_case<'a>(
    conn: &duckdb::Connection,
    state: &State,
    draft: &'a str,
) -> Result<RenderedReport<'a>> {
    render_for_review(conn, state, draft, &AtomicBool::new(false))
}

#[cfg(test)]
pub(crate) fn render<'a>(state: &State, draft: &'a str) -> Result<Cow<'a, str>> {
    Ok(render_with_map(state, draft)?.markdown)
}

#[cfg(test)]
pub(crate) fn render_with_map<'a>(state: &State, draft: &'a str) -> Result<RenderedReport<'a>> {
    expand(state, draft, None, None)
}

fn expand<'a>(
    state: &State,
    draft: &'a str,
    period: Option<(Range<usize>, String)>,
    case: Option<(&duckdb::Connection, &AtomicBool)>,
) -> Result<RenderedReport<'a>> {
    let body = draft.trim_end();
    let mut result = RenderedReport {
        markdown: Cow::Borrowed(body),
        section_numbers_corrected: 0,
        answer_assembly: None,
        draft,
        // Work-file line edits split at LF (including CRLF). The Markdown parser
        // may also treat a bare CR as a rendered line break.
        draft_lines: std::iter::once(0)
            .chain(draft.match_indices('\n').map(|(offset, _)| offset + 1))
            .collect(),
        inserts: Vec::new(),
    };
    let assemble = crate::architecture::enabled("assembly")
        && (body.contains(assembly::MARKER) || body.contains('{'));
    if assemble && body.trim_start().starts_with(['{', '[']) {
        assembly::reject_exposed_plan(body)?;
    }
    if !body.contains(DIRECTIVE_PREFIX) && !assemble {
        return Ok(result);
    }

    let mut rendered = String::new();
    let mut copied = 0;
    // Only the opening summary can contain the inline range. All standalone
    // measurement paragraphs follow it, so their offsets still refer to draft.
    if let Some((span, text)) = period {
        rendered.push_str(&body[..span.start]);
        rendered.push_str(&text);
        copied = span.end;
        result.inserts.push(MeasurementInsert {
            rendered: span.start..rendered.len(),
            draft: span,
        });
    }
    let mut nested = 0;
    for (event, range) in Parser::new(body).into_offset_iter() {
        let (start, end, block) = match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_)) => {
                nested += 1;
                continue;
            }
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_)) => {
                nested -= 1;
                continue;
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(tag)))
                if assemble && tag.trim() == assembly::MARKER =>
            {
                ensure!(
                    nested == 0 && result.answer_assembly.is_none(),
                    "Use one top-level lia-answers block per draft"
                );
                let (conn, cancelled) = case.context("Answer assembly needs the open case")?;
                let source = body[range.clone()].trim_end();
                let (block, answers) = assembly::render(conn, state, source, cancelled)?;
                result.answer_assembly = Some(answers);
                (range.start, range.start + source.len(), block)
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) if assemble && nested == 0 => {
                // Recheck the complete draft even when it came from a partial
                // edit, an older session or a direct Core client.
                if let Some((_, text)) = body[range].split_once('\n') {
                    let text = text.trim_end();
                    let payload = text
                        .rsplit_once('\n')
                        .filter(|(_, close)| close.trim().chars().all(|c| matches!(c, '`' | '~')))
                        .map_or(text, |(payload, _)| payload);
                    assembly::reject_exposed_plan(payload)?;
                }
                continue;
            }
            Event::Start(Tag::Paragraph) if nested == 0 => {
                let paragraph = &body[range.clone()];
                let leading = paragraph.len() - paragraph.trim_start().len();
                let Some(directive) = paragraph.trim().strip_prefix(DIRECTIVE_PREFIX) else {
                    continue;
                };
                ensure!(
                    result.inserts.len() < MAX_INSERTS,
                    "A report accepts up to {MAX_INSERTS} measurement inserts"
                );
                let start = range.start + leading;
                let end = range.start + paragraph.trim_end().len();
                let line = result.draft_lines.partition_point(|&index| index <= start);
                let block = render_insert(state, directive).with_context(|| {
                    format!("Invalid saved measurement insert on draft line {line}")
                })?;
                (start, end, block)
            }
            _ => continue,
        };
        ensure!(
            copied <= start,
            "Place report inserts after the opening summary"
        );
        rendered.push_str(&body[copied..start]);
        let insert_start = rendered.len();
        rendered.push_str(&block);
        result.inserts.push(MeasurementInsert {
            draft: start..end,
            rendered: insert_start..rendered.len(),
        });
        copied = end;
        ensure!(
            rendered.len() <= MAX_REPORT_BYTES,
            "Rendered report exceeds its size limit"
        );
    }
    if result.inserts.is_empty() {
        return Ok(result);
    }
    rendered.push_str(&body[copied..]);
    ensure!(
        rendered.len() <= MAX_REPORT_BYTES,
        "Rendered report exceeds its size limit"
    );
    result.markdown = Cow::Owned(rendered);
    if let Some(answers) = &result.answer_assembly {
        answers.validate(&result)?;
    }
    Ok(result)
}

// A page with no rows, an empty group capture and an incomplete scan
// cannot support a zero-match assertion, even when their displayed total is 0.
pub(crate) fn complete_zero(measurement: &Value) -> bool {
    let diagnostics = &measurement["field_diagnostics"];
    let fields_known = diagnostics.is_null()
        || (diagnostics["more_fields"] == false
            && diagnostics["more_sources"] == false
            && diagnostics["items"].as_array().is_some_and(|items| {
                !items.is_empty()
                    && items.iter().all(|item| {
                        matches!(
                            item["status"].as_str(),
                            Some(
                                "value_observed"
                                    | "no_matching_value"
                                    | "field_present"
                                    | "type_observed"
                            )
                        )
                    })
            }));
    measurement["complete"] == true
        && measurement["records"] == 0
        && measurement["patterns"].is_null()
        && fields_known
        && measurement["omitted"]
            .as_object()
            .is_some_and(|items| items.values().all(|v| v == 0))
}

pub(crate) fn zero_for_selector(saved: &Value) -> bool {
    saved["kind"] == "count"
        && saved["complete"] == true
        && saved["result_count"] == 0
        && saved["selector"].is_object()
        && saved["selector"]["patterns"].is_null()
        && complete_zero(&saved["measurement"])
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
        ["zero", reference] => ("zero", *reference, None),
        ["table", reference, rows] => ("table", *reference, Some(*rows)),
        _ => bail!(
            "Use {}, {} or {} with an actual saved query ID",
            "{{lia:count Q3}}",
            "{{lia:zero Q3}}",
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
    if mode == "zero" {
        ensure!(
            zero_for_selector(&saved),
            "[Q{id}] does not establish zero matches. Use a complete saved lia_count with the exact filters, no patterns and no omissions, or describe the limitation."
        );
        // Preserve every filter here, including nested operators and decoders.
        return Ok(format!(
            "No records matched {} in the saved indexed scope [Q{id}].",
            inline_literal(&saved["selector"].to_string())
        ));
    }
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
    inline_literal(&value.to_string().replace('|', "\\|"))
}

pub(crate) fn inline_literal(label: &str) -> String {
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
        let range = &measurement["capture_range"];
        let matching = count_or_unknown(&measurement["matching_records"]);
        let grouped = count_or_unknown(&measurement["grouped_records"]);
        let excluded = count_or_unknown(&measurement["excluded_records"]);
        let total = count_or_unknown(&measurement["total_groups"]);
        parts.push(format!("Matching indexed records {matching}, grouped records {grouped}, records excluded from grouping {excluded}"));
        parts.push(format!(
            "Total groups in the evaluated indexed scope {total}"
        ));
        let captured = count_or_unknown(&range["captured_buckets"]);
        let start = count_or_unknown(&range["start_offset"]);
        let end = count_or_unknown(&range["end_offset"]);
        parts.push(format!(
            "{captured} groups captured at offset {start}, ending before offset {end} (zero-based)"
        ));
        let before = count_or_unknown(&range["groups_before"]);
        let after = count_or_unknown(&range["groups_after"]);
        parts.push(format!(
            "Groups outside this saved window, before {before} and after {after}"
        ));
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
    format!("{}.", parts.join(". "))
}

fn count_or_unknown(value: &Value) -> String {
    value
        .as_u64()
        .map_or_else(|| "unknown".to_owned(), |count| count.to_string())
}

pub(crate) fn measurement_basis(kind: &str, measurement: &Value) -> &'static str {
    match kind {
        "count" if measurement["patterns"].is_array() => "scope_records",
        "count" => "matching_records",
        "group" => "observed_groups",
        "query" => "page_rows",
        _ => "unknown",
    }
}

pub(crate) fn summarize(saved: &Value) -> Value {
    let kind = saved["kind"].as_str().unwrap_or_default();
    let payload = &saved["payload"];
    let measurement = &payload["measurement"];
    let basis = measurement_basis(kind, measurement);
    let mut result = json!({
        "id":saved["id"],"kind":kind,"result_count":saved["result_count"],"complete":saved["complete"],
        "captured_at":saved["captured_at"],"measurement_basis":basis,
        "selector_preview":selector_preview(&payload["selector"]),
        "scope_preview":scope_preview(kind, saved["complete"] == true, measurement),
    });
    if kind == "group" {
        result
            .as_object_mut()
            .expect("query summary is an object")
            .extend(group_capture_fields(measurement));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_assertions_require_a_complete_count_and_retain_exact_selectors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state = State::open(&dir.path().join("case.sqlite"))?;
        let selector = json!({"source":2,"text":"x|`[F99]".repeat(28)});
        let measurement = json!({"complete":true,"records":0,"omitted":{"unknown_timestamps":0}});
        let save = |kind: &str, count, complete, data: &Value| {
            state.save_query(
                kind,
                chrono::Utc::now(),
                count,
                complete,
                &json!({"selector":selector,"measurement":data}),
            )
        };
        save("count", 0, true, &measurement)?;
        let report = render(&state, "{{lia:zero Q1}}")?;
        assert!(report.contains(&selector.to_string()));
        let refs = crate::report::Citations::parse(&report)?;
        assert_eq!(refs.ids.queries, BTreeSet::from([1]));
        assert!(refs.ids.findings.is_empty());
        for (kind, count, complete, data) in [
            ("query", 0, true, measurement.clone()),
            ("group", 0, true, measurement.clone()),
            (
                "count",
                1,
                true,
                json!({"records":1,"complete":true,"omitted":{}}),
            ),
            ("count", 0, false, measurement),
            (
                "count",
                0,
                true,
                json!({"records":0,"complete":true,"patterns":[],"omitted":{}}),
            ),
            (
                "count",
                0,
                true,
                json!({"records":0,"complete":true,"omitted":{"unparsed_candidates":2}}),
            ),
            (
                "count",
                0,
                true,
                json!({"records":0,"complete":true,"field_diagnostics":{"status":"diagnostic_unavailable"},"omitted":{}}),
            ),
        ] {
            let id = save(kind, count, complete, &data)?;
            let directive = format!("{{{{lia:zero Q{id}}}}}");
            assert!(render(&state, &directive).is_err(), "{directive}");
        }
        Ok(())
    }

    #[test]
    fn inserts_render_saved_counts_and_selected_captured_rows_with_exact_citations() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("fixture.sqlite"))?;
        let now = chrono::Utc::now();
        state.save_query("count", now, 29, true,
            &json!({"selector":{"source":2,"text":"fixture"},"revision":{},"measurement":{"records":29}}))?;
        state.save_query("group", now, 2, false,
            &json!({"selector":{"source":2,"field":"test","offset":4},"revision":{},"measurement":{
                "capture_range":{"start_offset":4,"end_offset":6,"captured_buckets":2,"groups_before":4,"groups_after":1},
                "omitted":{"unavailable_records":3},"items":[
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

    #[test]
    fn rendered_positions_distinguish_copied_citations_from_measurement_inserts() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("fixture.sqlite"))?;
        state.save_query(
            "count",
            chrono::Utc::now(),
            2,
            true,
            &json!({"selector":{},"revision":{},"measurement":{"records":2}}),
        )?;
        let draft = concat!(
            "€ draft [E1]\r\n\r\n",
            "{{lia:count Q1}}\r\n\r\n",
            "| Source [E4–E6] |\r\n\r\n",
            "{{lia:count Q1}}\r\n\r\n",
            "Résumé note E7  \r\n",
        );
        let rendered = render_with_map(&state, draft)?;
        assert_eq!(render(&state, draft)?, rendered.markdown);
        let scan = crate::report::Citations::scan(&rendered.markdown);
        for (warning, (token, draft_line, line_text)) in scan.warnings().iter().zip([
            ("[E4–E6]", 5, "| Source [E4–E6] |"),
            ("E7", 9, "Résumé note E7  "),
        ]) {
            assert_eq!(warning.candidate, token);
            assert!(warning.line > draft_line);
            let byte_start = draft.find(token).unwrap();
            let line_start = draft.find(line_text).unwrap();
            let position = rendered
                .position(warning.byte_start..warning.byte_end)
                .unwrap();
            assert_eq!(
                serde_json::to_value(position)?,
                json!({"kind":"draft","line":draft_line,
                "byte_start":byte_start,"byte_end":byte_start+token.len(),
                "line_start":line_start,"line_end":line_start+line_text.len()})
            );
        }
        assert_eq!(scan.warnings().len(), 2);
        let occurrences = scan
            .review_occurrences(&rendered.markdown)
            .collect::<Vec<_>>();
        assert_eq!(occurrences.len(), 3);
        for ((label, occurrence), (source_line, (directive_start, directive))) in
            occurrences[1..].iter().zip(
                [3, 7]
                    .into_iter()
                    .zip(draft.match_indices("{{lia:count Q1}}")),
            )
        {
            assert_eq!(label, "Q1");
            let position = rendered
                .position(occurrence.byte_start..occurrence.byte_end)
                .unwrap();
            assert_eq!(
                serde_json::to_value(position)?,
                json!({"kind":"generated","directive_line":source_line,
                "directive_byte_start":directive_start,"directive_byte_end":directive_start+directive.len()})
            );
        }
        assert!(rendered.position(1..4).is_none());
        Ok(())
    }

    #[test]
    fn saved_group_insert_distinguishes_captured_rows_and_exact_scope() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("fixture.sqlite"))?;
        let now = chrono::Utc::now();
        let rows = json!([{ "key":"ready","count":7 },{ "key":"retry","count":3 }]);
        let measured = json!({"items":rows,"start_offset":17,"more_uncaptured_buckets":false,
            "matching_records":50,"grouped_records":39,"excluded_records":11,"total_groups":19,
            "capture_range":{"start_offset":17,"end_offset":19,"captured_buckets":2,
                "groups_before":17,"groups_after":0},
            "omitted":{"unavailable_records":2}});
        state.save_query(
            "group",
            now,
            2,
            false,
            &json!({"selector":{"source":2,"field":"status"},"measurement":measured}),
        )?;
        let summary = summarize(&state.saved_query(1)?);
        assert_eq!(summary["matching_records"], 50);
        assert_eq!(summary["grouped_records"], 39);
        assert_eq!(summary["excluded_records"], 11);
        assert_eq!(summary["total_groups"], 19);
        assert_eq!(summary["capture_range"], measured["capture_range"]);
        let report = render(&state, "{{lia:table Q1 rows=2,1}}")?;
        assert!(report.contains("Saved groups, capture rows 2, 1 [Q1]."));
        assert!(report.contains(
            "Matching indexed records 50, grouped records 39, records excluded from grouping 11"
        ));
        assert!(report.contains("Total groups in the evaluated indexed scope 19"));
        assert!(report.contains("offset 17, ending before offset 19"));
        assert!(report.contains("before 17 and after 0"));
        assert!(report.contains("unavailable_records 2"));
        let mut displayed = measured.clone();
        let hint = annotate_saved_measurement(1, "group", &mut displayed).unwrap();
        assert_eq!(hint["table"], "{{lia:table Q1 rows=1,2}}");
        assert_eq!(
            hint["capture_rows"],
            json!({"first":1,"last":2,"max_per_table":MAX_TABLE_ROWS})
        );
        assert_eq!(displayed["items"][1]["capture_row"], 2);
        assert!(
            state.saved_query(1)?["payload"]["measurement"]["items"][1]
                .get("capture_row")
                .is_none()
        );

        let mut count = json!({"records":4,"patterns":[{"pattern":"retry","records":1}]});
        let hint = annotate_saved_measurement(3, "count", &mut count).unwrap();
        assert_eq!(hint["count"], "{{lia:count Q3}}");
        assert_eq!(hint["table"], "{{lia:table Q3 rows=1}}");
        assert_eq!(count["patterns"][0]["capture_row"], 1);
        assert!(annotate_saved_measurement(4, "query", &mut json!({"items":[{"id":1}]})).is_none());
        Ok(())
    }
}
