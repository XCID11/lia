use std::{borrow::Cow, collections::BTreeSet, fmt, ops::Range, sync::LazyLock};

use anyhow::{Context, Result, ensure};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::state::State;

pub(crate) const FOOTER_PREFIX: &str = "\n\n## LIA case and evidence references\n\n```json\n";
pub(crate) const FOOTER_SUFFIX: &str = "\n```\n";
pub(crate) const FOOTER_VERSION: u8 = 4;
pub(crate) const MAX_REPORT_SAVED_QUERIES: usize = 100;
const MAX_REPORT_EVIDENCE_BYTES: usize = 10 * 1024 * 1024;
const MAX_CITATION_WARNINGS: usize = 16;
const QUERY_REFERENCES: &str = "query_references";

static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([EFQ])([+-]?[0-9]+)\]").unwrap());
static UNBRACKETED_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([EFQ])([+-]?[0-9]+)").unwrap());

#[derive(Debug, Serialize)]
pub(crate) struct InvalidCitation {
    pub(crate) line: usize,
    pub(crate) found: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) example: Option<String>,
}

impl InvalidCitation {
    fn at(markdown: &str, range: Range<usize>, prefix: &str, number: &str) -> Self {
        Self {
            line: line_number(markdown, range.start),
            found: markdown[range].chars().take(32).collect(),
            example: positive_id(number).map(|id| format!("[{prefix}{id}]")),
        }
    }
}

impl fmt::Display for InvalidCitation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Invalid report citation {} on line {}.",
            self.found, self.line
        )?;
        if let Some(example) = &self.example {
            write!(formatter, " Use {example}.")
        } else {
            formatter.write_str(
                " Use the bracketed reference for a valid positive ID without leading zeros.",
            )
        }
    }
}

impl std::error::Error for InvalidCitation {}

#[derive(Serialize)]
pub(crate) struct CitationWarning {
    line: usize,
    candidate: String,
    suggested: String,
}

fn positive_id(number: &str) -> Option<i64> {
    number.parse::<i64>().ok().filter(|&id| id > 0)
}

fn citation_id(number: &str) -> Option<i64> {
    positive_id(number)
        .filter(|_| number.as_bytes()[0].is_ascii_digit() && !number.starts_with('0'))
}

fn line_number(markdown: &str, index: usize) -> usize {
    let bytes = markdown.as_bytes();
    1 + bytes[..index]
        .iter()
        .enumerate()
        .filter(|&(index, byte)| {
            *byte == b'\n' || (*byte == b'\r' && bytes.get(index + 1) != Some(&b'\n'))
        })
        .count()
}

#[derive(Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CitationIds {
    pub(crate) evidence: BTreeSet<i64>,
    pub(crate) findings: BTreeSet<i64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) queries: BTreeSet<i64>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Evidence,
    Finding,
    Query,
}

impl Kind {
    fn prefix(self) -> char {
        match self {
            Self::Evidence => 'E',
            Self::Finding => 'F',
            Self::Query => 'Q',
        }
    }
}

#[derive(Serialize)]
pub(crate) struct CitationLine<'a> {
    pub(crate) line: usize,
    pub(crate) byte_start: usize,
    pub(crate) byte_end: usize,
    pub(crate) line_start: usize,
    pub(crate) line_end: usize,
    pub(crate) excerpt_start: usize,
    pub(crate) excerpt_end: usize,
    pub(crate) text: &'a str,
}

struct Marker {
    kind: Kind,
    id: i64,
    start: usize,
}

fn escaped(markdown: &str, start: usize) -> bool {
    markdown.as_bytes()[..start]
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'\\')
        .count()
        % 2
        == 1
}

fn inline_literal_tag(html: &str) -> Option<bool> {
    let contents = html.strip_prefix('<')?;
    let (name, closing) = contents
        .strip_prefix('/')
        .map_or((contents, false), |name| (name, true));
    let name = name
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '>' | '/'))
        .next()?;
    (["code", "kbd", "samp"]
        .iter()
        .any(|tag| name.eq_ignore_ascii_case(tag))
        && !html.trim_end().ends_with("/>"))
    .then_some(closing)
}

fn prose_citation(markdown: &str, mut marker: Range<usize>) -> Option<Range<usize>> {
    let left = &markdown[..marker.start];
    let right = &markdown[marker.end..];
    if (left.ends_with('[') && (right.starts_with(']') || right.starts_with("\\]")))
        || escaped(markdown, marker.start)
    {
        return None;
    }

    let preceding = left.trim_end_matches([' ', '\t']);
    let following = right.trim_start_matches([' ', '\t']);
    for (open, close) in [('(', ')'), ('（', '）')] {
        if preceding.ends_with(open) {
            let start = preceding.len() - open.len_utf8();
            if escaped(markdown, start) {
                return None;
            }
            if following.starts_with(close) {
                marker = start..markdown.len() - following.len() + close.len_utf8();
            }
            break;
        }
    }

    let left = &markdown[..marker.start];
    let right = &markdown[marker.end..];
    let mut before = left.chars().rev();
    let mut after = right.chars();
    let previous = before.next();
    let next = after.next();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let embedded = |c: char| word(c) || matches!(c, '-' | '/' | '\\' | '@' | '=' | '#');
    if previous.is_some_and(embedded)
        || next.is_some_and(embedded)
        || matches!(previous, Some('^' | '?'))
        || (matches!(previous, Some('.' | ':')) && before.next().is_some_and(word))
        || (next == Some('.') && after.next().is_some_and(word))
        || left.trim_end_matches([' ', '\t']).ends_with('=')
        || matches!(
            (previous, next),
            (Some('"'), Some('"'))
                | (Some('\''), Some('\''))
                | (Some('“'), Some('”'))
                | (Some('‘'), Some('’'))
                | (Some('「'), Some('」'))
                | (Some('『'), Some('』'))
        )
    {
        return None;
    }
    Some(marker)
}

#[derive(Default)]
pub(crate) struct Citations {
    pub(crate) ids: CitationIds,
    markers: Vec<Marker>,
    warnings: Vec<CitationWarning>,
}

#[derive(Clone, Copy)]
enum ParseMode {
    Draft,
    Visible { include_queries: bool },
}

impl Citations {
    pub(crate) fn parse(markdown: &str) -> Result<Self> {
        Self::parse_body(markdown, ParseMode::Draft)
    }

    pub(crate) fn warnings(&self) -> &[CitationWarning] {
        &self.warnings
    }

    pub(crate) fn parse_visible(markdown: &str) -> Result<Self> {
        Self::parse_body(
            markdown,
            ParseMode::Visible {
                include_queries: true,
            },
        )
    }

    fn parse_body(markdown: &str, mode: ParseMode) -> Result<Self> {
        let mut result = Self::default();
        let mut text: Option<Range<usize>> = None;
        let mut hidden = 0;
        let mut quoted = 0;
        let mut inline_literal = 0usize;
        for (event, range) in Parser::new(markdown).into_offset_iter() {
            let visible = hidden == 0 && inline_literal == 0 && matches!(event, Event::Text(_));
            if visible
                && let Some(previous) = &mut text
                && previous.end == range.start
            {
                previous.end = range.end;
                continue;
            }
            if let Some(previous) = text.take() {
                result.scan_text(markdown, previous, mode, quoted == 0)?;
            }
            if visible {
                text = Some(range);
            }
            match event {
                Event::Start(
                    Tag::CodeBlock(_) | Tag::Link { .. } | Tag::Image { .. } | Tag::HtmlBlock,
                ) => hidden += 1,
                Event::End(
                    TagEnd::CodeBlock | TagEnd::Link | TagEnd::Image | TagEnd::HtmlBlock,
                ) => hidden -= 1,
                Event::Start(Tag::BlockQuote(_)) => quoted += 1,
                Event::End(TagEnd::BlockQuote(_)) => quoted -= 1,
                Event::InlineHtml(html) if matches!(mode, ParseMode::Draft) => {
                    match inline_literal_tag(&html) {
                        Some(false) => inline_literal += 1,
                        Some(true) => inline_literal = inline_literal.saturating_sub(1),
                        None => {}
                    }
                }
                _ => {}
            }
        }
        if let Some(range) = text {
            result.scan_text(markdown, range, mode, quoted == 0)?;
        }
        Ok(result)
    }

    fn scan_text(
        &mut self,
        markdown: &str,
        range: Range<usize>,
        mode: ParseMode,
        unquoted: bool,
    ) -> Result<()> {
        for candidate in MARKER.captures_iter(&markdown[range.clone()]) {
            if matches!(
                mode,
                ParseMode::Visible {
                    include_queries: false
                }
            ) && &candidate[1] == "Q"
            {
                continue;
            }
            let matched = candidate.get(0).unwrap();
            let start = range.start + matched.start();
            if escaped(markdown, start) {
                continue;
            }
            let number = &candidate[2];
            let Some(id) = citation_id(number) else {
                return Err(InvalidCitation::at(
                    markdown,
                    start..range.start + matched.end(),
                    &candidate[1],
                    number,
                )
                .into());
            };
            let kind = match &candidate[1] {
                "E" => {
                    self.ids.evidence.insert(id);
                    Kind::Evidence
                }
                "F" => {
                    self.ids.findings.insert(id);
                    Kind::Finding
                }
                _ => {
                    self.ids.queries.insert(id);
                    Kind::Query
                }
            };
            self.markers.push(Marker { kind, id, start });
        }
        // Quoted original text can contain standalone identifiers. Bracketed citations remain selectable there.
        if matches!(mode, ParseMode::Draft) && unquoted {
            for candidate in UNBRACKETED_MARKER.captures_iter(&markdown[range.clone()]) {
                let matched = candidate.get(0).unwrap();
                let start = range.start + matched.start();
                let end = range.start + matched.end();
                let Some(unbracketed) = prose_citation(markdown, start..end) else {
                    continue;
                };
                if unbracketed.start < start {
                    return Err(InvalidCitation::at(
                        markdown,
                        unbracketed,
                        &candidate[1],
                        &candidate[2],
                    )
                    .into());
                }
                // Standalone identifiers can be ordinary prose, so highlight only
                // plausible references and leave the decision to the reviewer.
                if self.warnings.len() < MAX_CITATION_WARNINGS
                    && citation_id(&candidate[2]).is_some()
                {
                    self.warnings.push(CitationWarning {
                        line: line_number(markdown, start),
                        candidate: matched.as_str().to_owned(),
                        suggested: format!("[{}]", matched.as_str()),
                    });
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_publication(&self, no_findings: bool) -> Result<()> {
        ensure!(
            !no_findings || self.ids.findings.is_empty(),
            "no_findings cannot be combined with Finding citations"
        );
        ensure!(
            no_findings
                || !self.ids.findings.is_empty()
                || !self.ids.evidence.is_empty()
                || !self.ids.queries.is_empty(),
            "Provide Finding, record or saved query citations, or set no_findings for an explicit no-finding report."
        );
        Ok(())
    }

    pub(crate) fn review_occurrences<'a>(
        &'a self,
        markdown: &'a str,
    ) -> impl Iterator<Item = (String, CitationLine<'a>)> + 'a {
        let mut lines = markdown.split_inclusive('\n');
        let mut current = lines.next().unwrap_or_default();
        let mut line = 1;
        let mut line_start = 0;
        self.markers.iter().map(move |marker| {
            while marker.start >= line_start + current.len() {
                line_start += current.len();
                current = lines.next().expect("citation lies on a draft line");
                line += 1;
            }
            let label = format!("{}{}", marker.kind.prefix(), marker.id);
            let byte_end = marker.start + label.len() + 2;
            let line_end = line_start + current.trim_end_matches(['\r', '\n']).len();
            let mut start = line_start.max(marker.start.saturating_sub(192));
            let mut end = line_end.min(byte_end.saturating_add(80));
            while !markdown.is_char_boundary(start) {
                start += 1;
            }
            while !markdown.is_char_boundary(end) {
                end -= 1;
            }
            (
                label,
                CitationLine {
                    line,
                    byte_start: marker.start,
                    byte_end,
                    line_start,
                    line_end,
                    excerpt_start: start,
                    excerpt_end: end,
                    text: &markdown[start..end],
                },
            )
        })
    }
}

#[derive(Deserialize)]
struct Footer {
    version: u8,
    citations: CitationIds,
}

pub(crate) fn evidence_metadata(markdown: &str) -> Option<serde_json::Value> {
    let (_, ending) = markdown.rsplit_once(FOOTER_PREFIX)?;
    let details =
        serde_json::from_str::<serde_json::Value>(ending.strip_suffix(FOOTER_SUFFIX)?).ok()?;
    if matches!(details["version"].as_u64(), Some(2..=4)) && details["evidence"].is_array() {
        Some(details)
    } else {
        None
    }
}

pub(crate) fn saved_query_evidence(state: &State, id: i64) -> Result<Value> {
    let saved = state
        .saved_query(id)
        .with_context(|| format!("Read saved query [Q{id}]"))?;
    let payload = &saved["payload"];
    let measurement = payload
        .get("measurement")
        .filter(|value| value.is_object())
        .with_context(|| format!("Saved query [Q{id}] is missing its captured measurement"))?;
    let capture_sha256 = format!("{:x}", Sha256::digest(serde_json::to_vec(&saved)?));
    Ok(json!({
        "query_id":id, "kind":saved["kind"], "captured_at":saved["captured_at"],
        "capture_sha256":capture_sha256, "revision":payload["revision"],
        "selector":payload["selector"], "complete":saved["complete"],
        "result_count":saved["result_count"], "omitted":measurement["omitted"],
        "source_scope":measurement["source_scope"], "inventory_scope":measurement["inventory_scope"],
        "measurement":measurement,
    }))
}

pub(crate) fn encode_evidence(metadata: &Value) -> Result<String> {
    let encoded = serde_json::to_string(metadata)?;
    ensure!(
        encoded.len() <= MAX_REPORT_EVIDENCE_BYTES,
        "Report evidence exceeds 10 MiB. Cite fewer saved queries to publish the full measurements."
    );
    Ok(encoded)
}

/// Keep the audit footer small. Case-local saved queries are immutable, and
/// the hash binds the report to the capture available when it was published.
pub(crate) fn retain_query_references(metadata: &mut Value) {
    if let Some(queries) = metadata["queries"].as_array_mut()
        && !queries.is_empty()
    {
        for query in queries {
            *query = json!({"query_id":query["query_id"],"capture_sha256":query["capture_sha256"]});
        }
        metadata[QUERY_REFERENCES] = json!(true);
    }
}

pub(crate) fn report_evidence(state: &State, markdown: &str) -> Result<Option<Value>> {
    let Some(mut metadata) = evidence_metadata(markdown) else {
        return Ok(None);
    };
    if metadata.get(QUERY_REFERENCES) == Some(&Value::Bool(true)) {
        let references = metadata["queries"]
            .as_array_mut()
            .context("Report is missing its saved query references")?;
        ensure!(
            (1..=MAX_REPORT_SAVED_QUERIES).contains(&references.len()),
            "Report exceeds the saved query reference limit"
        );
        for reference in references {
            let id = reference["query_id"]
                .as_i64()
                .filter(|&id| id > 0)
                .context("Report has an invalid saved query reference")?;
            let captured = saved_query_evidence(state, id)?;
            ensure!(
                reference["capture_sha256"] == captured["capture_sha256"],
                "Saved query [Q{id}] differs from its report citation"
            );
            *reference = captured;
        }
        metadata
            .as_object_mut()
            .expect("evidence metadata is an object")
            .remove(QUERY_REFERENCES);
        encode_evidence(&metadata)?;
    }
    Ok(Some(metadata))
}

pub(crate) fn published_markdown(markdown: &str) -> Cow<'_, str> {
    let Some(details) = evidence_metadata(markdown) else {
        return Cow::Borrowed(markdown);
    };
    if details["version"] != FOOTER_VERSION || !details["evidence_file"].is_string() {
        return Cow::Borrowed(markdown);
    }
    let (body, _) = markdown
        .rsplit_once(FOOTER_PREFIX)
        .expect("parsed evidence footer");
    let references = serde_json::json!({
        "version":FOOTER_VERSION,"citations":details["citations"],"evidence_file":details["evidence_file"],
    });
    Cow::Owned(format!("{body}{FOOTER_PREFIX}{references}{FOOTER_SUFFIX}"))
}

#[derive(Serialize)]
pub(crate) struct ReportLink {
    line: usize,
    start: usize,
    kind: Kind,
    // Carry the decimal text so JavaScript can route even IDs above 2^53 - 1.
    id: String,
}

pub(crate) fn view_links(markdown: &str) -> Vec<ReportLink> {
    let Some((body, ending)) = markdown.rsplit_once(FOOTER_PREFIX) else {
        return Vec::new();
    };
    let Some(metadata) = ending.strip_suffix(FOOTER_SUFFIX) else {
        return Vec::new();
    };
    let Ok(footer) = serde_json::from_str::<Footer>(metadata) else {
        return Vec::new();
    };
    if !matches!(footer.version, 2..=FOOTER_VERSION) {
        return Vec::new();
    }
    let Ok(citations) = Citations::parse_body(
        body,
        ParseMode::Visible {
            include_queries: footer.version >= 3,
        },
    ) else {
        return Vec::new();
    };
    if citations.ids != footer.citations {
        return Vec::new();
    }

    let mut line = 0;
    let mut column = 0;
    let mut last = 0;
    citations
        .markers
        .into_iter()
        .map(|marker| {
            for character in body[last..marker.start].chars() {
                if character == '\n' {
                    line += 1;
                    column = 0;
                } else {
                    column += character.len_utf16();
                }
            }
            last = marker.start;
            ReportLink {
                line,
                start: column,
                kind: marker.kind,
                id: marker.id.to_string(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn draft_citation_errors_report_line_and_correction() -> Result<()> {
        for (body, line, found, example) in [
            ("# Draft\r\n\r\nSee (F12).", 3, "(F12)", Some("[F12]")),
            ("# Draft\r\r集計（Q3）を参照。", 3, "（Q3）", Some("[Q3]")),
            ("Use **( Q3 )**.", 1, "( Q3 )", Some("[Q3]")),
            ("Quoted ID [E0042].", 1, "[E0042]", Some("[E42]")),
            ("Invalid finding [F0].", 1, "[F0]", None),
            ("No negative ID [Q-3].", 1, "[Q-3]", None),
            (
                "No out-of-range ID [E9223372036854775808].",
                1,
                "[E9223372036854775808]",
                None,
            ),
            ("Invalid query (Q0).", 1, "(Q0)", None),
        ] {
            let error = Citations::parse(body)
                .err()
                .context("Draft accepted a malformed citation")?;
            let citation = error
                .downcast_ref::<InvalidCitation>()
                .context("Expected structured citation error")?;
            let serialized = serde_json::to_value(citation)?;
            let mut expected = json!({"line":line,"found":found});
            if let Some(example) = example {
                expected["example"] = json!(example);
            } else {
                assert!(!citation.to_string().contains(" Use ["), "{body}");
            }
            assert_eq!(serialized, expected, "{body}");
        }
        Ok(())
    }

    #[test]
    fn standalone_identifiers_are_bounded_review_warnings() -> Result<()> {
        let body = concat!(
            "Error E123 restarted the process.\r\n",
            "Press the F1 key.\r\n",
            "The Q4 maintenance is scheduled.\r\n",
            "Verification [E1]. 補足Q3を参照。\r\n",
            "Identifiers E008, F0, Q-3, E9223372036854775808.\r\n",
        );
        let parsed = Citations::parse(body)?;
        parsed.validate_publication(false)?;
        assert_eq!(parsed.ids.evidence, BTreeSet::from([1]));
        assert!(parsed.ids.findings.is_empty());
        assert!(parsed.ids.queries.is_empty());
        assert_eq!(
            serde_json::to_value(parsed.warnings())?,
            json!([
                {"line":1,"candidate":"E123","suggested":"[E123]"},
                {"line":2,"candidate":"F1","suggested":"[F1]"},
                {"line":3,"candidate":"Q4","suggested":"[Q4]"},
                {"line":4,"candidate":"Q3","suggested":"[Q3]"}
            ])
        );
        let large = "E1\n".repeat(MAX_CITATION_WARNINGS + 2);
        assert_eq!(
            Citations::parse(&large)?.warnings().len(),
            MAX_CITATION_WARNINGS
        );
        assert!(Citations::parse(&(large + "Reference (E1)")).is_err());
        Ok(())
    }

    #[test]
    fn draft_citations_ignore_literal_examples_and_keep_legacy_links() -> Result<()> {
        let body = concat!(
            "Evidence [E1] and saved search [Q3].\n\n",
            "Examples `E42`, `(Q3)`, [F10](https://example.invalid/E42), ",
            "[F11][record], ![E18](x), <https://example.invalid/Q99>, <code class=\"raw\">(Q99)</code>.\n\n",
            "Escaped \\[E8], \\(F7\\), \\Q12, and [F9\\].\n\n",
            "An error=E42 code:F0 field is shown as \"F0\", 「E14」 and CUST-E99.\n",
            "Unset prefix code:E42 is represented as /var/log/F7, error.E42, or E42.json.\n\n",
            "> A verbatim log example (E42) and Q3.\n\n",
            "```text\nE42 Q11 (E12)\n```\n\n",
            "    (F42)\n\n",
            "<!-- E98 -->\n\n",
            "[record]: https://example.invalid/record/F11\n",
        );
        let citations = Citations::parse(body)?;
        assert_eq!(citations.ids.evidence, BTreeSet::from([1]));
        assert_eq!(citations.ids.queries, BTreeSet::from([3]));
        assert!(citations.ids.findings.is_empty());
        assert!(citations.warnings().is_empty());

        let older_body = "Published text uses E42 and (Q3) alongside [F1].";
        let citation = Citations::parse_visible(older_body)?;
        assert_eq!(citation.ids.findings, BTreeSet::from([1]));
        assert!(citation.warnings().is_empty());
        let footer = json!({"version":4,"citations":citation.ids});
        let previous_report = format!("{older_body}{FOOTER_PREFIX}{footer}{FOOTER_SUFFIX}");
        assert_eq!(view_links(&previous_report).len(), 1);
        assert!(Citations::parse(older_body).is_err());
        Ok(())
    }

    #[test]
    fn old_report_download_keeps_its_existing_evidence_snapshot() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("investigation.sqlite"))?;
        let snapshot = json!({
            "version":4,"evidence_file":"legacy.evidence.json",
            "evidence":[],"queries":[{"query_id":99,"result_count":42}],
            "citations":{"evidence":[],"findings":[],"queries":[99]}
        });
        let markdown = format!("Old saved count [Q99].{FOOTER_PREFIX}{snapshot}{FOOTER_SUFFIX}");
        assert_eq!(report_evidence(&state, &markdown)?, Some(snapshot));
        assert_eq!(view_links(&markdown)[0].id, "99");
        Ok(())
    }

    #[test]
    fn extracts_only_visible_citations_and_preserves_utf16_offsets() -> Result<()> {
        let body = concat!(
            "# 😀 [F12]\n",
            "- Cite [E42], [E108] and [E42]. Escaped \\[E8].\n\n",
            "Example `[E0]`, [E6](https://example.invalid), ![E7](blank), and `line\n[E9]`.\n\n",
            "```md\n[E2]\n```\n\n~~~text\n[E11]\n~~~\n\n",
            "    [E4]\n\n<!-- [E19] -->\n\n",
            "[F4]: https://example.invalid\n\n[F4]"
        );
        let citations = Citations::parse(body)?;
        assert_eq!(citations.ids.evidence, BTreeSet::from([42, 108]));
        assert_eq!(citations.ids.findings, BTreeSet::from([12]));
        let metadata = json!({"version":FOOTER_VERSION,"citations":citations.ids});
        let report = format!("{body}{FOOTER_PREFIX}{metadata}{FOOTER_SUFFIX}");
        let links = serde_json::to_value(view_links(&report))?;
        assert_eq!(
            links,
            json!([
                {"line": 0, "start": 5, "kind":"finding", "id":"12"},
                {"line": 1, "start": 7, "kind":"evidence", "id":"42"},
                {"line": 1, "start": 14, "kind":"evidence", "id":"108"},
                {"line": 1, "start": 25, "kind":"evidence", "id":"42"}
            ])
        );
        assert!(view_links(body).is_empty());
        assert!(view_links(&report.replace("[E108]", "[E10]")).is_empty());
        Ok(())
    }

    #[test]
    fn saved_query_citations_work_with_legacy_report_links_intact() -> Result<()> {
        let body =
            "# Evidence\n\nThe scoped count is recorded in [Q3] and the example in [E1]. `[Q7]`.";
        let citations = Citations::parse(body)?;
        assert_eq!(citations.ids.queries, BTreeSet::from([3]));
        let metadata = json!({"version":FOOTER_VERSION,"citations":citations.ids});
        let report = format!("{body}{FOOTER_PREFIX}{metadata}{FOOTER_SUFFIX}");
        let links = serde_json::to_value(view_links(&report))?;
        assert_eq!(links[0]["kind"], "query");
        assert_eq!(links[0]["id"], "3");
        assert_eq!(links[1]["kind"], "evidence");
        assert!(view_links(&report.replace("[Q3]", "[Q4]")).is_empty());

        let legacy = json!({"version":2,"citations":{"evidence":[1],"findings":[]}});
        let legacy_report = format!("{body}{FOOTER_PREFIX}{legacy}{FOOTER_SUFFIX}");
        let links = serde_json::to_value(view_links(&legacy_report))?;
        assert_eq!(links.as_array().unwrap().len(), 1);
        assert_eq!(links[0]["kind"], "evidence");
        assert!(Citations::parse("Invalid [Q0]").is_err());
        Ok(())
    }

    #[test]
    fn publication_requires_citations_or_an_explicit_no_finding_report() -> Result<()> {
        let citations = Citations::parse("[F12] covers [E108] and [E42]")?;
        assert!(citations.validate_publication(false).is_ok());
        assert!(citations.validate_publication(true).is_err());
        let empty = Citations::parse("We did not find an event in the covered time range.")?;
        assert!(empty.validate_publication(true).is_ok());
        assert!(empty.validate_publication(false).is_err());
        assert!(Citations::parse("[E1]")?.validate_publication(true).is_ok());
        assert!(
            Citations::parse("[Q3]")?
                .validate_publication(false)
                .is_ok()
        );
        for bad in ["[E0]", "[E01]", "[F-12]", "[F+1]", "[E9223372036854775808]"] {
            assert!(Citations::parse(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
