use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
    ops::Range,
    sync::LazyLock,
};

use anyhow::{Context, Result, ensure};
use pulldown_cmark::{Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::state::{MAX_STORED_REPORT_BYTES, State};

pub(crate) const FOOTER_PREFIX: &str = "\n\n## LIA case and evidence references\n\n```json\n";
pub(crate) const FOOTER_SUFFIX: &str = "\n```\n";
pub(crate) const FOOTER_VERSION: u8 = 4;
pub(crate) const MAX_CITATION_FIX_REFERENCES: usize = 20;
const MAX_REPORT_EVIDENCE_BYTES: usize = 10 * 1024 * 1024;
const QUERY_REFERENCES: &str = "query_references";
const SIDECAR_TOO_LARGE: &str = "Report evidence exceeds 10 MiB. Split independent sections into separate drafts and keep their supporting citations.";
pub(crate) const REPORT_TOO_LARGE: &str = "Report and evidence metadata exceed 2 MiB. Split independent sections into separate drafts and keep their supporting citations.";

/// Stop expanding references as soon as the entries alone exceed the output
/// budgets. The complete serialized report and sidecar are checked separately.
#[derive(Default)]
pub(crate) struct CitationBudget {
    stored: usize,
    captures: usize,
}

impl CitationBudget {
    pub(crate) fn stored(&mut self, item: &impl Serialize) -> Result<()> {
        self.stored += serde_json::to_vec(item)?.len();
        ensure!(self.stored <= MAX_STORED_REPORT_BYTES, REPORT_TOO_LARGE);
        Ok(())
    }

    pub(crate) fn capture(&mut self, item: &Value) -> Result<()> {
        self.captures += serde_json::to_vec(item)?.len();
        ensure!(
            self.stored + self.captures <= MAX_REPORT_EVIDENCE_BYTES,
            SIDECAR_TOO_LARGE
        );
        Ok(())
    }
}

pub(crate) fn finding_snapshot(id: i64, finding: &Value) -> Value {
    json!({
        "finding_id":id,"title":finding["title"],"kind":finding["kind"],"body":finding["body"],
        "review_status":finding["review_status"],"evidence":finding["evidence"],"query_ids":finding["query_ids"],
    })
}

static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([EFQ])([+-]?[0-9]+)\]").unwrap());
static UNBRACKETED_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([EFQ])([+-]?[0-9]+)").unwrap());
static COMPOUND_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    let open = r"(?P<open>[\[(\x{FF08}\x{FF3B}])[\x20\t]*";
    let close = r"[\x20\t]*(?P<close>[\])\x{FF09}\x{FF3D}])";
    let sep = r"(?:[\x20\t]*(?:\.{2,3}|[-–—−~\x{301C}\x{FF5E}…,\x{3001}\x{FF0C};\x{FF1B}/\x{FF0F}])[\x20\t]*|[\x20\t]+)";
    // Only enclosed groups can use shorthand. In "(E1/E2, 10 records)"
    // the opening parenthesis and count are outside the citation span.
    Regex::new(&format!(
        r"(?x) {open} [EFQ][0-9]+ (?:{sep}[EFQ]?[0-9]+)+ {close}
             |        [EFQ][0-9]+ (?:{sep}[EFQ][0-9]+)+"
    ))
    .unwrap()
});
static COMPOUND_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[EFQ]?[0-9]+").unwrap());
static RANGE_SEPARATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]*(?:\.{2,3}|[-–—−~\x{301C}\x{FF5E}…])[ \t]*$").unwrap());
// The separator may fall inside or outside a leading strong span.
static TITLE_SEPARATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\*\*|__)?[ \t]*[-–—:.](?:\*\*|__)?(?:\s|$)").unwrap());
pub(crate) const FINDING_LABEL_GUIDANCE: &str = "Remove local F numbering from the title. Cite [F#] only after confirming the saved Finding supports the claim. Mark literal labels as inline code.";

#[derive(Debug, Serialize)]
pub(crate) struct InvalidCitation {
    pub(crate) line: usize,
    pub(crate) byte_start: usize,
    pub(crate) byte_end: usize,
    pub(crate) found: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) example: Option<String>,
    #[serde(skip)]
    kind: CitationWarningKind,
}

impl InvalidCitation {
    fn at(
        markdown: &str,
        range: Range<usize>,
        line: usize,
        example: Option<String>,
        kind: CitationWarningKind,
    ) -> Self {
        Self {
            line,
            byte_start: range.start,
            byte_end: range.end,
            found: markdown[range].chars().take(32).collect(),
            example,
            kind,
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
            match self.kind {
                CitationWarningKind::Bare => write!(formatter, " {FINDING_LABEL_GUIDANCE}"),
                CitationWarningKind::Group | CitationWarningKind::Range => formatter.write_str(
                    " Select the individual IDs you intend to cite. Use separate brackets for each selected ID.",
                ),
                CitationWarningKind::Malformed => formatter.write_str(
                    " Use the bracketed reference for a valid positive ID without leading zeros.",
                ),
            }
        }
    }
}

impl std::error::Error for InvalidCitation {}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CitationWarningKind {
    Bare,
    Malformed,
    Range,
    Group,
}

#[derive(Serialize)]
pub(crate) struct CitationWarning {
    pub(crate) kind: CitationWarningKind,
    pub(crate) line: usize,
    pub(crate) byte_start: usize,
    pub(crate) byte_end: usize,
    pub(crate) candidate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) suggested: Option<String>,
    pub(crate) blocking: bool,
}

impl CitationWarning {
    pub(crate) fn is_finding_label(&self) -> bool {
        self.blocking && matches!(self.kind, CitationWarningKind::Bare)
    }

    // Propose only fully typed, explicit IDs from an editable span. Never expand
    // ranges, infer missing prefixes or turn a truncated candidate into an edit.
    pub(crate) fn suggested_references(&self) -> Option<Vec<&str>> {
        if self.is_finding_label() || self.candidate.len() != self.byte_end - self.byte_start {
            return None;
        }
        let raw = self.candidate.as_str();
        let body = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .or_else(|| raw.strip_prefix('(').and_then(|s| s.strip_suffix(')')))
            .unwrap_or(raw)
            .trim();
        if !matches!(self.kind, CitationWarningKind::Group) {
            return parse_reference(body).map(|_| vec![body]);
        }
        let references = body.split(',').map(str::trim).collect::<Vec<_>>();
        let mut unique = BTreeSet::new();
        ((2..=MAX_CITATION_FIX_REFERENCES).contains(&references.len())
            && references
                .iter()
                .all(|value| parse_reference(value).is_some() && unique.insert(*value)))
        .then_some(references)
    }
}

fn positive_id(number: &str) -> Option<i64> {
    number.parse::<i64>().ok().filter(|&id| id > 0)
}

fn citation_id(number: &str) -> Option<i64> {
    positive_id(number)
        .filter(|_| number.as_bytes()[0].is_ascii_digit() && !number.starts_with('0'))
}

pub(crate) fn parse_reference(value: &str) -> Option<(char, i64)> {
    let prefix = value.chars().next()?;
    if !matches!(prefix, 'E' | 'F' | 'Q') {
        return None;
    }
    let digits = &value[1..];
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((prefix, citation_id(digits)?))
}

pub(crate) fn physical_line_starts(markdown: &str) -> Vec<usize> {
    let bytes = markdown.as_bytes();
    let mut starts = vec![0];
    starts.extend(bytes.iter().enumerate().filter_map(|(index, byte)| {
        (*byte == b'\n' || (*byte == b'\r' && bytes.get(index + 1) != Some(&b'\n')))
            .then_some(index + 1)
    }));
    starts
}

/// The optional summary table can follow a title. Ignore later tables, raw
/// logs and examples in quoted or literal text.
pub(crate) fn summary_table_events(draft: &str) -> Option<pulldown_cmark::OffsetIter<'_>> {
    let mut events = Parser::new_ext(draft, Options::ENABLE_TABLES).into_offset_iter();
    let mut first = events.next().map(|(event, _)| event);
    if let Some(Event::Start(Tag::Heading {
        level: HeadingLevel::H1,
        ..
    })) = first
    {
        events.find(|(event, _)| matches!(event, Event::End(TagEnd::Heading(_))));
        first = events.next().map(|(event, _)| event);
    }
    if !matches!(first, Some(Event::Start(Tag::Table(columns))) if columns.len() == 2) {
        return None;
    }

    let mut cell = String::new();
    let mut key = true;
    while let Some((event, _)) = events.next() {
        match event {
            Event::End(TagEnd::TableHead) => return Some(events),
            Event::Start(Tag::TableCell) => cell.clear(),
            Event::Text(text) | Event::Code(text) => cell.push_str(&text),
            Event::End(TagEnd::TableCell) => {
                let expected = if key { "field" } else { "value" };
                if !cell.trim().eq_ignore_ascii_case(expected) {
                    return None;
                }
                key = false;
            }
            _ => {}
        }
    }
    None
}

/// Only the opening Field/Value table has unique keys. Data tables elsewhere
/// may repeat labels, and custom reports need not use a summary table at all.
pub(crate) fn validate_summary_table(draft: &str) -> Result<()> {
    let Some(events) = summary_table_events(draft) else {
        return Ok(());
    };
    let mut labels = BTreeMap::new();
    let mut duplicates = Vec::new();
    let mut cell = String::new();
    let mut key = true;
    for (event, range) in events {
        match event {
            Event::End(TagEnd::Table) => break,
            Event::Start(Tag::TableRow) => key = true,
            Event::Start(Tag::TableCell) => cell.clear(),
            Event::Text(text) | Event::Code(text) if key => cell.push_str(&text),
            Event::End(TagEnd::TableCell) => {
                if key {
                    let label = cell
                        .trim_end_matches([':', ' '])
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_lowercase();
                    if !label.is_empty()
                        && let Some(previous) = labels.insert(label, range.start)
                    {
                        duplicates.push((previous, range.start));
                        if duplicates.len() == 4 {
                            break;
                        }
                    }
                }
                key = false;
            }
            _ => {}
        }
    }
    if !duplicates.is_empty() {
        let starts = physical_line_starts(draft);
        let line = |offset| starts.partition_point(|&start| start <= offset);
        let pairs = duplicates
            .into_iter()
            .map(|(a, b)| format!("{} and {}", line(a), line(b)))
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!(
            "Duplicate summary fields on draft lines {pairs}. Keep one row per field, restore any displaced fields and review again."
        );
    }
    Ok(())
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
    // Includes the fragment suffix in prose. Quoted samples cannot form ranges.
    prose_end: Option<usize>,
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
    for (open, close) in [('(', ')'), ('\u{FF08}', '\u{FF09}')] {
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
                | (Some('\u{300C}'), Some('\u{300D}'))
                | (Some('\u{300E}'), Some('\u{300F}'))
        )
    {
        return None;
    }
    Some(marker)
}

fn compound_syntax(candidate: &regex::Captures<'_>) -> Option<(CitationWarningKind, bool)> {
    let open = candidate
        .name("open")
        .and_then(|part| part.as_str().chars().next());
    let close = candidate
        .name("close")
        .and_then(|part| part.as_str().chars().next_back());
    let wrapped = match (open, close) {
        (Some('['), Some(']'))
        | (Some('('), Some(')'))
        | (Some('\u{FF08}'), Some('\u{FF09}'))
        | (Some('\u{FF3B}'), Some('\u{FF3D}')) => true,
        (None, None) => false,
        _ => return None,
    };
    let text = &candidate[0];
    if !wrapped
        && !COMPOUND_ID
            .find_iter(text)
            .all(|part| parse_reference(part.as_str()).is_some())
    {
        return None;
    }
    let dash = text.contains(['-', '–', '—', '−']);
    let kind = if dash || text.contains("..") || text.contains(['~', '\u{301C}', '\u{FF5E}', '…'])
    {
        CitationWarningKind::Range
    } else {
        CitationWarningKind::Group
    };
    // Bare quarters and function keys can also look like typed groups.
    let blocking = wrapped || (text.contains('E') && (dash || text.contains(['/', '\u{FF0F}'])));
    Some((kind, blocking))
}

// A fragment may decorate a citation. Only accept the entire literal
// bracketed label, preserving the same offsets as a plain citation.
fn fragment_label(markdown: &str, span: Range<usize>) -> Option<Range<usize>> {
    let start = span.start;
    let link = &markdown[span];
    let label = &link[..=link.find("](")?];
    [&*MARKER, &*COMPOUND_MARKER]
        .into_iter()
        .any(|re| re.find(label).is_some_and(|m| m.as_str() == label))
        .then_some(start..start + label.len())
}

#[derive(Default)]
pub(crate) struct Citations {
    pub(crate) ids: CitationIds,
    markers: Vec<Marker>,
    warnings: Vec<CitationWarning>,
    first_invalid: Option<InvalidCitation>,
    lines: Vec<usize>,
}

#[derive(Clone, Copy)]
enum ParseMode {
    Draft,
    Visible,
}

impl Citations {
    pub(crate) fn parse(markdown: &str) -> Result<Self> {
        Self::scan(markdown).validate_syntax()
    }

    pub(crate) fn scan(markdown: &str) -> Self {
        Self::parse_body(markdown, ParseMode::Draft)
    }

    pub(crate) fn warnings(&self) -> &[CitationWarning] {
        &self.warnings
    }

    pub(crate) fn parse_visible(markdown: &str) -> Result<Self> {
        Self::parse_body(markdown, ParseMode::Visible).validate_syntax()
    }

    fn validate_syntax(mut self) -> Result<Self> {
        if let Some(error) = self.first_invalid.take() {
            return Err(error.into());
        }
        Ok(self)
    }

    fn parse_body(markdown: &str, mode: ParseMode) -> Self {
        let mut result = Self {
            lines: physical_line_starts(markdown),
            ..Self::default()
        };
        let mut text: Option<Range<usize>> = None;
        let mut hidden = 0;
        let mut quoted = 0;
        let mut inline_literal = 0usize;
        let mut line_start = true;
        let mut title_start = false;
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
                result.scan_text(markdown, previous, mode, quoted == 0, title_start);
                line_start = false;
            }
            if visible {
                text = Some(range);
                continue;
            }
            // Only actual Markdown headings and leading bold labels reserve
            // Finding numbers. A bold identifier inside prose is still ambiguous.
            title_start = matches!(event, Event::Start(Tag::Heading { .. }))
                || (line_start && matches!(event, Event::Start(Tag::Strong)));
            line_start = matches!(
                event,
                Event::Start(Tag::Heading { .. } | Tag::Paragraph | Tag::Item)
                    | Event::SoftBreak
                    | Event::HardBreak
            );
            match event {
                Event::Start(Tag::Link {
                    link_type,
                    dest_url,
                    ..
                }) => {
                    if hidden == 0
                        && inline_literal == 0
                        && link_type == LinkType::Inline
                        && dest_url.starts_with('#')
                        && dest_url.len() > 1
                        && let Some(label) = fragment_label(markdown, range.clone())
                    {
                        let start = label.start;
                        result.scan_text(markdown, label, mode, quoted == 0, false);
                        if let Some(marker) = result.markers.last_mut()
                            && marker.start == start
                            && quoted == 0
                        {
                            marker.prose_end = Some(range.end);
                        }
                    }
                    hidden += 1;
                }
                Event::Start(Tag::CodeBlock(_) | Tag::Image { .. } | Tag::HtmlBlock) => hidden += 1,
                Event::End(
                    TagEnd::CodeBlock | TagEnd::Link | TagEnd::Image | TagEnd::HtmlBlock,
                ) => hidden -= 1,
                Event::Start(Tag::BlockQuote(_)) => quoted += 1,
                Event::End(TagEnd::BlockQuote(_)) => quoted -= 1,
                Event::InlineHtml(html) => match inline_literal_tag(&html) {
                    Some(false) => inline_literal += 1,
                    Some(true) => inline_literal = inline_literal.saturating_sub(1),
                    None => {}
                },
                _ => {}
            }
        }
        if let Some(range) = text {
            result.scan_text(markdown, range, mode, quoted == 0, title_start);
        }
        if matches!(mode, ParseMode::Draft) {
            // Markdown separates links and text into distinct parser events.
            // Check the delimiters between real markers across those boundaries.
            let mut first = 0;
            while first < result.markers.len() {
                let mut last = first;
                while let Some(next) = result.markers.get(last + 1)
                    && next.prose_end.is_some()
                    && let Some(end) = result.markers[last].prose_end
                    && RANGE_SEPARATOR.is_match(&markdown[end..next.start])
                {
                    last += 1;
                }
                if last > first
                    && let Some(end) = result.markers[last].prose_end
                {
                    let span = result.markers[first].start..end;
                    if prose_citation(markdown, span.clone()).is_some() {
                        result.warning(markdown, span, CitationWarningKind::Range, None, true);
                    }
                }
                first = last + 1;
            }
        }
        result
            .warnings
            .sort_unstable_by_key(|warning| warning.byte_start);
        result
    }

    fn warning(
        &mut self,
        markdown: &str,
        span: Range<usize>,
        kind: CitationWarningKind,
        suggested: Option<String>,
        blocking: bool,
    ) {
        let line = self.lines.partition_point(|&start| start <= span.start);
        if blocking
            && self
                .first_invalid
                .as_ref()
                .is_none_or(|first| span.start < first.byte_start)
        {
            self.first_invalid = Some(InvalidCitation::at(
                markdown,
                span.clone(),
                line,
                suggested.clone(),
                kind,
            ));
        }
        self.warnings.push(CitationWarning {
            kind,
            line,
            byte_start: span.start,
            byte_end: span.end,
            candidate: markdown[span].chars().take(96).collect(),
            suggested,
            blocking,
        });
    }

    fn scan_text(
        &mut self,
        markdown: &str,
        range: Range<usize>,
        mode: ParseMode,
        unquoted: bool,
        title_start: bool,
    ) {
        for candidate in MARKER.captures_iter(&markdown[range.clone()]) {
            let matched = candidate.get(0).unwrap();
            let start = range.start + matched.start();
            if escaped(markdown, start) {
                continue;
            }
            let number = &candidate[2];
            let Some(id) = citation_id(number) else {
                let suggested = positive_id(number).map(|id| format!("[{}{id}]", &candidate[1]));
                self.warning(
                    markdown,
                    start..range.start + matched.end(),
                    CitationWarningKind::Malformed,
                    suggested,
                    true,
                );
                continue;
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
            self.markers.push(Marker {
                kind,
                id,
                start,
                prose_end: unquoted.then_some(range.start + matched.end()),
            });
        }
        // Quoted original text can contain standalone identifiers. Bracketed citations remain selectable there.
        if matches!(mode, ParseMode::Draft) && unquoted {
            let mut compounds = Vec::new();
            for candidate in COMPOUND_MARKER.captures_iter(&markdown[range.clone()]) {
                let matched = candidate.get(0).expect("compound regex has a full match");
                let span = range.start + matched.start()..range.start + matched.end();
                let Some((kind, blocking)) = compound_syntax(&candidate) else {
                    continue;
                };
                if prose_citation(markdown, span.clone()).is_some() {
                    self.warning(markdown, span.clone(), kind, None, blocking);
                }
                compounds.push(span);
            }
            let mut compounds = compounds.into_iter().peekable();
            for candidate in UNBRACKETED_MARKER.captures_iter(&markdown[range.clone()]) {
                let matched = candidate.get(0).unwrap();
                let start = range.start + matched.start();
                let end = range.start + matched.end();
                while compounds.peek().is_some_and(|span| span.end <= start) {
                    compounds.next();
                }
                if compounds.peek().is_some_and(|span| span.start <= start) {
                    continue;
                }
                if title_start
                    && start == range.start
                    && matches!(parse_reference(matched.as_str()), Some(('F', _)))
                    && TITLE_SEPARATOR.is_match(&markdown[end..])
                {
                    // A section number can refer to a completely different
                    // saved Finding. Never propose bracketing it automatically.
                    self.warning(markdown, start..end, CitationWarningKind::Bare, None, true);
                    continue;
                }
                let Some(unbracketed) = prose_citation(markdown, start..end) else {
                    continue;
                };
                if unbracketed.start < start {
                    let suggested =
                        positive_id(&candidate[2]).map(|id| format!("[{}{id}]", &candidate[1]));
                    self.warning(
                        markdown,
                        unbracketed,
                        CitationWarningKind::Malformed,
                        suggested,
                        true,
                    );
                    continue;
                }
                // Standalone identifiers can be ordinary prose, so highlight only
                // plausible references and leave the decision to the reviewer.
                if citation_id(&candidate[2]).is_some() {
                    self.warning(
                        markdown,
                        start..end,
                        CitationWarningKind::Bare,
                        Some(format!("[{}]", matched.as_str())),
                        false,
                    );
                }
            }
        }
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
            "Cite relevant Findings, records, or saved queries. For a report with no citations, acknowledge the absence of cited Findings with no_findings."
        );
        Ok(())
    }

    // A citation-only correction is useful, but cannot qualify a claim. Use
    // the same Markdown-aware spans as review so literal examples survive.
    pub(crate) fn content_sha256(&self, markdown: &str) -> String {
        let mut content = String::with_capacity(markdown.len());
        let mut start = 0;
        for marker in &self.markers {
            content.push_str(&markdown[start..marker.start]);
            start = marker.start + marker.id.to_string().len() + 3;
        }
        content.push_str(&markdown[start..]);
        content.retain(|c| !c.is_whitespace());
        format!("{:x}", Sha256::digest(content.as_bytes()))
    }

    pub(crate) fn review_occurrences<'a>(
        &'a self,
        markdown: &'a str,
    ) -> impl Iterator<Item = (String, CitationLine<'a>)> + 'a {
        self.markers.iter().map(move |marker| {
            let line = self.lines.partition_point(|&start| start <= marker.start);
            let line_start = self.lines[line - 1];
            let label = format!("{}{}", marker.kind.prefix(), marker.id);
            let byte_end = marker.start + label.len() + 2;
            let next_line = self.lines.get(line).copied().unwrap_or(markdown.len());
            let line_end = line_start
                + markdown[line_start..next_line]
                    .trim_end_matches(['\r', '\n'])
                    .len();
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
    if details["version"] == FOOTER_VERSION && details["evidence"].is_array() {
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
        SIDECAR_TOO_LARGE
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
    if metadata[QUERY_REFERENCES] != true {
        ensure!(
            metadata["queries"].is_null()
                || metadata["queries"].as_array().is_some_and(Vec::is_empty),
            "Missing saved query references for this report"
        );
        return Ok(Some(metadata));
    }
    let references = metadata["queries"]
        .as_array_mut()
        .context("Report is missing its saved query references")?;
    ensure!(
        !references.is_empty(),
        "Report is missing its saved query references"
    );
    let mut budget = CitationBudget::default();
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
        budget.capture(&captured)?;
        *reference = captured;
    }
    metadata
        .as_object_mut()
        .expect("evidence metadata is an object")
        .remove(QUERY_REFERENCES);
    encode_evidence(&metadata)?;
    Ok(Some(metadata))
}

pub(crate) fn published_markdown(markdown: &str) -> Cow<'_, str> {
    let Some(details) = evidence_metadata(markdown) else {
        return Cow::Borrowed(markdown);
    };
    if !details["evidence_file"].is_string() {
        return Cow::Borrowed(markdown);
    }
    let (body, _) = markdown
        .rsplit_once(FOOTER_PREFIX)
        .expect("parsed evidence footer");
    let mut references = serde_json::json!({
        "version":FOOTER_VERSION,"citations":details["citations"],"evidence_file":details["evidence_file"],
    });
    if let Some(scope) = details.get("verification_scope") {
        references["verification_scope"] = scope.clone();
    }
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
    if footer.version != FOOTER_VERSION {
        return Vec::new();
    }
    let Ok(citations) = Citations::parse_visible(body) else {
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
    fn summary_checks_visible_labels_and_reports_both_draft_lines() -> Result<()> {
        let draft = concat!(
            "# **Investigation**\r\n\r\n",
            "**Field** | VALUE\r\n",
            ":---|---:\r\n",
            "**Report status:** | Preliminary\r\n",
            "Incident status | Unknown\r\n",
            "REPORT   `Status` | Final\r\n",
            "*Incident status* | Closed\r\n"
        );
        let error = validate_summary_table(draft).unwrap_err().to_string();
        assert!(error.contains("lines 5 and 7, 6 and 8"), "{error}");
        assert!(!error.contains("Preliminary"));
        assert!(validate_summary_table("|Field|Value|\n|---|---|\n|État|A|\n|état|B|").is_err());
        validate_summary_table(include_str!("../samples/REPORT.md"))?;
        Ok(())
    }

    #[test]
    fn summary_checks_leave_custom_tables_and_literal_examples_alone() -> Result<()> {
        let repeated = "|Field|Value|\n|---|---|\n|Key|A|\n|Key|B|";
        for draft in [
            format!("# Details\n\n## Events\n\n{repeated}"),
            format!("```md\n{repeated}\n```"),
            format!("> {}", repeated.replace('\n', "\n> ")),
            repeated.replace("Field", "Time"),
            repeated.replace("Value", "Observation"),
            "|Field|Value|Source|\n|-|-|-|\n|Key|A|1|\n|Key|B|2|".into(),
            format!("|Field|Value|\n|---|---|\n|Field A|OK|\n\n{repeated}"),
        ] {
            validate_summary_table(&draft)?;
        }
        Ok(())
    }

    #[test]
    fn draft_citation_errors_report_line_and_correction() -> Result<()> {
        for (body, line, found, example) in [
            ("# Draft\r\n\r\nSee (F12).", 3, "(F12)", Some("[F12]")),
            (
                "# Draft\r\rSee \u{FF08}Q3\u{FF09}.",
                3,
                "\u{FF08}Q3\u{FF09}",
                Some("[Q3]"),
            ),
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
            let byte_start = body.find(found).context("Missing fixture citation")?;
            let mut expected = json!({"line":line,"found":found,"byte_start":byte_start,"byte_end":byte_start+found.len()});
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
    fn finding_title_labels_require_a_reviewed_link_or_removing_the_number() -> Result<()> {
        for title in [
            "## F12 — First observation",
            "F12: First observation\n---",
            "## **F12. First observation**",
            "**F12 — First observation.**",
            "**F12**: First observation",
            "__F12:__ First observation",
            "- **F12 – First observation**",
        ] {
            let draft = format!("Café [E3].\r\n\r\n{title}");
            let scan = Citations::scan(&draft);
            assert!(scan.ids.findings.is_empty());
            let warning = scan.warnings().first().context("Missing title warning")?;
            assert!(warning.is_finding_label(), "{title}");
            assert_eq!(warning.line, 3);
            assert_eq!(&draft[warning.byte_start..warning.byte_end], "F12");
            assert!(warning.suggested.is_none() && warning.suggested_references().is_none());
            let error = Citations::parse(&draft)
                .err()
                .context("Accepted unlinked title")?;
            assert!(error.to_string().contains(FINDING_LABEL_GUIDANCE));
            // Opening a historical report never creates links from a title.
            assert!(Citations::parse_visible(&draft)?.ids.findings.is_empty());
        }
        let text = concat!(
            "## [F2] — Linked title\n\n",
            "**[F3](#original): Title**\n\n",
            "## F1 key settings\n\n",
            "Press **F1**: help. Another reference to F1.\n\n",
            "F1 — Unstyled data\n\n",
            "## E1: Code\n\n**Q3: Quarter**\n\n",
            "## `F5`: Keyboard shortcut\n\n**\\F5: literal**\n\n",
            "> **F5: sample**\n\n> ### F5: raw log\n\n",
            "```\n**F5: raw log**\n```\n",
        );
        let parsed = Citations::parse(text)?;
        assert_eq!(parsed.ids.findings, BTreeSet::from([2, 3]));
        assert!(parsed.warnings().iter().all(|w| !w.blocking));
        Ok(())
    }

    #[test]
    fn standalone_identifiers_are_review_warnings_without_a_parser_cap() -> Result<()> {
        let body = concat!(
            "Error E123 restarted the process.\r\n",
            "Press the F1 key.\r\n",
            "The Q4 maintenance is scheduled.\r\n",
            "Verification [E1]. caféQ3é.\r\n",
            "Identifiers E008, F0, Q-3, E9223372036854775808.\r\n",
        );
        let parsed = Citations::parse(body)?;
        parsed.validate_publication(false)?;
        assert_eq!(parsed.ids.evidence, BTreeSet::from([1]));
        assert!(parsed.ids.findings.is_empty());
        assert!(parsed.ids.queries.is_empty());
        assert_eq!(parsed.warnings().len(), 4);
        for (index, reference) in ["E123", "F1", "Q4", "Q3"].into_iter().enumerate() {
            let warning = &parsed.warnings()[index];
            assert!(matches!(warning.kind, CitationWarningKind::Bare));
            assert!(!warning.blocking);
            assert_eq!(warning.line, index + 1);
            assert_eq!(warning.candidate, reference);
            assert_eq!(&body[warning.byte_start..warning.byte_end], reference);
            assert_eq!(
                warning.suggested.as_deref(),
                Some(format!("[{reference}]").as_str())
            );
        }
        let large = "E1\n".repeat(72);
        assert_eq!(Citations::parse(&large)?.warnings().len(), 72);
        assert!(Citations::parse(&(large + "Reference (E1)")).is_err());
        Ok(())
    }

    #[test]
    fn compound_citations_keep_exact_spans_and_never_select_members() -> Result<()> {
        let body = concat!(
            "# Café review\r\n\r\n",
            "| Time | Reference |\r\n| --- | --- |\r\n| One | [E48290–E48293] |\r\n",
            "| Two | [F1-3] |\r\n| Three | \u{FF3B}Q5\u{3001}F7\u{FF0F}E8\u{FF3D} |\r\n",
            "\r\nBare Q5..Q8. Grouped (F4, E6). Malformed [E00]. Valid [Q3].\r\n",
            "\r\n`[E1-E5]` [F3–F7](https://example.test/) \\[E8, E9] and ‘[Q10, Q11]’.\r\n",
            "Existing identifiers are CUST-E1-E4, /var/log/E1/E2, and error:E1-E2.\r\n",
            "\r\n> Original log example [E1–E2] and (F1, F2).\r\n",
            "\r\n```text\r\n[Q4-Q8]\r\n```\r\n",
        );
        let scan = Citations::scan(body);
        assert_eq!(scan.ids.queries, BTreeSet::from([3]));
        assert!(scan.ids.evidence.is_empty());
        assert!(scan.ids.findings.is_empty());
        let warnings = scan.warnings();
        assert_eq!(warnings.len(), 6, "{}", serde_json::to_string(warnings)?);
        for (warning, (fragment, kind, blocking)) in warnings.iter().zip([
            ("[E48290–E48293]", "range", true),
            ("[F1-3]", "range", true),
            ("\u{FF3B}Q5\u{3001}F7\u{FF0F}E8\u{FF3D}", "group", true),
            ("Q5..Q8", "range", false),
            ("(F4, E6)", "group", true),
            ("[E00]", "malformed", true),
        ]) {
            assert_eq!(warning.candidate, fragment);
            assert_eq!(serde_json::to_value(warning.kind)?, kind);
            assert_eq!(warning.blocking, blocking);
            assert_eq!(&body[warning.byte_start..warning.byte_end], fragment);
            assert!(warning.suggested.is_none());
        }
        let strict = Citations::parse(body)
            .err()
            .context("Range must be fixed before publication")?;
        assert!(strict.to_string().contains("individual IDs"));
        assert_eq!(strict.downcast_ref::<InvalidCitation>().unwrap().line, 5);
        let visible = Citations::parse_visible(body.replace("[E00]", "literal").as_str())?;
        assert!(visible.warnings().is_empty());
        assert_eq!(visible.ids.queries, BTreeSet::from([3]));
        assert_eq!(
            parse_reference("E9223372036854775807"),
            Some(('E', i64::MAX))
        );
        for value in [
            "",
            "E",
            "E01",
            "F0",
            "Q+1",
            "F1-2",
            "[E3]",
            "f3",
            "Q9223372036854775808",
        ] {
            assert_eq!(parse_reference(value), None, "{value}");
        }
        Ok(())
    }

    #[test]
    fn typed_prose_lists_and_ranges_require_individual_citations() -> Result<()> {
        let body = concat!(
            "Grouped (E1/E2, 10 records), later E3/E4/E5.\n",
            "Check E6-E7 and E12 / F2, with (E8–E9, details).\n",
            "Other IDs are E10, F11 and Q12. Q1-Q4 and F1/F2 are ordinary prose.\n",
            "Paths /a/E1/E2, E2/E3.txt and CUST-E4-E5.\n",
            "Original \"E1/E2\", `E3-E4`, \\(E5/E6) and [E7/E8](https://example.invalid/).\n\n",
            "> E9/E10\n",
        );
        let scan = Citations::scan(body);
        assert!(Citations::parse(body).is_err());
        assert!(scan.ids == CitationIds::default());
        let warnings = scan.warnings();
        assert_eq!(warnings.len(), 9, "{}", serde_json::to_string(warnings)?);
        for (warning, candidate) in warnings.iter().zip([
            "E1/E2", "E3/E4/E5", "E6-E7", "E12 / F2", "E8–E9", "E10, F11", "Q12", "Q1-Q4", "F1/F2",
        ]) {
            assert_eq!(warning.candidate, candidate);
            assert_eq!(&body[warning.byte_start..warning.byte_end], candidate);
            assert_eq!(warning.blocking, warning.line < 3);
        }
        Ok(())
    }

    #[test]
    fn local_fragment_links_keep_citation_spans_and_identity() -> Result<()> {
        let body = concat!(
            "😀 [F1](#findings)\r\n",
            "| Time | Records |\r\n| --- | --- |\r\n",
            "| 12:34 | [E2](#evidence) and [Q3](#counts) |\r\n",
            "Again [E2](#other)."
        );
        let citations = Citations::parse(body)?;
        assert_eq!(citations.ids.evidence, BTreeSet::from([2]));
        assert_eq!(citations.ids.findings, BTreeSet::from([1]));
        assert_eq!(citations.ids.queries, BTreeSet::from([3]));
        assert!(citations.warnings().is_empty());
        let occurrences = citations.review_occurrences(body).collect::<Vec<_>>();
        assert_eq!(occurrences.len(), 4);
        for ((label, at), line) in occurrences.iter().zip([1, 4, 4, 5]) {
            assert_eq!(at.line, line);
            assert_eq!(&body[at.byte_start..at.byte_end], format!("[{label}]"));
        }
        let footer = json!({"version":FOOTER_VERSION,"citations":citations.ids});
        let report = format!("{body}{FOOTER_PREFIX}{footer}{FOOTER_SUFFIX}");
        let links = serde_json::to_value(view_links(&report))?;
        assert_eq!(
            links,
            json!([
                {"line":0, "start":3, "kind":"finding", "id":"1"},
                {"line":3, "start":10, "kind":"evidence", "id":"2"},
                {"line":3, "start":30, "kind":"query", "id":"3"},
                {"line":4, "start":6, "kind":"evidence", "id":"2"}
            ])
        );
        assert!(view_links(&report.replace("[Q3]", "[Q4]")).is_empty());
        for invalid in ["[E0]", "[Q+5]", "[F03]", "[E2-E9]", "[E1/Q3]"] {
            let draft = format!("Check {invalid}(#details).");
            let warnings = Citations::scan(&draft);
            assert!(Citations::parse(&draft).is_err(), "{draft}");
            assert_eq!(warnings.warnings()[0].candidate, invalid);
        }
        Ok(())
    }

    #[test]
    fn fragment_citations_exclude_other_links_and_literal_contents() -> Result<()> {
        let body = concat!(
            "[E1](https://example.invalid/#evidence) [F2](other#findings) [Q3][ref]\n",
            "![E4](#image) ![alt [E5](#nested)](image) \\[F6](#escaped)\n",
            "[See E7](#anchor) [`F8`](#anchor) [**Q9**](#anchor) [info](#E10)\n",
            "<code>[E11](#literal)</code> and `[E12](#code)`.\n\n",
            "```\n[E13](#fenced)\n```\n\n",
            "[ref]: #internal\n"
        );
        let citations = Citations::parse(body)?;
        assert!(citations.ids == CitationIds::default());
        assert!(citations.warnings().is_empty());
        Ok(())
    }

    #[test]
    fn separate_bracketed_ids_only_warn_when_connected_as_a_range() -> Result<()> {
        for range in [
            "[E1]–[E4]",
            "[E1](#a)–[E4](#b)",
            "[E1]-[E4](#b)",
            "[E1](#a)..[E4]",
        ] {
            let body = format!("Range {range}. Separate [F1], [Q2].");
            let scan = Citations::scan(&body);
            assert_eq!(scan.warnings().len(), 1);
            let warning = &scan.warnings()[0];
            assert!(matches!(warning.kind, CitationWarningKind::Range));
            assert!(warning.blocking);
            assert_eq!(&body[warning.byte_start..warning.byte_end], range);
            assert_eq!(scan.ids.evidence, BTreeSet::from([1, 4]));
            assert!(Citations::parse(&body).is_err());
            assert_eq!(
                Citations::parse_visible(&body)?.ids.evidence,
                scan.ids.evidence
            );
        }
        Ok(())
    }

    #[test]
    fn draft_and_published_citations_ignore_literal_examples() -> Result<()> {
        let body = concat!(
            "Evidence [E1] and saved search [Q3].\n\n",
            "Examples `E42`, `(Q3)`, [F10](https://example.invalid/E42), ",
            "[F11][record], ![E18](x), <https://example.invalid/Q99>, <code class=\"raw\">(Q99)</code>.\n\n",
            "Escaped \\[E8], \\(F7\\), \\Q12, and [F9\\].\n\n",
            "An error=E42 code:F0 field is shown as \"F0\", \u{300C}E14\u{300D} and CUST-E99.\n",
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

        let footer = json!({"version":FOOTER_VERSION,"citations":citations.ids});
        let published = format!("{body}{FOOTER_PREFIX}{footer}{FOOTER_SUFFIX}");
        assert_eq!(view_links(&published).len(), 2);
        Ok(())
    }

    #[test]
    fn saved_queries_require_the_publication_digest() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = State::open(&fixture.path().join("investigation.sqlite"))?;
        let id = state.save_query(
            "count",
            chrono::Utc::now(),
            42,
            true,
            &json!({"selector":{},"measurement":{"records":42}}),
        )?;
        let mut snapshot = json!({
            "version":FOOTER_VERSION, "evidence_file":"audit.evidence.json",
            "evidence":[],"queries":[saved_query_evidence(&state,id)?],
            "citations":{"evidence":[],"findings":[],"queries":[id]}
        });
        let report =
            |metadata: &Value| format!("Count [Q{id}].{FOOTER_PREFIX}{metadata}{FOOTER_SUFFIX}");
        let exported = snapshot.clone();
        assert!(report_evidence(&state, &report(&snapshot)).is_err());
        retain_query_references(&mut snapshot);
        assert_eq!(report_evidence(&state, &report(&snapshot))?, Some(exported));
        snapshot["queries"][0]["capture_sha256"] = json!("incorrect");
        assert!(report_evidence(&state, &report(&snapshot)).is_err());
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
    fn only_current_report_footers_enable_evidence_links() -> Result<()> {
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

        for version in [2, 3, FOOTER_VERSION + 1] {
            let unsupported = json!({"version":version, "citations":citations.ids, "evidence":[]});
            let previous = format!("{body}{FOOTER_PREFIX}{unsupported}{FOOTER_SUFFIX}");
            assert!(view_links(&previous).is_empty());
            assert!(evidence_metadata(&previous).is_none());
        }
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
