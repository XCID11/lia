use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::LazyLock,
};

use anyhow::{Context, Result, bail, ensure};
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
const QUERY_REFERENCES: &str = "query_references";

static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([EFQ])([+-]?[0-9]+)\]").unwrap());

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
pub(crate) struct CitationLine {
    pub(crate) line: usize,
    pub(crate) text: String,
}

struct Marker {
    kind: Kind,
    id: i64,
    start: usize,
}

#[derive(Default)]
pub(crate) struct Citations {
    pub(crate) ids: CitationIds,
    markers: Vec<Marker>,
}

impl Citations {
    pub(crate) fn parse(markdown: &str) -> Result<Self> {
        Self::parse_body(markdown, true)
    }

    fn parse_body(markdown: &str, include_queries: bool) -> Result<Self> {
        let mut result = Self::default();
        let mut text: Option<Range<usize>> = None;
        let mut hidden = 0;
        for (event, range) in Parser::new(markdown).into_offset_iter() {
            let visible = hidden == 0 && matches!(event, Event::Text(_));
            if visible
                && let Some(previous) = &mut text
                && previous.end == range.start
            {
                previous.end = range.end;
                continue;
            }
            if let Some(previous) = text.take() {
                result.scan_text(markdown, previous, include_queries)?;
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
                _ => {}
            }
        }
        if let Some(range) = text {
            result.scan_text(markdown, range, include_queries)?;
        }
        Ok(result)
    }

    fn scan_text(
        &mut self,
        markdown: &str,
        range: Range<usize>,
        include_queries: bool,
    ) -> Result<()> {
        for candidate in MARKER.captures_iter(&markdown[range.clone()]) {
            if !include_queries && &candidate[1] == "Q" {
                continue;
            }
            let matched = candidate.get(0).unwrap();
            let start = range.start + matched.start();
            if markdown.as_bytes()[..start]
                .iter()
                .rev()
                .take_while(|&&byte| byte == b'\\')
                .count()
                % 2
                == 1
            {
                continue;
            }
            let number = &candidate[2];
            let id = number.parse::<i64>().ok().filter(|&id| {
                id > 0 && number.as_bytes()[0].is_ascii_digit() && !number.starts_with('0')
            });
            let Some(id) = id else {
                bail!(
                    "Invalid report citation {}. Use [E42], [F12] or [Q3] with a positive integer and no leading zeros.",
                    matched.as_str().chars().take(32).collect::<String>()
                );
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
        Ok(())
    }

    pub(crate) fn validate_selection(
        &self,
        findings: &BTreeSet<i64>,
        direct_evidence: &BTreeSet<i64>,
        no_findings: bool,
    ) -> Result<()> {
        ensure!(
            findings.iter().chain(direct_evidence).all(|&id| id > 0),
            "Report IDs must be positive integers"
        );
        ensure!(
            !no_findings || findings.is_empty(),
            "no_findings cannot be combined with Finding citations"
        );
        ensure!(
            no_findings
                || !findings.is_empty()
                || !direct_evidence.is_empty()
                || !self.ids.queries.is_empty(),
            "Provide Finding, record or saved query citations, or set no_findings for an explicit no-finding report."
        );
        if let Some(id) = self.ids.findings.difference(findings).next() {
            bail!("Report cites [F{id}], which is missing from finding_ids");
        }
        if let Some(id) = findings.difference(&self.ids.findings).next() {
            bail!(
                "Finding {id} is listed in finding_ids but [F{id}] is missing from the report body"
            );
        }
        if let Some(id) = direct_evidence.difference(&self.ids.evidence).next() {
            bail!(
                "Record {id} is listed as direct evidence but [E{id}] is missing from the report body"
            );
        }
        Ok(())
    }

    pub(crate) fn validate_evidence(&self, allowed: &BTreeSet<i64>) -> Result<()> {
        if let Some(id) = self.ids.evidence.difference(allowed).next() {
            bail!(
                "Report cites [E{id}], which is neither direct evidence nor linked to a cited Finding"
            );
        }
        Ok(())
    }

    pub(crate) fn review_lines(&self, markdown: &str) -> BTreeMap<String, Vec<CitationLine>> {
        let mut lines = BTreeMap::<_, Vec<CitationLine>>::new();
        let mut line = 1;
        let mut previous = 0;
        for marker in &self.markers {
            line += markdown.as_bytes()[previous..marker.start]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count();
            previous = marker.start;
            let entry = lines
                .entry(format!("{}{}", marker.kind.prefix(), marker.id))
                .or_default();
            if entry.len() >= 2 || entry.last().is_some_and(|quote| quote.line == line) {
                continue;
            }
            let line_start = markdown[..marker.start]
                .rfind('\n')
                .map_or(0, |position| position + 1);
            let line_end = markdown[marker.start..]
                .find('\n')
                .map_or(markdown.len(), |length| marker.start + length);
            let mut start = line_start.max(marker.start.saturating_sub(192));
            let mut end = line_end.min(marker.start.saturating_add(80));
            while !markdown.is_char_boundary(start) {
                start += 1;
            }
            while !markdown.is_char_boundary(end) {
                end -= 1;
            }
            entry.push(CitationLine {
                line,
                text: markdown[start..end].trim().to_owned(),
            });
        }
        lines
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
    let Ok(citations) = Citations::parse_body(body, footer.version >= 3) else {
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
    fn reconciles_findings_and_direct_or_linked_records() -> Result<()> {
        let citations = Citations::parse("[F12] covers [E108] and [E42]")?;
        assert!(
            citations
                .validate_selection(&BTreeSet::from([12]), &BTreeSet::from([42]), false)
                .is_ok()
        );
        assert!(
            citations
                .validate_evidence(&BTreeSet::from([42, 108, 133]))
                .is_ok()
        );
        assert!(citations.validate_evidence(&BTreeSet::from([42])).is_err());
        assert!(
            citations
                .validate_selection(&BTreeSet::new(), &BTreeSet::from([42]), false)
                .is_err()
        );
        assert!(
            citations
                .validate_selection(&BTreeSet::from([12]), &BTreeSet::from([13]), false)
                .is_err()
        );
        assert!(
            citations
                .validate_selection(&BTreeSet::from([12]), &BTreeSet::from([42]), true)
                .is_err()
        );
        let empty = Citations::parse("We did not find an event in the covered time range.")?;
        assert!(
            empty
                .validate_selection(&BTreeSet::new(), &BTreeSet::new(), true)
                .is_ok()
        );
        assert!(
            empty
                .validate_selection(&BTreeSet::new(), &BTreeSet::new(), false)
                .is_err()
        );
        assert!(
            Citations::parse("[E1]")?
                .validate_selection(&BTreeSet::new(), &BTreeSet::from([1]), true)
                .is_ok()
        );
        for bad in ["[E0]", "[E01]", "[F-12]", "[F+1]", "[E9223372036854775808]"] {
            assert!(Citations::parse(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
