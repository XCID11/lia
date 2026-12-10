use std::{collections::BTreeSet, ops::Range, sync::LazyLock};

use anyhow::{Result, bail, ensure};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use regex::Regex;
use serde::{Deserialize, Serialize};

pub(crate) const FOOTER_PREFIX: &str = "\n\n## LIA case and evidence references\n\n```json\n";
pub(crate) const FOOTER_SUFFIX: &str = "\n```\n";
pub(crate) const FOOTER_VERSION: u8 = 2;

static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([EF])([+-]?[0-9]+)\]").unwrap());

#[derive(Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CitationIds {
    pub(crate) evidence: BTreeSet<i64>,
    pub(crate) findings: BTreeSet<i64>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Evidence,
    Finding,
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
                result.scan_text(markdown, previous)?;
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
            result.scan_text(markdown, range)?;
        }
        Ok(result)
    }

    fn scan_text(&mut self, markdown: &str, range: Range<usize>) -> Result<()> {
        for candidate in MARKER.captures_iter(&markdown[range.clone()]) {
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
                    "Invalid report citation {}. Use [E42] or [F12] with a positive integer and no leading zeros.",
                    matched.as_str().chars().take(32).collect::<String>()
                );
            };
            let kind = if &candidate[1] == "E" {
                self.ids.evidence.insert(id);
                Kind::Evidence
            } else {
                self.ids.findings.insert(id);
                Kind::Finding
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
            no_findings || !findings.is_empty() || !direct_evidence.is_empty(),
            "Provide Finding or evidence citations, or set no_findings when the report has no findings or cited records."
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
}

#[derive(Deserialize)]
struct Footer {
    version: u8,
    citations: CitationIds,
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
    let Ok(citations) = Citations::parse(body) else {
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
