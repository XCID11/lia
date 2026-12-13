//! Advisory literal checks. Presence in an original cannot establish identity or causation.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::LazyLock,
};

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde_json::{Value, json};

use crate::report::{CitationIds, Citations, parse_reference, physical_line_starts};

static CANDIDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?-u)\b(?:[[:xdigit:]]{8}-(?:[[:xdigit:]]{4}-){3}[[:xdigit:]]{12}",
        r"|0[xX][[:xdigit:]]{3,16}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})\b",
        // A dotted name is a literal, not an assertion about DNS or ownership.
        r"|\b(?:[A-Za-z][A-Za-z0-9-]*\.){2,}[A-Za-z]{2,63}\b",
        r"|(?:\b[[:xdigit:]]{1,4}:[[:xdigit:]]{0,4}:|::)[[:xdigit:]:.]*",
    ))
    .unwrap()
});
// Bound matching work separately from the model preview. IP addresses
// and repeated citations can account for many lines in a single report.
const MAX_OCCURRENCES: usize = 512;
const PREVIEW: usize = 6;
// Reserve the rest of 2 KiB for counters and guidance.
const ITEM_BYTES: usize = 1536;

// Use the same token boundaries on both sides. Validate addresses but keep
// their spelling, including IPv6 compression and any leading zeroes.
fn literals(text: &str) -> impl Iterator<Item = (usize, &str)> {
    CANDIDATE.find_iter(text).filter_map(move |hit| {
        let value = hit.as_str().trim_end_matches('.');
        if value.contains(['.', ':']) {
            let before = &text[..hit.start()];
            let after = &text[hit.start() + value.len()..];
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let dotted = value.contains('.')
                && !value.contains(':')
                && value.as_bytes()[0].is_ascii_alphabetic()
                && value.len() <= 253
                && value
                    .split('.')
                    .all(|label| label.len() <= 63 && !label.ends_with('-'));
            if (!dotted && value.parse::<IpAddr>().is_err())
                || before.ends_with(word)
                || before.ends_with('.')
                || after.starts_with(word)
                || after.strip_prefix('.').is_some_and(|s| s.starts_with(word))
            {
                return None;
            }
        }
        Some((hit.start(), value))
    })
}

fn kind(value: &str) -> &'static str {
    if value.contains('.') && !value.contains(':') && value.as_bytes()[0].is_ascii_alphabetic() {
        "dotted_name"
    } else if value.starts_with("0x") {
        "hex"
    } else if value.contains('-') {
        "uuid"
    } else {
        "ip"
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Location {
    finding: Option<(i64, &'static str)>,
    line: usize,
}

#[derive(Default)]
pub(crate) struct Identifiers {
    occurrences: Vec<(String, Location)>,
    by_line: BTreeMap<Location, CitationIds>,
    omitted: usize,
    checked: BTreeSet<i64>,
    matches: BTreeMap<String, BTreeSet<i64>>,
}

impl Identifiers {
    pub(crate) fn scan(
        markdown: &str,
        citations: &Citations,
        findings: &BTreeMap<i64, Value>,
    ) -> Self {
        let mut review = Self::default();
        review.collect(markdown, None, Some(citations));
        for (&id, finding) in findings {
            for field in ["title", "body"] {
                if let Some(text) = finding[field].as_str() {
                    review.collect(text, Some((id, field)), None);
                }
            }
        }
        review
    }

    fn collect(
        &mut self,
        markdown: &str,
        finding: Option<(i64, &'static str)>,
        citations: Option<&Citations>,
    ) {
        if literals(markdown).next().is_none() {
            return;
        }
        let start = self.occurrences.len();
        let lines = physical_line_starts(markdown);
        let mut hidden = 0;
        for (event, span) in Parser::new_ext(markdown, Options::ENABLE_TABLES).into_offset_iter() {
            match event {
                Event::Start(Tag::CodeBlock(_) | Tag::BlockQuote(_) | Tag::Image { .. }) => {
                    hidden += 1
                }
                Event::End(TagEnd::CodeBlock | TagEnd::BlockQuote(_) | TagEnd::Image) => {
                    hidden -= 1
                }
                Event::Code(_) | Event::Text(_) if hidden == 0 => {
                    for (offset, literal) in literals(&markdown[span.clone()]) {
                        if self.occurrences.len() >= MAX_OCCURRENCES {
                            self.omitted += 1;
                            continue;
                        }
                        let value = literal.to_ascii_lowercase();
                        let line = lines.partition_point(|&i| i <= span.start + offset);
                        let location = Location { finding, line };
                        self.by_line.entry(location).or_default();
                        self.matches.entry(value.clone()).or_default();
                        self.occurrences.push((value, location));
                    }
                }
                _ => {}
            }
        }
        // Reuse real citation spans, including in Markdown tables. Retain
        // references only for the bounded set of lines with literals.
        if self.occurrences.len() == start {
            return;
        }
        let parsed;
        let citations = if let Some(citations) = citations {
            citations
        } else {
            parsed = Citations::scan(markdown);
            &parsed
        };
        for (label, at) in citations.review_occurrences(markdown) {
            let location = Location {
                finding,
                line: at.line,
            };
            let Some(ids) = self.by_line.get_mut(&location) else {
                continue;
            };
            match parse_reference(&label) {
                Some(('E', id)) => ids.evidence.insert(id),
                Some(('F', id)) => ids.findings.insert(id),
                _ => continue,
            };
        }
    }

    pub(crate) fn sample_bytes(&self) -> usize {
        if self.occurrences.is_empty() {
            0
        } else {
            2 * 1024 * 1024
        }
    }

    pub(crate) fn observe(&mut self, id: i64, original: &str) {
        self.checked.insert(id);
        for (_, literal) in literals(original) {
            if let Some(records) = self.matches.get_mut(&literal.to_ascii_lowercase()) {
                records.insert(id);
            }
        }
    }

    pub(crate) fn finish(
        self,
        evidence: &BTreeSet<i64>,
        finding_records: &BTreeMap<i64, Vec<i64>>,
    ) -> Option<Value> {
        let mut summary_kind = kind(&self.occurrences.first()?.0);
        let mut items = Vec::new();
        let mut unmatched = 0;
        let mut incomplete = 0;
        for (value, location) in self.occurrences {
            if kind(&value) != summary_kind {
                summary_kind = "mixed";
            }
            let mut item = json!({"value":value,"kind":kind(&value)});
            let refs = &self.by_line[&location];
            let linked;
            let (scope, records) = if let Some((id, field)) = location.finding {
                item["finding"] = json!(format!("F{id}"));
                item["field"] = json!(field);
                item["finding_line"] = json!(location.line);
                // A citation in a Finding can narrow its links, never add one.
                let direct = !refs.evidence.is_empty();
                linked = finding_records
                    .get(&id)
                    .into_iter()
                    .flatten()
                    .filter(|id| !direct || refs.evidence.contains(id))
                    .copied()
                    .collect();
                (if direct { "finding_line" } else { "finding" }, &linked)
            } else {
                item["line"] = json!(location.line);
                if !refs.evidence.is_empty() {
                    ("line", &refs.evidence)
                } else if !refs.findings.is_empty() {
                    linked = refs
                        .findings
                        .iter()
                        .filter_map(|id| finding_records.get(id))
                        .flatten()
                        .copied()
                        .collect();
                    ("line_findings", &linked)
                } else {
                    ("report", evidence)
                }
            };
            let matches = &self.matches[&value];
            let checked = records.intersection(&self.checked).count();
            item["scope"] = json!(scope);
            item["records"] = json!(records.len());
            item["checked"] = json!(checked);
            item["status"] = if let Some(id) = records.intersection(matches).next() {
                item["example"] = json!(format!("E{id}"));
                json!("present")
            } else {
                item["record_examples"] = json!(
                    records
                        .iter()
                        .take(2)
                        .map(|id| format!("E{id}"))
                        .collect::<Vec<_>>()
                );
                if let Some(id) = matches.first() {
                    item["example_elsewhere"] = json!(format!("E{id}"));
                }
                if records.is_empty() || checked < records.len() {
                    incomplete += 1;
                    json!("incomplete")
                } else {
                    unmatched += 1;
                    json!("not_found_in_cited_records")
                }
            };
            items.push(item);
        }
        items.sort_by_key(|item| {
            (
                item["status"] == "present",
                item["scope"] == "report",
                item["status"] == "incomplete",
                item["example_elsewhere"].is_null(),
            )
        });
        let reviewed = items.len();
        let mut bytes = 0;
        let items = items
            .into_iter()
            .take(PREVIEW)
            .take_while(|item| {
                // Report items may gain a draft_line during rendering.
                bytes += item.to_string().len() + if item["line"].is_number() { 24 } else { 1 };
                bytes <= ITEM_BYTES
            })
            .collect::<Vec<_>>();
        Some(json!({
            "kind":summary_kind, "reviewed":reviewed, "not_found":unmatched, "incomplete":incomplete,
            "unreviewed":self.omitted, "examples_omitted":reviewed-items.len(), "items":items,
            "guidance":"Literal presence only in complete verified originals. Check direct E citations on the line, otherwise its F links, otherwise all cited records. Findings use only their own links. Verify missing values at the source or qualify them. A match elsewhere does not verify this citation."
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_matches_are_scoped_and_exclude_examples() {
        let id = "1f402a3c-8247-412f-b5ad-f3e9eae24053";
        let draft = format!(
            "> {id}\n\n```\n{id}\n```\n\n[link](https://example.invalid/{id})\n\n`{{{id}}}`"
        );
        let mut review = Identifiers::scan(
            &draft,
            &Citations::scan(&draft),
            &BTreeMap::from([(1, json!({"body":id})), (2, json!({"title":id}))]),
        );
        review.observe(1, &id.to_ascii_uppercase());
        review.observe(2, &format!("{id}1"));
        let result = review
            .finish(
                &BTreeSet::from([1, 2, 3]),
                &BTreeMap::from([(1, vec![2]), (2, vec![3])]),
            )
            .unwrap();
        assert_eq!(result["reviewed"], 3);
        assert_eq!(result["not_found"], 1);
        assert_eq!(result["incomplete"], 1);
        assert_eq!(result["items"][0]["finding"], "F1");
        assert_eq!(result["items"][1]["status"], "incomplete");
        assert_eq!(result["items"][2]["example"], "E1");
        assert_eq!(result["items"][2]["line"], 9);
    }

    #[test]
    fn a_match_on_another_line_cannot_clear_a_cited_row() {
        let draft = concat!(
            "| Value | Source |\r\n| --- | --- |\r\n",
            "| `0xA3BE` | [E1](#row) [F2] [E1] `[E2]` |\r\n",
            "| 192.0.2.7 | [E1] [E2](https://example.invalid) |\r\n",
            "| 2001:DB8::4 | [E1] [E2] |\r\n",
            "Uncited 0xa3be.\n",
        );
        let mut review = Identifiers::scan(draft, &Citations::scan(draft), &BTreeMap::new());
        review.observe(1, "0xa3be1 192.0.2.70");
        review.observe(2, "0Xa3be 192.0.2.7:80 [2001:db8::4]:443");
        let result = review
            .finish(&BTreeSet::from([1, 2]), &BTreeMap::from([(2, vec![2])]))
            .unwrap();
        assert_eq!(result["kind"], "mixed");
        assert_eq!(result["reviewed"], 4);
        assert_eq!(result["not_found"], 2);
        let items = &result["items"];
        for (i, kind) in ["hex", "ip"].into_iter().enumerate() {
            assert_eq!(items[i]["kind"], kind);
            assert_eq!(items[i]["line"], i + 3);
            assert_eq!(items[i]["scope"], "line");
            assert_eq!(items[i]["checked"], 1);
            assert_eq!(items[i]["status"], "not_found_in_cited_records");
            assert_eq!(items[i]["record_examples"], json!(["E1"]));
            assert_eq!(items[i]["example_elsewhere"], "E2");
        }
        assert_eq!(items[2]["records"], 2);
        assert_eq!(items[2]["example"], "E2");
        assert_eq!(items[3]["scope"], "report");
        assert_eq!(items[3]["example"], "E2");
    }

    #[test]
    fn finding_citations_can_only_narrow_their_own_links() {
        let draft = "192.0.2.7 [F1]\nElsewhere [E3].";
        let findings = BTreeMap::from([(
            1,
            json!({
                "title": "0xabc", "body": "0xABC [E1]\n192.0.2.7 [E3]\n0xABCD [E4]"
            }),
        )]);
        let mut review = Identifiers::scan(draft, &Citations::scan(draft), &findings);
        review.observe(1, "other");
        review.observe(2, "0xabc");
        review.observe(3, "192.0.2.7");
        let result = review
            .finish(
                &BTreeSet::from([1, 2, 3, 4]),
                &BTreeMap::from([(1, vec![1, 2, 4])]),
            )
            .unwrap();
        assert_eq!(result["not_found"], 1);
        assert_eq!(result["incomplete"], 3);
        let items = &result["items"];
        assert_eq!(items[0]["finding"], "F1");
        assert_eq!(items[0]["finding_line"], 1);
        assert_eq!(items[0]["record_examples"], json!(["E1"]));
        assert_eq!(items[0]["example_elsewhere"], "E2");
        assert_eq!(items[1]["scope"], "line_findings");
        assert_eq!(items[1]["records"], 3);
        assert_eq!(items[1]["checked"], 2);
        assert_eq!(items[1]["example_elsewhere"], "E3");
        assert_eq!(items[2]["records"], 0);
        assert_eq!(items[3]["record_examples"], json!(["E4"]));
        assert_eq!(items[4]["field"], "title");
        assert_eq!(items[4]["example"], "E2");
    }

    #[test]
    fn dotted_names_must_match_the_cited_record_not_a_suffix_or_a_neighbor() {
        let draft =
            "| Node | Ref |\n|---|---|\n| web-2.region.test | [E1] |\n| web-2.region.test | [E2] |";
        let mut review = Identifiers::scan(draft, &Citations::scan(draft), &BTreeMap::new());
        review.observe(1, "more.web-2.region.test");
        review.observe(2, "WEB-2.REGION.TEST.");
        let result = review
            .finish(&BTreeSet::from([1, 2]), &BTreeMap::new())
            .unwrap();
        assert_eq!(result["kind"], "dotted_name");
        assert_eq!(result["reviewed"], 2);
        assert_eq!(result["not_found"], 1);
        assert_eq!(result["items"][0]["line"], 3);
        assert_eq!(result["items"][0]["example_elsewhere"], "E2");
    }

    #[test]
    fn conservative_tokens_exclude_malformed_addresses_and_examples() {
        let draft = concat!(
            "0x12 a0x123 0xabcg 0x12345678901234567 0xabc_xyz\n",
            "999.1.2.3 1.2.3.4.5 v1.2.3.4 192.0.2.4.example 012.1.2.3\n",
            "12:03:11 2025-01-01T10:02:03Z 01:23:45:67:89:ab text::abcd ::word\n",
            "> 192.0.2.1\n\n~~~\n0x1234\n~~~\n\n![::1](https://192.0.2.1)"
        );
        let review = Identifiers::scan(draft, &Citations::scan(draft), &BTreeMap::new());
        assert_eq!(review.sample_bytes(), 0);
        let ips = literals("::1 ::ffff:192.0.2.1 198.51.100.7. 2001:db8:1:2:3:4:5:6.")
            .map(|(_, text)| text)
            .collect::<Vec<_>>();
        assert_eq!(
            ips,
            [
                "::1",
                "::ffff:192.0.2.1",
                "198.51.100.7",
                "2001:db8:1:2:3:4:5:6"
            ]
        );
    }

    #[test]
    fn repeated_matches_do_not_hide_a_late_wrong_citation() {
        let draft = format!("{}0x123 [E2]", "0x123 [E1]\n".repeat(64));
        let mut review = Identifiers::scan(&draft, &Citations::scan(&draft), &BTreeMap::new());
        review.observe(1, "0x123");
        review.observe(2, "0x1234");
        let result = review
            .finish(&BTreeSet::from([1, 2]), &BTreeMap::new())
            .unwrap();
        assert_eq!(result["reviewed"], 65);
        assert_eq!(result["unreviewed"], 0);
        assert_eq!(result["not_found"], 1);
        assert_eq!(result["items"][0]["line"], 65);
        assert_eq!(result["items"][0]["example_elsewhere"], "E1");
    }

    #[test]
    fn scanning_is_bounded_and_optional() {
        let empty = Identifiers::scan("No literals.", &Citations::default(), &BTreeMap::new());
        assert_eq!(empty.sample_bytes(), 0);
        let review = Identifiers::scan(
            &"1f402a3c-8247-412f-b5ad-f3e9eae24053 ".repeat(MAX_OCCURRENCES + 3),
            &Citations::default(),
            &BTreeMap::new(),
        );
        let result = review.finish(&BTreeSet::new(), &BTreeMap::new()).unwrap();
        assert_eq!(result["unreviewed"], 3);
        assert_eq!(result["examples_omitted"], MAX_OCCURRENCES - PREVIEW);
        assert!(result.to_string().len() < 2048);
    }

    #[test]
    fn scoped_misses_are_prioritized_and_fit_even_with_long_ids() {
        let ip = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        let (a, b, c) = (i64::MAX, i64::MAX - 1, i64::MAX - 2);
        let draft = format!("{}\n[E{c}] [F{a}]", "0xabc ".repeat(PREVIEW));
        let body = format!("{ip} [E{a}] [E{b}]\n").repeat(PREVIEW);
        let findings = BTreeMap::from([(a, json!({"body":body}))]);
        let mut review = Identifiers::scan(&draft, &Citations::scan(&draft), &findings);
        review.observe(a, "other");
        review.observe(b, "other");
        review.observe(c, ip);
        let result = review
            .finish(
                &BTreeSet::from([a, b, c]),
                &BTreeMap::from([(a, vec![a, b])]),
            )
            .unwrap();
        assert_eq!(result["not_found"], PREVIEW * 2);
        assert_eq!(result["items"][0]["scope"], "finding_line");
        assert!(result["examples_omitted"].as_u64().unwrap() > PREVIEW as u64);
        assert!(result.to_string().len() < 2048);
    }
}
