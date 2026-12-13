//! Advisory literal checks. Presence in an original cannot establish identity or causation.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde_json::{Value, json};

use crate::report::physical_line_starts;

static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)\b[[:xdigit:]]{8}-(?:[[:xdigit:]]{4}-){3}[[:xdigit:]]{12}\b").unwrap()
});
const MAX_OCCURRENCES: usize = 32;
const PREVIEW: usize = 6;

#[derive(Default)]
pub(crate) struct Identifiers {
    occurrences: Vec<(String, Option<i64>, usize)>,
    omitted: usize,
    checked: BTreeSet<i64>,
    matches: BTreeMap<String, BTreeSet<i64>>,
}

impl Identifiers {
    pub(crate) fn scan(markdown: &str, findings: &BTreeMap<i64, Value>) -> Self {
        let mut review = Self::default();
        review.collect(markdown, None);
        for (&id, finding) in findings {
            for field in ["title", "body"] {
                if let Some(text) = finding[field].as_str() {
                    review.collect(text, Some(id));
                }
            }
        }
        review
    }

    fn collect(&mut self, markdown: &str, finding: Option<i64>) {
        if !UUID.is_match(markdown) {
            return;
        }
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
                    for hit in UUID.find_iter(&markdown[span.clone()]) {
                        if self.occurrences.len() >= MAX_OCCURRENCES {
                            self.omitted += 1;
                            continue;
                        }
                        let value = hit.as_str().to_ascii_lowercase();
                        let line = lines.partition_point(|&i| i <= span.start + hit.start());
                        self.matches.entry(value.clone()).or_default();
                        self.occurrences.push((value, finding, line));
                    }
                }
                _ => {}
            }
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
        for hit in UUID.find_iter(original) {
            if let Some(records) = self.matches.get_mut(&hit.as_str().to_ascii_lowercase()) {
                records.insert(id);
            }
        }
    }

    pub(crate) fn finish(
        self,
        evidence: &BTreeSet<i64>,
        finding_records: &BTreeMap<i64, Vec<i64>>,
    ) -> Option<Value> {
        if self.occurrences.is_empty() {
            return None;
        }
        let mut items = Vec::new();
        let mut unmatched = 0;
        let mut incomplete = 0;
        for (value, finding, line) in self.occurrences {
            let mut item = json!({"value":value});
            let (total, checked, matched) = if let Some(id) = finding {
                item["finding"] = json!(format!("F{id}"));
                let records = finding_records
                    .get(&id)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                (
                    records.len(),
                    records
                        .iter()
                        .filter(|id| self.checked.contains(id))
                        .count(),
                    records.iter().find(|id| self.matches[&value].contains(id)),
                )
            } else {
                item["line"] = json!(line);
                (
                    evidence.len(),
                    self.checked.len(),
                    self.matches[&value].first(),
                )
            };
            item["records"] = json!(total);
            item["checked"] = json!(checked);
            item["status"] = if let Some(id) = matched {
                item["example"] = json!(format!("E{id}"));
                json!("present")
            } else if total == 0 || checked < total {
                incomplete += 1;
                json!("incomplete")
            } else {
                unmatched += 1;
                json!("not_found_in_cited_records")
            };
            items.push(item);
        }
        items.sort_by_key(|item| item["status"] == "present");
        let reviewed = items.len();
        items.truncate(PREVIEW);
        Some(json!({
            "kind":"uuid", "reviewed":reviewed, "not_found":unmatched, "incomplete":incomplete,
            "unreviewed":self.omitted, "examples_omitted":reviewed-items.len(), "items":items,
            "guidance":"Literal presence only. Report scope covers cited records, Finding scope only its linked records. Only complete verified originals are searched. Check missing values against the source or qualify their origin. This is not a search of all logs."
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
    fn scanning_is_bounded_and_optional() {
        let empty = Identifiers::scan("No literals.", &BTreeMap::new());
        assert_eq!(empty.sample_bytes(), 0);
        let review = Identifiers::scan(
            &"1f402a3c-8247-412f-b5ad-f3e9eae24053 ".repeat(80),
            &BTreeMap::new(),
        );
        let result = review.finish(&BTreeSet::new(), &BTreeMap::new()).unwrap();
        assert_eq!(result["unreviewed"], 80 - MAX_OCCURRENCES);
        assert_eq!(result["examples_omitted"], MAX_OCCURRENCES - PREVIEW);
        assert!(result.to_string().len() < 2048);
    }
}
