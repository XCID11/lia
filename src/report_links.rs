//! Advisory cross-checks for lines that cite one Finding alongside its support.
use std::collections::{BTreeMap, BTreeSet};

use pulldown_cmark::{Event, Parser, Tag};
use serde_json::{Value, json};

use crate::report::{Citations, parse_reference};

type Links = BTreeSet<(char, i64)>;
const PREVIEW: usize = 4;

fn links(node: &Value) -> Links {
    let mut links = Links::new();
    for (kind, key) in [('E', "evidence"), ('Q', "query_ids")] {
        if let Some(ids) = node[key].as_array() {
            links.extend(ids.iter().filter_map(Value::as_i64).map(|id| (kind, id)));
        }
    }
    links
}

fn examples(links: &Links) -> Vec<String> {
    links
        .iter()
        .take(3)
        .map(|(kind, id)| format!("{kind}{id}"))
        .collect()
}

pub(crate) fn review(
    markdown: &str,
    citations: &Citations,
    findings: &BTreeMap<i64, Value>,
) -> Option<Value> {
    if findings.is_empty()
        || (citations.ids.evidence.is_empty() && citations.ids.queries.is_empty())
    {
        return None;
    }
    let saved: BTreeMap<_, _> = findings
        .iter()
        .map(|(&id, node)| (id, links(node)))
        .collect();
    // The citation scanner excludes code and escaped text, but intentionally
    // retains citations in quoted material for evidence verification.
    let mut quotes = Parser::new(markdown)
        .into_offset_iter()
        .filter_map(|(event, span)| {
            matches!(event, Event::Start(Tag::BlockQuote(_))).then_some(span)
        })
        .peekable();
    let mut refs = citations.review_occurrences(markdown).peekable();
    let mut items = Vec::new();
    let mut total = 0;
    while let Some(line) = refs.peek().map(|(_, at)| at.line) {
        let mut cited = Links::new();
        let mut labels = BTreeSet::new();
        while let Some((label, at)) = refs.next_if(|(_, at)| at.line == line) {
            while quotes.next_if(|span| span.end <= at.byte_start).is_some() {}
            if quotes
                .peek()
                .is_some_and(|span| span.contains(&at.byte_start))
            {
                continue;
            }
            match parse_reference(&label) {
                Some(('F', id)) => {
                    labels.insert(id);
                }
                Some(link) => {
                    cited.insert(link);
                }
                None => {}
            }
        }
        // Mixed Findings and partial overlaps are ambiguous. A query can
        // also supplement a record-only Finding without sharing a typed ID.
        if labels.len() != 1 || cited.is_empty() {
            continue;
        }
        let id = labels.first()?;
        let Some(linked) = saved.get(id) else {
            continue;
        };
        if !linked.is_disjoint(&cited)
            || !['E', 'Q'].iter().any(|&kind| {
                linked.iter().any(|x| x.0 == kind) && cited.iter().any(|x| x.0 == kind)
            })
        {
            continue;
        }
        total += 1;
        if items.len() == PREVIEW {
            continue;
        }
        let mut item = json!({
            "line":line, "finding":format!("F{id}"),
            "cited_total":cited.len(), "cited_examples":examples(&cited),
            "linked_total":linked.len(), "linked_examples":examples(linked)
        });
        let mut candidates = saved.iter().filter(|(_, links)| cited.is_subset(links));
        if let Some((other, _)) = candidates.next()
            && candidates.next().is_none()
        {
            item["other_finding_linking_all"] = json!(format!("F{other}"));
        }
        items.push(item);
    }
    (total > 0).then(|| json!({
        "advisory":true, "total":total, "omitted":total-items.len(), "items":items,
        "guidance":"No cited record or query on these lines is linked to the named Finding. Compare the claim with the saved Finding before changing any citation. Shared links alone do not prove the claim."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_misplaced_finding_labels_without_switching_them() {
        let body = concat!(
            "**[F1]** Queue delays [E8] [E9] [E9].\r\n",
            "Other evidence [F1] [E3].\r\n",
            "| Stage | Evidence |\r\n|---|---|\r\n",
            "| Received [F2](#detail) | [E3] [Q3] |\r\n",
            "Retries [Q8] [F2] [F2].\r\n",
            "Count [Q3] [F2]."
        );
        let findings = BTreeMap::from([
            (1, json!({"evidence":[3],"query_ids":[3]})),
            (2, json!({"evidence":[8,9],"query_ids":[1]})),
            (3, json!({"evidence":[10],"query_ids":[3,8]})),
        ]);
        let report = review(body, &Citations::scan(body), &findings).unwrap();
        assert_eq!(report["total"], 4);
        let rows = &report["items"];
        assert_eq!(rows[0]["line"], 1);
        assert_eq!(rows[0]["finding"], "F1");
        assert_eq!(rows[0]["cited_examples"], json!(["E8", "E9"]));
        assert_eq!(rows[0]["linked_examples"], json!(["E3", "Q3"]));
        assert_eq!(rows[0]["other_finding_linking_all"], "F2");
        assert_eq!(rows[1]["line"], 5);
        assert_eq!(rows[1]["other_finding_linking_all"], "F1");
        assert_eq!(rows[2]["other_finding_linking_all"], "F3");
        assert!(rows[3].get("other_finding_linking_all").is_none());
    }

    #[test]
    fn skips_ambiguous_independent_and_literal_references() {
        let body = concat!(
            "Several [F1] [F2] records [E8] [E9].\n",
            "Additional records [F1] [E8] [Q1] [E3].\n",
            "Query supplement [F1] [Q4].\n",
            "Unknown Finding [F4] [E8].\n",
            "Separate [F1].\n[E8]\n",
            "Code [F1] `[E9]` and escaped \\[E8].\n",
            "\n> Quoted [F1] [E8]\ncontinuation [F1] [E9]\n\n",
            "~~~\n[F1] [E8]\n~~~"
        );
        let findings = BTreeMap::from([(1, json!({"evidence":[3]})), (2, json!(null))]);
        assert!(review(body, &Citations::scan(body), &findings).is_none());
    }

    #[test]
    fn counts_all_mismatches_but_bounds_examples_and_output_bytes() {
        let end = i64::MAX;
        let other = end - 1;
        let body = format!("[F{end}] [E{end}] [Q{end}] [E{other}] [Q{other}]\n").repeat(77);
        let findings = BTreeMap::from([
            (end, json!({"evidence":[end-2,end-3,end-4,end-5]})),
            (
                other,
                json!({"evidence":[end,other],"query_ids":[end,other]}),
            ),
        ]);
        let mut result = review(&body, &Citations::scan(&body), &findings).unwrap();
        assert_eq!(result["total"], 77);
        assert_eq!(result["omitted"], 77 - PREVIEW);
        for row in result["items"].as_array_mut().unwrap() {
            row["draft_line"] = json!(1_000_000);
            assert_eq!(row["cited_total"], 4);
            assert_eq!(row["linked_total"], 4);
            assert_eq!(row["cited_examples"].as_array().unwrap().len(), 3);
        }
        assert!(result.to_string().len() < 2048);
    }
}
