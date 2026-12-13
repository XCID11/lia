use std::{borrow::Cow, collections::BTreeSet};

use pulldown_cmark::{Event, HeadingLevel, Parser, Tag, TagEnd};

const H2: &str = "## ";

fn template_headings() -> impl Iterator<Item = &'static str> {
    crate::skills::REPORTING_SKILL
        .lines()
        .skip_while(|line| *line != "```markdown")
        .skip(1)
        .take_while(|line| *line != "```")
        .filter_map(|line| line.strip_prefix(H2))
}

fn numbered(heading: &str) -> Option<(&str, &str)> {
    let (digit, title) = heading.split_once(". ")?;
    (digit.len() == 1 && digit.as_bytes()[0].is_ascii_digit()).then_some((digit, title))
}

/// Only correct duplicate numbering in the complete bundled outline. Defer
/// every edit until all top-level H2 titles (including the appendix) match.
pub(super) fn correct_numbering(markdown: &mut Cow<'_, str>) -> usize {
    if !markdown.contains(H2) {
        return 0;
    }
    let mut template = template_headings();
    let mut nested = 0;
    let mut seen = BTreeSet::new();
    let mut repeated = false;
    let mut edits = Vec::new();
    for (event, span) in Parser::new(markdown).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_)) => nested += 1,
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_)) => nested -= 1,
            Event::Start(Tag::Heading {
                level: HeadingLevel::H2,
                ..
            }) if nested == 0 => {
                let raw = markdown[span.clone()].trim_end_matches(['\r', '\n']);
                let (Some(actual), Some(expected)) = (raw.strip_prefix(H2), template.next()) else {
                    return 0;
                };
                match (numbered(actual), numbered(expected)) {
                    (Some((digit, title)), Some((wanted, name))) if title == name => {
                        repeated |= !seen.insert(digit);
                        if digit != wanted {
                            edits.push((span.start + H2.len(), wanted));
                        }
                    }
                    _ if actual == expected => {}
                    _ => return 0,
                }
            }
            _ => {}
        }
    }
    if !repeated || template.next().is_some() {
        return 0;
    }
    // Each replacement is one ASCII byte, so the citation map remains valid.
    for &(start, digit) in &edits {
        markdown.to_mut().replace_range(start..start + 1, digit);
    }
    edits.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        report_measurement::{ReportPosition, render_case},
        state::State,
    };
    use anyhow::Result;
    use serde_json::json;

    fn outline() -> String {
        let headings: Vec<_> = template_headings()
            .map(|name| format!("{H2}{name}"))
            .collect();
        assert_eq!(headings.len(), 10);
        headings.join("\n\n")
    }

    #[test]
    fn one_duplicate_changes_only_the_heading_digit() {
        let correct = format!(
            "{}\n\nSee `## 4. Root Cause and Attack Analysis`.\n",
            outline()
        );
        let draft = correct.replace("## 5.", "## 4.");
        let mut rendered = Cow::Borrowed(draft.as_str());
        assert_eq!(correct_numbering(&mut rendered), 1);
        assert_eq!(rendered, correct);
        assert_eq!(rendered.len(), draft.len());
    }

    #[test]
    fn rendering_preserves_draft_offsets_after_inserts_and_ignores_examples() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state = State::open(&dir.path().join("case.sqlite"))?;
        let conn = duckdb::Connection::open_in_memory()?;
        state.save_query(
            "count",
            chrono::Utc::now(),
            5,
            true,
            &json!({"selector":{},"measurement":{"records":5}}),
        )?;
        let examples =
            "```markdown\n## 3. Findings and Analysis\n```\n\n> ## 3. Findings and Analysis";
        let correct = format!(
            "# Report — summary\n\n{examples}\n\n{{{{lia:count Q1}}}}\n\n{}\n\nText [E1].",
            outline()
        )
        .replace('\n', "\r\n");
        let draft = correct.replace("## 4.", "## 3.").replace("## 5.", "## 4.");
        let rendered = render_case(&conn, &state, &draft)?;
        let expected = render_case(&conn, &state, &correct)?;
        assert_eq!(rendered.section_numbers_corrected, 2);
        assert_eq!(expected.section_numbers_corrected, 0);
        assert_eq!(rendered.markdown, expected.markdown);
        let offset = rendered.markdown.find("[E1]").unwrap();
        let Some(ReportPosition::Draft {
            byte_start,
            byte_end,
            ..
        }) = rendered.position(offset..offset + 4)
        else {
            panic!("lost the draft citation");
        };
        assert_eq!(&draft[byte_start..byte_end], "[E1]");
        assert!(draft.contains("## 4. Root Cause"));
        Ok(())
    }

    #[test]
    fn incomplete_or_custom_outlines_keep_every_digit() {
        let valid = outline();
        let duplicate = valid.replace("## 5.", "## 4.");
        let mut reordered: Vec<_> = duplicate.split("\n\n").collect();
        reordered.swap(7, 8);
        for draft in [
            valid.clone(),
            duplicate.replace("## Appendix", ""),
            duplicate.replace("## Appendix", "## Custom appendix"),
            duplicate.replace("## 8.", "## 08."),
            duplicate.replace("## 8.", "## Eight."),
            duplicate.replace("## 8.", "## 8. Extra words"),
            reordered.join("\n\n"),
            format!("{duplicate}\n\n## More"),
            format!("```\n{duplicate}\n```"),
            format!("> {}", duplicate.replace('\n', "\n> ")),
            valid.replace("## 1.", "## 0."),
        ] {
            let mut rendered = Cow::Borrowed(draft.as_str());
            assert_eq!(correct_numbering(&mut rendered), 0, "{draft}");
            assert!(matches!(rendered, Cow::Borrowed(_)));
        }
    }
}
