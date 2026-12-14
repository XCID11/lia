use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag};
use serde::de::IgnoredAny;
use serde_json::{Value, json};

// Syntax metadata for the Pi format reminder. Keep the operator requirement
// outside the report. Never send tag text or JSON values as instructions.
pub(super) fn fences(markdown: &str) -> Value {
    let mut entries = Vec::new();
    let mut omitted = false;
    for (event, span) in Parser::new(markdown).into_offset_iter() {
        let Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(tag))) = event else {
            continue;
        };
        if entries.len() >= 16 {
            omitted = true;
            break;
        }
        let block = &markdown[span];
        let marker = block.chars().next().unwrap_or_default();
        let width = block.chars().take_while(|c| *c == marker).count();
        let mut body_sha256 = None;
        let valid = block.split_once('\n').is_some_and(|(_, text)| {
            text.trim_end()
                .rsplit_once('\n')
                .is_some_and(|(body, close)| {
                    body_sha256 = Some(crate::report_review::draft_sha256(body.trim()));
                    let close = close.trim();
                    close.len() >= width
                        && close.chars().all(|c| c == marker)
                        && serde_json::from_str::<IgnoredAny>(body).is_ok()
                })
        });
        entries.push(json!({
            "tag_sha256": crate::report_review::draft_sha256(tag.trim()),
            "body_sha256": body_sha256, "valid_json": valid
        }));
    }
    json!({"items":entries,"omitted":omitted})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_json_syntax_without_disclosing_tags_or_payloads() {
        let blocks = fences(concat!(
            "```internal-09\r\n{\"private\": 12345678901234567890}\r\n```\r\n",
            "~~~other\n[true,]\n~~~\n",
            "```another\n{} {}\n```\n",
            "```unclosed\n{}\n"
        ));
        let items = blocks["items"].as_array().unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0]["valid_json"], true);
        assert_eq!(
            items[0]["body_sha256"],
            crate::report_review::draft_sha256(r#"{"private": 12345678901234567890}"#)
        );
        assert!(items[1..].iter().all(|item| item["valid_json"] == false));
        assert!(!blocks.to_string().contains("private"));
        assert!(!blocks.to_string().contains("internal"));
        assert_eq!(blocks["omitted"], false);
        assert_eq!(fences(&"~~~tag\n{}\n~~~\n".repeat(20))["omitted"], true);
    }
}
