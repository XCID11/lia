//! Optional Common and Combined access log layout, expressed as an ordinary
//! regex parser so a preview, a later read and a refreshed index agree.
use crate::ingest::{ParserDefinition, ParserRule};
use chrono::DateTime;
use regex::Regex;
use std::sync::LazyLock;

const CLOCK: &str = "%d/%b/%Y:%H:%M:%S %z";
const RECORD: &str = concat!(
    r#"(?P<client>[^"\s]+) (?P<ident>[^"\s]+) (?P<user>[^"\s]+) "#,
    r"\[(?P<timestamp>[0-9]{1,2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})\] ",
    r#""(?:-|(?P<method>[^"\s]+) (?P<target>[^"\s]+) (?P<protocol>HTTP/[0-9]+(?:\.[0-9]+)?))" "#,
    r"(?P<status>[0-9]{3}|-) (?P<bytes>[0-9]+|-)",
    r#"(?: "(?P<referer>(?:[^"\\\r\n]|\\.)*)" "(?P<user_agent>(?:[^"\\\r\n]|\\.)*)")?"#,
);

pub(crate) static LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\A{RECORD}\z")).expect("access log pattern"));

pub(crate) fn captures(sample: &str) -> Option<regex::Captures<'_>> {
    // Exports may wrap the entire line. Accept only a matched pair.
    let line = sample.strip_prefix('\u{feff}').unwrap_or(sample);
    let line = match line.strip_prefix('"') {
        Some(inner) => inner.strip_suffix('"')?,
        None => line,
    };
    LINE.captures(line)
}

pub(crate) fn recognizes(sample: &str) -> bool {
    captures(sample).is_some_and(|c| DateTime::parse_from_str(&c["timestamp"], CLOCK).is_ok())
}

pub(crate) fn parser() -> ParserDefinition {
    ParserDefinition {
        rule: ParserRule::WebAccess,
        timestamp_field: Some("timestamp".into()),
        timestamp_format: Some(CLOCK.into()),
        timestamp_offset: None,
        timestamp_offset_provenance: None,
        record_start: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_and_combined_keep_original_values() {
        let common =
            r#"2001:db8::5 - staff [03/Jan/2025:01:23:45 -0330] "GET /news?q=1 HTTP/2.0" 304 -"#;
        let combined = format!(r#"{common} "-" "Example \"client\"""#);
        for line in [
            common.to_owned(),
            combined.clone(),
            format!("\"{combined}\""),
            format!("\u{feff}\"{combined}\""),
        ] {
            assert!(recognizes(&line));
            let c = captures(&line).unwrap();
            assert_eq!(&c["client"], "2001:db8::5");
            assert_eq!(&c["user"], "staff");
            assert_eq!(&c["target"], "/news?q=1");
            assert_eq!(&c["timestamp"], "03/Jan/2025:01:23:45 -0330");
            assert_eq!(&c["bytes"], "-");
            if line != common {
                assert_eq!(&c["user_agent"], r#"Example \"client\""#);
            }
        }
    }

    #[test]
    fn recognition_requires_a_complete_record_and_valid_clock() {
        let line = r#"host - - [19/Feb/2024:13:55:36 +0000] "-" 400 -"#;
        assert!(recognizes(line));
        assert!(!recognizes(&line.replace("19/Feb", "31/Feb")));
        assert!(!recognizes(&format!("prefix {line}")));
        assert!(!recognizes(&format!("{line} trailing")));
        assert!(!recognizes(&format!("{line}\n{line}")));
        assert!(!recognizes(&format!("\"{line}")));
    }
}
