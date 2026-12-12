//! Advisory comparison of the report's declared period with one cited index.
use chrono::SubsecRound;
use pulldown_cmark::{Event, Tag, TagEnd};
use serde_json::{Value, json};

use crate::{report, report_timeline::parse_time};

fn period_cell(markdown: &str) -> Option<(usize, &str)> {
    let mut period = false;
    for (event, span) in report::summary_table_events(markdown)? {
        match event {
            Event::End(TagEnd::Table) => break,
            Event::Start(Tag::TableRow) => period = false,
            Event::Start(Tag::TableCell) => {
                let cell = markdown[span.clone()].trim();
                if period {
                    return Some((span.start, cell));
                }
                period = cell
                    .trim_matches('*')
                    .trim_end_matches(':')
                    .eq_ignore_ascii_case("Investigation time range");
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn review(markdown: &str, sources: &Value) -> Option<Value> {
    let [source] = sources["items"].as_array()?.as_slice() else {
        return None;
    };
    if sources["omitted_sources"] != 0 {
        return None;
    }
    let (offset, cell) = period_cell(markdown)?;
    if cell.len() > 512 || cell.contains('`') {
        return None;
    }
    let (range, note) = cell.split_once(" (").unwrap_or((cell, ""));
    let (start, end) = [" through ", " to ", " – ", " — ", " - ", " .. "]
        .iter()
        .find_map(|sep| range.split_once(sep))?;
    let (from, left, basis) = parse_time(start.trim())?;
    let (to, right, other) = parse_time(end.trim())?;
    if basis != other {
        return None;
    }
    let clock = if basis == "timestamp" { "utc" } else { "local" };
    // Never infer an offset from prose. Bare dates with a zone annotation
    // are comparable only if that annotation explicitly says local.
    if clock == "local" && !note.is_empty() && !note.to_ascii_lowercase().contains("local") {
        return None;
    }
    let indexed = &source[clock];
    let mut differences = Vec::new();
    let mut suspect = from.trunc_subsecs(left.min(right)) > to.trunc_subsecs(left.min(right));
    for (key, text, time, digits, edge) in [
        ("min", start, from, left, "first_record_timestamp"),
        ("max", end, to, right, "last_record_timestamp"),
    ] {
        let actual = parse_time(indexed[key].as_str()?)?.0.trunc_subsecs(digits);
        if actual == time {
            continue;
        }
        // Narrower intervals can be intentional. Call attention to an
        // outside bound or the specific mistake of copying a file edge.
        let at_edge = indexed[edge]
            .as_str()
            .and_then(parse_time)
            .is_some_and(|(date, _, _)| date.trunc_subsecs(digits) == time);
        suspect |= at_edge
            || if key == "min" {
                time < actual
            } else {
                time > actual
            };
        differences.push(
            json!({"bound":key,"reported":text.trim(),"indexed":indexed[key],
            "ref":indexed[format!("{key}_ref")],"matches_file_edge":at_edge}),
        );
    }
    suspect.then(|| json!({
        "line":report::physical_line_starts(&markdown[..offset]).len(),
        "source_id":source["source_id"],"clock":clock,"differences":differences,
        "guidance":"Check the stated interval against known indexed min/max. For a subset or requested window, state its scope and cite the matching Q."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds() -> Value {
        json!({"omitted_sources":0,"items":[{"source_id":7,
            "local":{"min":"2025-06-01T10:00:01.123456789","min_ref":"E2",
                "max":"2025-06-01T10:00:10.123456700","max_ref":"E5",
                "first_record_timestamp":"2025-06-01T10:00:02.000000000"},
            "utc":{"min":"2025-06-01T08:00:01.123456789Z","max":"2025-06-01T08:00:10.123456700Z"}
        }]})
    }

    fn draft(value: &str) -> String {
        format!(
            "# Review\r\n\r\n| Field | Value |\r\n|---|---|\r\n| Investigation time range | {value} |"
        )
    }

    #[test]
    fn compares_observed_period_and_flags_file_order_at_reported_precision() {
        let range = draft("2025-06-01 10:00:02 through 2025-06-01 10:00:11 (local clock)");
        let warning = review(&range, &bounds()).unwrap();
        assert_eq!(warning["line"], 5);
        assert_eq!(warning["differences"][0]["matches_file_edge"], true);
        assert_eq!(warning["differences"][0]["ref"], "E2");
        assert_eq!(warning["differences"][1]["bound"], "max");
        for range in [
            "2025-06-01 10:00:01.1234567 through 2025-06-01 10:00:10",
            "2025-06-01T10:00:03 to 2025-06-01T10:00:05",
            "2025-06-01T10:00:01+02:00 – 2025-06-01T08:00:10Z",
        ] {
            assert!(review(&draft(range), &bounds()).is_none());
        }
    }

    #[test]
    fn ignores_examples_and_ambiguous_clocks() {
        let utc = "2025-06-01T08:00:00Z to 2025-06-01T08:00:10Z";
        let table = draft(utc);
        assert_eq!(review(&table, &bounds()).unwrap()["clock"], "utc");
        for text in [
            format!("~~~\n{table}\n~~~"),
            format!("> {}", table.replace('\n', "\n> ")),
            draft(&format!("`{utc}`")),
            draft("2025-06-01 08:00:00 to 2025-06-01 08:00:10Z"),
            draft("2025-06-01 08:00:00 to 2025-06-01 08:00:10 (UTC)"),
        ] {
            assert!(review(&text, &bounds()).is_none());
        }
        let mut sources = bounds();
        sources["omitted_sources"] = json!(1);
        assert!(review(&table, &sources).is_none());
        sources["omitted_sources"] = json!(0);
        sources["items"].as_array_mut().unwrap().push(json!({}));
        assert!(review(&table, &sources).is_none());
    }
}
