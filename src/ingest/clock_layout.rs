//! Conservative recovery for numeric, offsetless wall clocks. The source
//! supplies punctuation only. The parser, never the log, supplies directives.
use chrono::{NaiveDateTime, Timelike};
use regex::Regex;
use std::sync::LazyLock;

#[derive(Default)]
pub(super) struct Candidates {
    seen: usize,
    layouts: Vec<String>,
}

impl Candidates {
    pub(super) fn observe(&mut self, raw: &str) {
        if self.seen == 0 {
            self.layouts = layouts(raw);
        }
        self.seen += 1;
        self.layouts.retain(|layout| round_trips(raw, layout));
    }

    pub(super) fn unique(mut self, records: usize) -> Option<String> {
        if self.seen == records && self.layouts.len() == 1 {
            self.layouts.pop()
        } else {
            None
        }
    }
}

fn layouts(raw: &str) -> Vec<String> {
    // Require six calendar components, a four-digit year, and matching
    // separators within the date and the time. Never absorb a zone as text.
    static SHAPE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A([0-9]{2}|[0-9]{4})([[:punct:]])[0-9]{2}([[:punct:]])([0-9]{2}|[0-9]{4})",
            r"([Tt :[:punct:]]{1,3})[0-9]{2}([[:punct:]])[0-9]{2}([[:punct:]])[0-9]{2}",
            r"(\.[0-9]{1,9})?\z"
        ))
        .expect("numeric clock shape")
    });
    let Some(parts) = SHAPE.captures(raw) else {
        return vec![];
    };
    if raw.contains('%') || parts[2] != parts[3] || parts[6] != parts[7] {
        return vec![];
    }
    let orders = match (parts[1].len(), parts[4].len()) {
        (4, 2) => [["%Y", "%m", "%d"], ["%Y", "%d", "%m"]],
        (2, 4) => [["%d", "%m", "%Y"], ["%m", "%d", "%Y"]],
        _ => return vec![],
    };
    let time = ["%H", "%M", "%S"].join(&parts[6]);
    let fraction = if parts.get(8).is_some() { "%.f" } else { "" };
    orders
        .into_iter()
        .map(|order| format!("{}{}{time}{fraction}", order.join(&parts[2]), &parts[5]))
        .collect()
}

fn round_trips(raw: &str, layout: &str) -> bool {
    let Ok(time) = NaiveDateTime::parse_from_str(raw, layout) else {
        return false;
    };
    if time.nanosecond() >= 1_000_000_000 {
        return false;
    }
    if let Some(base) = layout.strip_suffix("%.f") {
        // Chrono normally pads to 3, 6 or 9 places. Match the source's
        // exact width, including trailing zeroes, without losing precision.
        let Some((_, digits)) = raw.rsplit_once('.') else {
            return false;
        };
        if !(1..=9).contains(&digits.len()) || !digits.bytes().all(|d| d.is_ascii_digit()) {
            return false;
        }
        let nanos = format!("{:09}", time.nanosecond());
        format!("{}.{}", time.format(base), &nanos[..digits.len()]) == raw
    } else {
        time.format(layout).to_string() == raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_order_requires_one_layout_across_whole_sample() {
        let infer = |values: &[&str]| {
            let mut candidates = Candidates::default();
            for raw in values {
                candidates.observe(raw);
            }
            candidates.unique(values.len())
        };
        let first = "09~08~2024#03.17.29.1234001";
        assert!(infer(&[first]).is_none());
        assert_eq!(
            infer(&[first, "28~08~2024#03.17.29.09"]).as_deref(),
            Some("%d~%m~%Y#%H.%M.%S%.f")
        );
        assert!(infer(&["28/02/2024 12:30:59", "02/28/2024 12:30:59"]).is_none());
        assert!(infer(&["31/02/2024 12:30:59"]).is_none());
        assert!(infer(&["28/02/2024 12:30:59-00:00"]).is_none());
        assert!(infer(&["28%02%2024 12:30:59"]).is_none());
    }
}
