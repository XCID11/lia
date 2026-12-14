//! A matching example must satisfy the actual saved selector. Keep this test
//! independent of numeric equality, and do not infer a Q from a shared total.
use super::{Claim, Originals};
use crate::{core_tools::count_args, coverage, query, state::State};
use anyhow::Result;
use duckdb::{Connection, params_from_iter, types::Value as Param};
use regex::Regex;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

#[derive(Clone, Copy)]
pub(super) struct Assertion {
    pub number: Option<u64>,
    pub example: bool,
    pub explicit: bool,
}

static EXAMPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:(?:matching|matched|example) (?:records?|rows?|events?|examples?)|(?:record|row|event) (?:that )?matched|(?:the|only|one|single|sole|example|representative) match|matches (?:the|this) (?:query|selector|filter))\b"
).unwrap()
});
static EXCLUDED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:excluded?|excluding|except|unlike|versus|non[- ]?match(?:ing)?|no match|counterexample|did not match|not (?:a |the )?match(?:ing)?|outside|unmatched|in contrast)\b"
).unwrap()
});
static UNCERTAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:at least|at most|up to|approx(?:imately)?|fewer than|more than|less than|unknown|uncertain|incomplete|partial|could|may|might|whether|if|estimate[ds]?)\b"
).unwrap()
});
static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:(?:count|total|matches|matching (?:records|rows|events))\b[^.!?]{0,160}?(?:\bis\b|\bwas\b|:|=|\bof\b)|exactly)\s*(\d{1,3}(?:,\d{3})+|\d+|zero|one)\b"
).unwrap()
});
static SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)(?:^|[\s|(])(\d{1,3}(?:,\d{3})+|\d+|zero|one)\s+(?:(?:matching|matched|accepted|successful|failed|denied|indexed|recorded)\s+)?(?:records?|rows?|events?|match(?:es)?|hits?|entries|sign[ -]?ins?|logins?|requests?)\b"
).unwrap()
});
static MATCH_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:matched|matching|matches|hits|match|count|total)\b").unwrap()
});

pub(super) fn detect(text: &str, query: bool, direct: bool) -> Option<Assertion> {
    if text.len() > 4096
        || text.contains(['?', '？'])
        || text.trim_start().starts_with('#')
        || text.starts_with("No records matched ")
        || UNCERTAIN.is_match(text)
    {
        return None;
    }
    let clean = text.replace(['*', '\x60'], "");
    let prefix = PREFIX.captures(&clean);

    let mut suffix = SUFFIX.captures_iter(&clean);
    let found = suffix.next();
    if prefix.is_none() && suffix.next().is_some() {
        return None;
    }
    if prefix.as_ref().is_some_and(|m| {
        let phrase = m.get(0).unwrap().as_str().to_ascii_lowercase();
        let trailing = &clean[m.get(0).unwrap().end()..];
        trailing.starts_with([':', '%'])
            || trailing
                .strip_prefix('.')
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            || (phrase.starts_with("exactly") && found.is_none() && !MATCH_WORDS.is_match(&clean))
            || (direct && !query && phrase.replace(' ', "").starts_with("count="))
    }) {
        return None;
    }
    let number =
        prefix
            .as_ref()
            .or(found.as_ref())
            .and_then(|c| match c[1].to_ascii_lowercase().as_str() {
                "zero" => Some(0),
                "one" => Some(1),
                n => n.trim_end_matches(',').replace(',', "").parse().ok(),
            });
    let explicit = prefix.is_some() || number == Some(0) || MATCH_WORDS.is_match(&clean);
    let number = number.filter(|_| query || explicit);
    let example = direct
        && !EXCLUDED.is_match(&clean)
        && (EXAMPLE.is_match(&clean)
            || (number.is_some_and(|n| n > 0) && query && MATCH_WORDS.is_match(&clean)));
    (number.is_some() || example).then_some(Assertion {
        number,
        example,
        explicit,
    })
}

// Only carry a query from an adjacent measured statement into an explicit
// matching example. An unrelated E or a reference in a different section
// cannot be assumed to describe a matching row.
pub(super) fn link_examples(claims: &mut [Claim<'_>]) {
    let mut preceding = None;
    for c in claims {
        if let Some((line, id)) = preceding
            && c.line <= line + 2
            && c.queries.is_empty()
            && c.quantity.is_some_and(|a| a.example && a.number.is_none())
        {
            c.queries.insert(id);
        }
        preceding = c
            .queries
            .first()
            .copied()
            .filter(|_| c.queries.len() == 1 && c.quantity.is_some_and(|a| a.number.is_some()))
            .map(|id| (c.line, id));
    }
}

pub(super) fn replay(
    conn: &Connection,
    state: &State,
    selector: &Value,
    id: i64,
    claims: &[Claim<'_>],
    originals: &Originals,
) -> Result<BTreeMap<i64, bool>> {
    let ids: BTreeSet<_> = claims
        .iter()
        .filter(|c| {
            c.quantity.is_some_and(|a| a.example) && c.queries.len() == 1 && c.queries.contains(&id)
        })
        .flat_map(|c| c.direct.iter().map(|&(_, record)| record))
        .filter(|record| originals.contains_key(record))
        .collect();
    if ids.is_empty() || !selector["patterns"].is_null() {
        return Ok(BTreeMap::new());
    }
    let (mut search, _, _) = count_args(selector.clone())?;
    let _filter = coverage::prepare_filter(conn, state, &mut search)?;
    let mut params = vec![];
    let predicate = search.predicate(&mut params, false, true)?;
    let placeholders = vec!["?"; ids.len()].join(",");
    params.extend(ids.into_iter().map(Param::BigInt));
    let mut stmt = conn.prepare(&format!(
        "SELECT records.id, ({predicate}) FROM {} WHERE records.id IN ({placeholders})",
        query::RECORDS_FROM
    ))?;
    Ok(stmt
        .query_map(params_from_iter(params), |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<duckdb::Result<_>>()?)
}

static SUCCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:successful|accepted) (?:sign[ -]?ins?|logins?|requests?|events?)\b")
        .unwrap()
});

fn positive_result(term: &Value) -> bool {
    match term["op"].as_str() {
        Some("and") => term["terms"]
            .as_array()
            .is_some_and(|ts| ts.iter().any(positive_result)),
        Some("or") => term["terms"]
            .as_array()
            .is_some_and(|ts| !ts.is_empty() && ts.iter().all(positive_result)),
        Some("field") => {
            let value = term["value_json"]
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            super::predicates::polarity(value.as_ref().unwrap_or(&term["value"])) == Some(true)
        }
        _ => false,
    }
}

pub(super) fn scope_conflict(text: &str, selector: &Value) -> Option<&'static str> {
    let inherited = &selector["within"]["scope"];
    if SUCCESS.is_match(text)
        && !positive_result(&selector["where"])
        && !positive_result(&inherited["where"])
        && selector["within"].is_null()
    {
        return Some(
            "The count does not filter for successful outcomes. Include the typed result field, subject and requested bounds in lia_count.",
        );
    }
    None
}
