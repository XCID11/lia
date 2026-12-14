//! Guard a few affirmative conclusions with unusually consequential missing
//! premises. Test the summary too. Do not infer authorization from co-occurrence
//! or causation from order, and keep descriptions of observations publishable.
use super::{
    Claim, Originals, Record,
    Status::*,
    coverage::Counts,
    predicates::{polarity, scalar},
};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

static QUALIFIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:uncertain|unclear|unknown|unconfirmed|unresolved|possible|possibly|likely|suspected|may|might|cannot|could|would|if|whether|hypothesis|tentative|inconclusive|unverified|undetermined|unproven|insufficient|unable|does not (?:show|mean|establish|prove|support|confirm)|no (?:evidence|proof|confirmation)|cannot rule out|can't|not established|not confirmed|not necessarily|investigate|determine|check whether)\b"
).unwrap()
});
static AUTHORIZED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:(?:was|were|is|are|has been|had been) (?:explicitly |fully )?(?:authori[sz]ed|approved)|(?:authori[sz]ed|approved) (?:work[ -]?order|activity|operation|access|action|drill|change|request|transaction)|(?:order|policy|ticket|change|approval) (?:explicitly )?(?:authori[sz]es|authori[sz]ed|approved)|authori[sz]es|authori[sz]ed by)\b"
).unwrap()
});
static CAUSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:caused|triggered|led to|resulted in|enabled|initiated|was responsible for)\b",
    )
    .unwrap()
});
static AUTH_EVENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:sign[ _-]?in|signed in|login|logon|authentication|authenticated|accepted session|successful session)\b"
).unwrap()
});
static ABSENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:(?:never|was not|were not|did not) (?:actually |physically )?(?:pick(?:ed)? up|collected|delivered|shipped|exported|executed|occur(?:red)?|happen(?:ed)?|sign(?:ed)? in|log(?:ged)? in)|no (?:additional |other |second |further )?(?:physical )?[a-z-]+(?: [a-z-]+)? (?:occurred|happened|took place)|no (?:second|additional|other|further) (?:physical )?(?:pickups?|collections?|deliveries|exports?|sign[ -]?ins?)\s*(?:[.,;]|\[|$))"
).unwrap()
});
static WINDOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d\d:\d\d)\s*[-–]\s*(\d\d:\d\d) (?:UTC|Z)$").unwrap());
const ACTOR: &[&str] = &[
    "actor",
    "account",
    "user",
    "user_id",
    "actor_id",
    "account_id",
    "/user/id",
];
const ACTION: &[&str] = &["action", "operation", "event", "/event/action", "purpose"];
const CONTEXT: &[&str] = &[
    "tenant",
    "tenant_id",
    "domain",
    "site",
    "region",
    "hub",
    "namespace",
    "organization_id",
];
const REQUEST: &[&str] = &[
    "run",
    "run_id",
    "request_id",
    "order",
    "order_id",
    "change_id",
    "ticket_id",
];
const SESSION: &[&str] = &["session", "session_id", "/session/id", "logon_id"];
const RESULT: &[&str] = &["outcome", "result", "status", "success", "/event/outcome"];

fn get<'a>(r: &'a Record, fields: &[&str]) -> Option<&'a Value> {
    fields.iter().find_map(|f| scalar(r, f))
}

fn same(a: &Record, b: &Record, fields: &[&str]) -> Option<bool> {
    let mut common = None;
    for key in fields {
        if let (Some(x), Some(y)) = (scalar(a, key), scalar(b, key)) {
            if x != y {
                return Some(false);
            }
            common = Some(true);
        }
    }
    common
}

fn decision(record: &Record) -> Option<bool> {
    for key in [
        "authorized",
        "approved",
        "approval",
        "decision",
        "authorization",
        "status",
        "/approval/status",
    ] {
        let Some(value) = record
            .fields
            .get(key)
            .or_else(|| record.fields.pointer(key))
        else {
            continue;
        };
        if let Some(flag) = value.as_bool()
            && matches!(key, "approved" | "authorized")
        {
            return Some(flag);
        }
        match value
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "authorized" | "approved" | "permitted" => return Some(true),
            "rejected" | "revoked" | "denied" | "unauthorized" => return Some(false),
            _ => {}
        }
    }
    None
}

fn covers_time(policy: &Record, event: &Record) -> bool {
    let Some((at, _)) = event.clock else {
        return false;
    };
    let parse = |key: &str| {
        policy.fields[key]
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
    };
    for (start, end) in [("from", "to"), ("valid_from", "valid_to"), ("start", "end")] {
        if policy.fields.get(start).is_some() || policy.fields.get(end).is_some() {
            return parse(start)
                .zip(parse(end))
                .is_some_and(|(lo, hi)| lo <= at && at < hi);
        }
    }
    if let Some(value) = policy.fields.get("window") {
        let Some(c) = value.as_str().and_then(|s| WINDOW.captures(s)) else {
            return false;
        };
        let time = |i: usize| chrono::NaiveTime::parse_from_str(&c[i], "%H:%M").ok();
        return policy
            .clock
            .is_some_and(|(t, _)| t.date_naive() == at.date_naive())
            && time(1)
                .zip(time(2))
                .is_some_and(|(a, b)| a <= at.time() && at.time() < b);
    }
    policy.clock.is_some_and(|(t, _)| t == at)
}

fn approves(policy: &Record, activity: &Record) -> bool {
    if decision(policy) != Some(true)
        || same(policy, activity, ACTOR) != Some(true)
        || same(policy, activity, CONTEXT) == Some(false)
        || same(policy, activity, REQUEST) == Some(false)
        || !covers_time(policy, activity)
    {
        return false;
    }
    let Some((action, event)) = get(policy, ACTION).zip(get(activity, ACTION)) else {
        return false;
    };
    action == event
        || (same(policy, activity, REQUEST) == Some(true)
            && [action, event]
                .iter()
                .all(|s| s.as_str().is_some_and(|v| AUTH_EVENT.is_match(v))))
}

fn authorization(claim: &mut Claim<'_>, originals: &Originals) {
    // Summaries can identify a previously cited approval by its explicit
    // request ID. Never let an unrelated, unreferenced approval suffice.
    for (&id, policy) in originals {
        if decision(policy) != Some(true) {
            continue;
        }
        let named = REQUEST.iter().any(|key| {
            scalar(policy, key)
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() >= 3 && super::predicates::whole_literal(claim.text, s))
        });
        if !claim.records.contains(&id) && !named {
            continue;
        }
        let activity: Vec<_> = originals
            .iter()
            .filter(|(e, r)| {
                **e != id
                    && (claim.records.contains(e)
                        || (named && same(policy, r, REQUEST) == Some(true)))
                    && get(r, ACTION).is_some()
                    && decision(r) != Some(true)
            })
            .collect();
        let supported = if activity.is_empty() {
            claim.records.contains(&id)
                && approves(policy, policy)
                && ["authorized", "approved", "action", "operation"]
                    .iter()
                    .any(|k| policy.fields.get(k).is_some())
        } else {
            activity.iter().all(|(_, row)| approves(policy, row))
        };
        if supported {
            claim.checks.push(json!({"test":"authorization_scope","approval":format!("E{id}"),
                "activity":activity.iter().take(8).map(|(e,_)|format!("E{e}")).collect::<Vec<_>>(),"status":"match"}));
            if claim.status == NotAssessed {
                claim.status = Supported
            }
            return;
        }
    }
    claim.issue(Unresolved,"An order or matching ID alone does not authorize activity. Cite explicit approval covering this actor, action and time, or state that authorization is unknown.");
    claim.blocking = true;
}

fn causal(claim: &mut Claim<'_>, originals: &Originals) {
    let auth = |r: &Record| {
        get(r, ACTION)
            .and_then(Value::as_str)
            .is_some_and(|s| AUTH_EVENT.is_match(s))
    };
    let pair = match claim.records.as_slice() {
        [a, b] => {
            originals
                .get(a)
                .zip(originals.get(b))
                .and_then(|(x, y)| match (auth(x), auth(y)) {
                    (true, false) => Some((*a, x, *b, y)),
                    (false, true) => Some((*b, y, *a, x)),
                    _ => None,
                })
        }
        _ => None,
    };
    if let Some((a, x, b, y)) = pair {
        let ordered = x.clock.zip(y.clock).map(|((t, _), (u, _))| t < u);
        let linked = same(x, y, SESSION) == Some(true)
            && same(x, y, ACTOR) == Some(true)
            && same(x, y, CONTEXT) != Some(false)
            && same(x, y, &["host", "host_id", "boot_id"]) != Some(false);
        let accepted = RESULT.iter().find_map(|k| polarity(&x.fields[k]));
        let trigger = get(x, &["event_id", "id"])
            .zip(get(
                y,
                &[
                    "cause_id",
                    "trigger_event_id",
                    "caused_by",
                    "parent_event_id",
                ],
            ))
            .is_some_and(|(id, cause)| id == cause);
        claim.checks.push(json!({"test":"causal_link","authentication":format!("E{a}"),"effect":format!("E{b}"),
            "successful":accepted,"ordered":ordered,"scoped_session":linked,"explicit_trigger":trigger}));
        if x.clock.zip(y.clock).is_some_and(|((t, _), (u, _))| t > u) {
            claim.issue(Contradicted,"The claimed effect predates the authentication. Report the times separately and remove the causal attribution.");
            claim.blocking = true;
            return;
        }
        if ordered == Some(true) && accepted == Some(true) && linked && trigger {
            if claim.kind == "outcome"
                && claim.status != Contradicted
                && claim
                    .checks
                    .iter()
                    .all(|check| matches!(check["test"].as_str(), Some("outcome" | "causal_link")))
            {
                claim.reasons.clear();
                claim.status = Supported;
            }
            return;
        }
    }
    claim.issue(Unresolved,"A shared identifier does not establish a cause. Verify successful authentication, scoped identity, strict clock order and a direct trigger, or describe only the observed association.");
    claim.blocking = true;
}

pub(super) fn assess(claim: &mut Claim<'_>, originals: &Originals, counts: &Counts) {
    if claim.blocking
        || claim.text.contains(['?', '？'])
        || claim.text.trim_start().starts_with('#')
    {
        return;
    }
    let clean = super::predicates::QUOTE
        .replace_all(claim.text, " ")
        .replace('*', "");
    if QUALIFIED.is_match(&clean) {
        return;
    }
    if ABSENCE.is_match(&clean) && counts.possible_gap() {
        claim.issue(Unresolved,"A collection gap may hide activity. Report observed, deduplicated events for the correct scope and say what cannot be excluded during the gap.");
        claim.blocking = true;
    } else if AUTHORIZED.is_match(&clean) && !clean.to_ascii_lowercase().contains("not authorized")
    {
        authorization(claim, originals);
    } else if AUTH_EVENT.is_match(&clean)
        && CAUSE.is_match(&clean)
        && !clean.to_ascii_lowercase().contains("did not")
    {
        causal(claim, originals);
    }
}
