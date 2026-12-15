//! Deliberately narrow predicates. A path must exist in a complete verified
//! record. Scalar mentions are advisory only. Never match a predicate by
//! substring, folding IDs, or combining fields from unrelated events.
use super::{Claim, Originals, Record, Status::*};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"(?:^|[\s`|,(])([A-Za-z_/][A-Za-z0-9_./~-]{0,119})`?\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|`[^`]+`|[^\s`,;|()\[\]"'=]+)"#
).unwrap()
});
static NEGATIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:no|none|never|zero|0 (?:matching )?(?:records|matches|events)|(?:did|was|were|has|have|could) not (?:find|observe|detect|show|occur|found|seen|observed|detected)|not (?:seen|observed|found|detected)|ruled out|absence of)\b"
).unwrap()
});
// A number elsewhere in a report can be a status, time, identifier or
// percentage. Only recognize additional numeric zeros next to a saved query.
static ZERO_COUNT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)(?:\b(?:count|total|matches|records)\b[^.!?]{0,150}(?:\bis|\bwas|:|=)\s*[*\x60]*0\b(?:\*|\x60|\s|$|\.(?:\s|$))|(?:^|[\s|])[*\x60]*0[*\x60]*\s+[[:alpha:]])"
).unwrap()
});
static JOIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:same|shared|common|matching) (?:the )?(session|logon|process|pid|account|user|host|device|request|actor|person|identity|ip|source|client|connection|trace|[a-z][a-z0-9_.-]{0,60}_(?:id|key|guid))\b"
).unwrap()
});
static ORDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(before|after|preceded|followed by)\b").unwrap());
static EFFECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:caused|causation|led to|resulted in|proves?|confirmed|compromised|exfiltrat(?:ion|ed)|stole|stolen|breached|executed|gained access|took over|success(?:ful(?:ly)?)?|succeed(?:ed)?|failure|outcome|failed|denied|blocked|granted|allowed|accepted|completed)\b"
).unwrap()
});
static UNCERTAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)\b(?:uncertain|unclear|unknown|unconfirmed|unresolved|possible|possibly|likely|suspected|may|might|cannot|could|would|if|not|insufficient|whether|hypothesis|tentative|inconclusive|unverified|consistent with|unobservable|unobserved|unavailable|missing|undetermined|unrecorded|indeterminate|unproven|incomplete|partial(?:ly)?|ambiguous|gap|unseen|outside coverage|lack(?:s|ing)?|unable|without|cannot determine|isn['’]t|wasn['’]t|didn['’]t|can['’]t)\b"
).unwrap()
});
static QUOTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""[^"]*"|“[^”]*”|‘[^’]*’|\x60[^\x60]*\x60|(?:^|\W)'[^']*'"#).unwrap()
});
static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[EFQ][0-9]+\]").unwrap());

pub(super) fn kind(text: &str, has_query: bool) -> &'static str {
    let fields = FIELD.replace_all(text, " ");
    if NEGATIVE.is_match(&fields) || (has_query && ZERO_COUNT.is_match(&fields)) {
        "negative"
    } else if JOIN.is_match(&fields) {
        "correlation"
    } else if EFFECT.is_match(&fields) {
        "outcome"
    } else if ORDER.is_match(&fields) {
        "chronology"
    } else if FIELD.is_match(text) {
        "field"
    } else {
        "observation"
    }
}

fn atomic(claim: &Claim<'_>, predicate: &Regex) -> bool {
    if MARKER.find_iter(claim.text).count() != claim.citations.len() {
        return false;
    }
    let residual = predicate.replace_all(claim.text, " ");
    MARKER
        .replace_all(&residual, " ")
        .trim_matches(|c: char| c.is_whitespace() || "-*:`.,|()".contains(c))
        .is_empty()
}

pub(super) fn assess(claim: &mut Claim<'_>, originals: &Originals) {
    if claim.kind == "observation" {
        claim.issue(
            NotAssessed,
            if claim.citations.is_empty() {
                "No adjacent citation. Review material factual statements."
            } else {
                "Citations alone do not establish the narrative."
            },
        );
        return;
    }
    if claim.records.is_empty() {
        claim.issue(
            Unresolved,
            "Cite the specific original records for this statement.",
        );
        return;
    }
    if claim.records.iter().any(|id| !originals.contains_key(id)) {
        claim.issue(Unresolved, "A complete verified original or parsed record was unavailable, changed or outside the review budget.");
        return;
    }
    let body = FIELD.replace_all(claim.text, " ");
    if UNCERTAIN.is_match(&body)
        || body.contains(['?', '？'])
        || QUOTE.find_iter(&body).any(|m| {
            EFFECT.is_match(m.as_str()) || JOIN.is_match(m.as_str()) || ORDER.is_match(m.as_str())
        })
    {
        claim.issue(
            Unresolved,
            "Qualified or ambiguous statement. Verify the observations independently.",
        );
        return;
    }
    if FIELD.is_match(claim.text) {
        fields(claim, originals);
        if claim.kind == "field" || claim.status == Contradicted {
            return;
        }
    }
    match claim.kind {
        "correlation" => {
            if let Some(capture) = JOIN.captures(&body) {
                correlation(claim, originals, &capture[1]);
            }
        }
        "chronology" => order(claim, originals),
        "outcome" => outcome(claim, originals, &body),
        _ => {}
    }
    if claim.status == Supported && (EFFECT.is_match(&body) || !claim.reasons.is_empty()) {
        claim.issue(
            Unresolved,
            "A matching predicate does not establish the rest of this statement.",
        );
    }
}

fn fields(claim: &mut Claim<'_>, originals: &Originals) {
    let mut matched = 0;
    let mut conflicts = 0;
    let mut unavailable = 0;
    let fields: Vec<_> = FIELD.captures_iter(claim.text).take(9).collect();
    if fields.len() > 8 {
        claim.issue(
            Unresolved,
            "Split the statement into at most eight field predicates.",
        );
        return;
    }
    for capture in fields {
        let field = &capture[1];
        let literal = capture[2].trim_end_matches('.');
        let quoted = literal.starts_with(['"', '\'']);
        let expected = if literal.starts_with('"') {
            serde_json::from_str::<String>(literal).ok()
        } else if literal.starts_with('`') {
            Some(literal.trim_matches('`').to_owned())
        } else {
            Some(literal.trim_matches('\'').to_owned())
        };
        let Some(expected) = expected.filter(|v| !v.is_empty() && v.len() <= 256) else {
            unavailable += 1;
            continue;
        };
        let typed = (!quoted)
            .then(|| serde_json::from_str::<Value>(&expected).ok())
            .flatten();
        for id in &claim.records {
            let row = &originals[id].fields;
            let actual = if field.starts_with('/') {
                row.pointer(field)
            } else {
                row.get(field)
            };
            // A slash path in prose is not a typed selector. If the original
            // also has that literal key, the two readings must agree before
            // reporting a match or conflict.
            if crate::architecture::enabled("gate")
                && field.starts_with('/')
                && row.get(field).is_some()
                && row.get(field) != actual
            {
                unavailable += 1;
                claim.reasons.push("The literal key and JSON Pointer have different meanings. Identify the intended value explicitly.");
                claim
                    .checks
                    .push(json!({"test":"field","record":format!("E{id}"),
                    "field":field,"status":"ambiguous_path"}));
                continue;
            }
            let found = actual.filter(|v| {
                (v.is_string() || v.is_boolean() || v.is_number())
                    && v.as_str().is_none_or(|s| s.len() <= 256)
            });
            let status = match found {
                Some(value)
                    if value.as_str() == Some(&expected) || typed.as_ref() == Some(value) =>
                {
                    matched += 1;
                    "match"
                }
                Some(_) => {
                    conflicts += 1;
                    "conflict"
                }
                None => {
                    unavailable += 1;
                    "unavailable"
                }
            };
            claim
                .checks
                .push(json!({"test":"field","record":format!("E{id}"),
                "field":field,"expected":expected,"status":status}));
        }
    }
    let exact = atomic(claim, &FIELD);
    if conflicts > 0 && (matched == 0 || claim.records.len() == 1) && unavailable == 0 {
        claim.issue(
            Contradicted,
            "The named field in the cited original differs from the stated value.",
        );
        claim.blocking = exact
            && claim.direct.len() == 1
            && claim.records.len() == 1
            && (!crate::architecture::enabled("gate") || claim.citations.len() == 1);
    } else if conflicts > 0 {
        claim.issue(
            Unresolved,
            "Field values conflict. Separate the records and check each attribution.",
        );
    } else if unavailable > 0 {
        claim.issue(
            Unresolved,
            "A field was missing, null, non-scalar or too large. Check the exact path.",
        );
    } else if exact {
        claim.status = Supported;
    } else if claim.kind == "field" {
        claim.issue(
            Unresolved,
            "The literal fields match. Additional assertions need independent review.",
        );
    }
}

fn order(claim: &mut Claim<'_>, originals: &Originals) {
    let [(first, a), (second, b)] = claim.direct.as_slice() else {
        claim.issue(
            Unresolved,
            "Place a direct record citation on either side of before or after.",
        );
        return;
    };
    let mut terms = ORDER.find_iter(claim.text);
    let Some(term) = terms
        .next()
        .filter(|m| first < &m.start() && &m.end() <= second && a != b && terms.next().is_none())
    else {
        claim.issue(
            Unresolved,
            "The cited events do not determine a unique pair and direction.",
        );
        return;
    };
    let (Some((left, left_basis)), Some((right, right_basis))) =
        (originals[a].clock, originals[b].clock)
    else {
        claim.issue(
            Unresolved,
            "Comparable normalized timestamps are missing. Never infer order from record IDs.",
        );
        return;
    };
    let after = term.as_str().eq_ignore_ascii_case("after");
    let agrees = if after { left > right } else { left < right };
    let exact = atomic(claim, &ORDER);
    claim.checks.push(json!({"test":"normalized_order","left":format!("E{a}"),"right":format!("E{b}"),
        "left_time":left,"right_time":right,"left_basis":left_basis,"right_basis":right_basis,
        "operator":term.as_str(),"status":if left==right {"tie"} else if agrees {"match"} else {"conflict"}}));
    if left == right {
        claim.issue(
            Unresolved,
            "Equal timestamps cannot establish strict order.",
        );
    } else if !agrees {
        claim.issue(
            Contradicted,
            "Cited normalized timestamps have the opposite order.",
        );
        claim.blocking = exact
            && left_basis == "source"
            && right_basis == "source"
            && (!crate::architecture::enabled("gate") || claim.citations.len() == 2);
    } else if exact {
        claim.status = Supported;
    } else {
        claim.issue(
            Unresolved,
            "Indexed order agrees. Verify clock offsets and event meaning separately.",
        );
    }
}

// Compare only the same semantic identifier on both sides. Distinct account
// roles, PID vs parent PID, and local vs globally scoped keys never substitute.
const HOST: &[&str] = &[
    "host_id",
    "device_id",
    "/host/id",
    "host",
    "hostname",
    "/host/name",
    "Computer",
    "computer",
    "/System/Computer",
];
const BOOT: &[&str] = &["boot_id", "BootId", "/host/boot/id", "_BOOT_ID"];
const TENANT: &[&str] = &[
    "tenant",
    "tenant_id",
    "TenantId",
    "domain",
    "/user/domain",
    "UserDomain",
    "account_domain",
];
const LOCATION: &[&str] = &[
    "site",
    "site_id",
    "site_code",
    "SiteId",
    "region",
    "region_id",
    "environment",
    "cluster",
    "realm",
    "namespace",
    "issuer",
    "organization_id",
    "/cloud/region",
    "/site/id",
    "/organization/id",
    "/tenant/id",
];
const USER: &[&str] = &["user_id", "uid", "UserId", "/user/id", "account_id"];
const SID: &[&str] = &["user_sid", "UserSid", "/user/sid"];
const SESSION: &[&str] = &[
    "session_id",
    "session",
    "/session/id",
    "SessionId",
    "logon_id",
    "LogonId",
    "TargetLogonId",
    "/EventData/TargetLogonId",
];
const PROCESS: &[&str] = &[
    "process_guid",
    "ProcessGuid",
    "/process/entity_id",
    "process_entity_id",
    "/EventData/ProcessGuid",
];
const PID: &[&str] = &[
    "pid",
    "process_id",
    "ProcessId",
    "/process/pid",
    "/EventData/ProcessId",
];
const REQUEST: &[&str] = &["request_id", "RequestId", "/http/request/id"];
const TRACE: &[&str] = &["trace_id", "/trace/id", "TraceId"];

fn scalar<'a>(row: &'a Record, path: &str) -> Option<&'a Value> {
    let v = if path.starts_with('/') {
        row.fields.pointer(path)
    } else {
        row.fields.get(path)
    }?;
    if let Some(s) = v.as_str() {
        if s.len() <= 256
            && !matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "" | "-"
                    | "0"
                    | "0x0"
                    | "unknown"
                    | "null"
                    | "n/a"
                    | "localhost"
                    | "00000000-0000-0000-0000-000000000000"
            )
        {
            return Some(v);
        }
    } else if v.as_u64().is_some_and(|n| n > 0) {
        return Some(v);
    }
    None
}

fn compare(
    a: &Record,
    b: &Record,
    paths: &[&str],
    checks: &mut Vec<Value>,
    role: &str,
) -> Option<bool> {
    let mut result = None;
    for &path in paths {
        if let (Some(x), Some(y)) = (scalar(a, path), scalar(b, path)) {
            checks.push(json!({"test":"scope","role":role,"field":path,
                "status":if x==y {"match"} else {"conflict"}}));
            if x != y {
                return Some(false);
            }
            result = Some(true);
        }
    }
    result
}

fn correlation(claim: &mut Claim<'_>, originals: &Originals, relation: &str) {
    let [first, second] = claim.records.as_slice() else {
        claim.issue(
            Unresolved,
            "Isolate two distinct records and cite the scoped key on both.",
        );
        return;
    };
    let (a, b) = (&originals[first], &originals[second]);
    claim.checks.push(json!({"test":"pair","left":format!("E{first}"),"right":format!("E{second}"),"relation":relation}));
    let mut test = |fields: &[&str], role: &str| compare(a, b, fields, &mut claim.checks, role);
    let tenant = test(TENANT, "namespace");
    let location = test(LOCATION, "operating_scope");
    let mut required = Vec::new();
    // A literal custom key also has to exist under that exact name. An
    // alternate alias in the same identifier family cannot stand in for it.
    if relation.contains('_') {
        required.push(test(&[relation], "asserted_key"));
    }
    match relation.to_ascii_lowercase().as_str() {
        "session" | "logon" | "session_id" | "logon_id" => {
            required.extend([
                test(SESSION, "session"),
                test(HOST, "host"),
                test(BOOT, "boot"),
            ]);
            if test(USER, "account") == Some(false)
                || test(SID, "security_principal") == Some(false)
            {
                claim.issue(Unresolved, "The linked records contain different principals. Check role changes before attributing the session.");
                return;
            }
        }
        "process" | "pid" | "process_id" | "process_guid" => {
            required.push(test(HOST, "host"));
            let guid = test(PROCESS, "process_guid");
            if guid.is_some() {
                required.push(guid);
                if test(PID, "pid") == Some(false) {
                    required.push(Some(false));
                }
            } else {
                required.extend([test(PID, "pid"), test(BOOT, "boot")]);
                // Even one boot permits PID reuse. Require a process start boundary.
                required.push(test(
                    &["process_start", "/process/start", "ProcessStartTime"],
                    "process_start",
                ));
            }
        }
        "account" | "user" | "account_id" | "user_id" => {
            let sid = test(SID, "security_principal");
            if sid.is_some() {
                required.push(sid);
            } else {
                required.extend([test(USER, "account"), tenant]);
            }
        }
        "device" | "host" => {
            required.push(test(&["host_id", "device_id", "/host/id"], "device_id"))
        }
        "request" | "request_id" => required.extend([test(REQUEST, "request"), test(HOST, "host")]),
        "trace" | "trace_id" => required.extend([
            test(TRACE, "trace"),
            test(&["service", "/service/name", "service_id"], "service"),
        ]),
        key if key.ends_with("_id") || key.ends_with("_key") || key.ends_with("_guid") => {
            required.push(tenant.or(location));
            if test(HOST, "host") == Some(false) {
                required.push(Some(false));
            }
        }
        _ => {
            claim.issue(Unresolved, "Shared addresses, names or timing cannot establish a person or a unique connection.");
            return;
        }
    }
    if required.contains(&Some(false)) || tenant == Some(false) || location == Some(false) {
        claim.issue(Contradicted, "The proposed join conflicts with a cited identifier or scope. Check reuse and attribution.");
    } else if required.contains(&None) {
        claim.issue(Unresolved, "Missing scoped identity. Check host, boot or start time for local IDs and the authority for account IDs.");
    } else if atomic(claim, &JOIN) && JOIN.find_iter(claim.text).count() == 1 {
        claim.status = Supported;
    } else {
        claim.issue(
            Unresolved,
            "The scoped keys agree. Confirm the claimed relationship and roles independently.",
        );
    }
}

const RESULTS: &[&str] = &[
    "outcome",
    "result",
    "status",
    "/event/outcome",
    "event.outcome",
    "success",
    "Result",
    "Status",
];

fn polarity(value: &Value) -> Option<bool> {
    if let Some(flag) = value.as_bool() {
        return Some(flag);
    }
    match value.as_str()?.to_ascii_lowercase().as_str() {
        "success" | "successful" | "succeeded" | "allowed" | "granted" | "completed"
        | "accepted" => Some(true),
        "failure" | "failed" | "error" | "denied" | "blocked" | "rejected" => Some(false),
        _ => None,
    }
}

fn outcome(claim: &mut Claim<'_>, originals: &Originals, body: &str) {
    let mut outcomes = Vec::new();
    for id in &claim.records {
        let row = &originals[id];
        for &key in RESULTS {
            let v = if key.starts_with('/') {
                row.fields.pointer(key)
            } else {
                row.fields.get(key)
            };
            if let Some(result) = v.and_then(polarity) {
                outcomes.push(result);
                claim.checks.push(
                    json!({"test":"outcome","record":format!("E{id}"),"field":key,
                    "polarity":if result {"positive"} else {"negative"}}),
                );
            }
        }
    }
    // A single descriptive adjective ("successful requests") can name
    // a category under investigation. A conflicting result is actionable
    // only for one direct event and an unambiguous affirmative statement.
    let mut effects = EFFECT.find_iter(body);
    let effect = effects
        .next()
        .filter(|_| {
            effects.next().is_none()
                && claim.direct.len() == 1
                && claim.records.len() == 1
                && !body
                    .split_whitespace()
                    .any(|s| s.eq_ignore_ascii_case("or"))
        })
        .map(|m| m.as_str().to_ascii_lowercase());
    let expected = match effect.as_deref() {
        Some("failed" | "denied" | "blocked") => Some(false),
        Some("succeeded" | "granted" | "allowed" | "accepted" | "completed") => Some(true),
        _ => None,
    };
    if outcomes.contains(&true) && outcomes.contains(&false) {
        claim.issue(
            Unresolved,
            "Cited results conflict. Distinguish attempts from completions and check for retries.",
        );
    } else if let Some(expected) = expected
        && outcomes.contains(&!expected)
    {
        claim.issue(Contradicted, "A cited result points the other way. Inspect the exact action, status and any later result.");
    } else {
        claim.issue(Unresolved, "An attempt, sequence or status alone cannot establish the claimed effect or cause. Cite a direct outcome and consider alternatives.");
    }
}

// Statements often mix attributed facts with interpretations. Record a small
// number of literal, whole-value matches without promoting a sentence or
// joining values from different records. Never export an unmatched value.
pub(super) fn scalar_mentions(claim: &mut Claim<'_>, originals: &Originals) {
    if claim.status == Supported || claim.text.contains(['<', '>']) || claim.text.contains("](") {
        return;
    }
    let mut remaining = 4;
    let mut visits = 128;
    // A named assertion belongs to its named path alone, even if the same
    // value happens to occur under another key or in a message string.
    let prose = MARKER.replace_all(claim.text, "\n");
    let prose = FIELD.replace_all(&prose, "\n");
    for id in &claim.records {
        let Some(row) = originals.get(id) else {
            continue;
        };
        let record = format!("E{id}");
        let mut stack = vec![(String::new(), &row.fields, 0)];
        while let Some((path, value, depth)) = stack.pop() {
            if visits == 0 || remaining == 0 {
                return;
            }
            visits -= 1;
            if let Some(map) = value.as_object() {
                if depth < 4 {
                    for (key, v) in map.iter().take(64).rev() {
                        if key.len() <= 64
                            && !key.is_empty()
                            && key
                                .chars()
                                .all(|ch| ch.is_alphanumeric() || "_.-".contains(ch))
                        {
                            stack.push((format!("{path}/{key}"), v, depth + 1));
                        }
                    }
                }
                continue;
            }
            let scalar = match value {
                Value::String(s)
                    if (4..=128).contains(&s.len())
                        && s.trim() == s
                        && !s.chars().any(char::is_control) =>
                {
                    s.to_owned()
                }
                Value::Number(n) if n.as_u64().is_some_and(|n| n >= 1000) => n.to_string(),
                _ => continue,
            };
            if path.is_empty() || !whole_literal(&prose, &scalar) {
                continue;
            }
            if claim.checks.iter().any(|check| {
                check["record"] == record
                    && check["field"]
                        .as_str()
                        .is_some_and(|field| crate::report_review::field_pointer(field) == path)
            }) {
                continue;
            }
            claim
                .checks
                .push(json!({"test":"scalar_mention","status":"match",
                "record":record,"field":path,"value":scalar}));
            remaining -= 1;
        }
    }
}

fn whole_literal(text: &str, literal: &str) -> bool {
    let word = |ch: char| ch.is_alphanumeric() || "_@-/".contains(ch);
    text.match_indices(literal).any(|(i, _)| {
        let before = &text[..i];
        let after = &text[i + literal.len()..];
        !before.ends_with(word)
            && !before.ends_with('.')
            && !after.starts_with(word)
            && !after.strip_prefix('.').is_some_and(|s| s.starts_with(word))
    })
}
