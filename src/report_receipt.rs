use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    projection::MAX_DECODE_JSON_PATHS,
    report_review::{
        EvidenceState, MAX_CHECKS, MECHANICAL_AUDIT_KEY, MechanicalReview, Request,
        ResolutionScope, ResolveCheck, WARNING_AUDIT_KEY, WarningAudit, citation_repair,
        decoder_applies, field_pointer, warning_args, warning_summary,
    },
    report_timeline::TimelineReview,
    state::State,
};

mod recheck;
mod recovery;

const MAX_REVIEWS: usize = 8;
pub(crate) const MAX_RESOLVE_CHECKS: usize = 4;
const MAX_FAILED_VALUE_BYTES: usize = 256;
const MAX_FAILED_SUMMARY_BYTES: usize = 6 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct ReviewRevision<'a> {
    pub(crate) draft_sha256: &'a str,
    pub(crate) scope_sha256: &'a str,
    pub(crate) rendered_sha256: &'a str,
    pub(crate) content_sha256: &'a str,
}

#[derive(Clone, Deserialize, Serialize)]
struct ReviewedDraft {
    draft_sha256: String,
    scope_sha256: String,
    rendered_sha256: String,
    #[serde(default)]
    content_sha256: String,
}

impl ReviewedDraft {
    fn new(revision: ReviewRevision<'_>) -> Self {
        Self {
            draft_sha256: revision.draft_sha256.to_owned(),
            scope_sha256: revision.scope_sha256.to_owned(),
            rendered_sha256: revision.rendered_sha256.to_owned(),
            content_sha256: revision.content_sha256.to_owned(),
        }
    }

    fn change(&self, revision: ReviewRevision<'_>) -> Option<&'static str> {
        if self.draft_sha256 != revision.draft_sha256 {
            Some("draft_changed")
        } else if self.scope_sha256 != revision.scope_sha256 {
            Some("review_scope_changed")
        } else if self.rendered_sha256 != revision.rendered_sha256 {
            Some("rendered_markdown_changed")
        } else {
            None
        }
    }

    fn revision(&self) -> ReviewRevision<'_> {
        ReviewRevision {
            draft_sha256: &self.draft_sha256,
            scope_sha256: &self.scope_sha256,
            rendered_sha256: &self.rendered_sha256,
            content_sha256: &self.content_sha256,
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
struct CheckLedger {
    latest_review: Option<ReviewedDraft>,
    checks: Vec<CheckHistory>,
}

#[derive(Deserialize, Serialize)]
struct CheckHistory {
    check_id: u64,
    record_id: i64,
    attempts: Vec<CheckAttempt>,
    resolutions: Vec<CheckResolution>,
}

#[derive(Deserialize, Serialize)]
struct CheckAttempt {
    draft_sha256: String,
    scope_sha256: String,
    rendered_sha256: String,
    #[serde(default)]
    content_sha256: String,
    evidence: Option<EvidenceState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compared_evidence: Option<EvidenceState>,
    checked_at: DateTime<Utc>,
    decode_json: Vec<String>,
    result: Value,
}

#[derive(Deserialize, Serialize)]
struct CheckResolution {
    draft_sha256: String,
    scope_sha256: String,
    rendered_sha256: String,
    resolved_at: DateTime<Utc>,
    reason: String,
    after_attempt: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<ResolutionScope>,
}

type Originals = BTreeMap<i64, EvidenceState>;

impl CheckAttempt {
    fn same_comparison(&self, result: &Value) -> bool {
        ["record_id", "field", "clock", "role", "expected"]
            .iter()
            .all(|&key| self.result.get(key) == result.get(key))
    }

    fn new(
        revision: ReviewRevision<'_>,
        originals: &Originals,
        decoders: &[String],
        result: Value,
    ) -> Self {
        Self {
            draft_sha256: revision.draft_sha256.to_owned(),
            scope_sha256: revision.scope_sha256.to_owned(),
            rendered_sha256: revision.rendered_sha256.to_owned(),
            content_sha256: revision.content_sha256.to_owned(),
            evidence: original(originals, &result["record_id"]).cloned(),
            compared_evidence: original(originals, &result["expected"]["evidence_id"]).cloned(),
            checked_at: Utc::now(),
            decode_json: decoders.to_owned(),
            result,
        }
    }

    fn applies(&self, revision: ReviewRevision<'_>, records: &Originals) -> bool {
        // The capture requires a fresh review for each raw draft. A field check
        // concerns the published text and evidence, even if trailing space changed.
        self.scope_sha256 == revision.scope_sha256
            && self.rendered_sha256 == revision.rendered_sha256
            && self.evidence.as_ref() == original(records, &self.result["record_id"])
            && self.compared_evidence.as_ref()
                == original(records, &self.result["expected"]["evidence_id"])
    }
}

fn original<'a>(records: &'a Originals, id: &Value) -> Option<&'a EvidenceState> {
    records.get(&id.as_i64()?)
}

impl CheckHistory {
    fn current(&self) -> &CheckAttempt {
        self.attempts.last().expect("saved check has an attempt")
    }

    fn resolution(
        &self,
        revision: ReviewRevision<'_>,
        evidence: &Originals,
    ) -> Option<&CheckResolution> {
        self.resolutions.last().filter(|resolution| {
            resolution.scope_sha256 == revision.scope_sha256
                && resolution.rendered_sha256 == revision.rendered_sha256
                && resolution.after_attempt == self.attempts.len()
                && (resolution.scope.is_none() || self.can_quote(revision, evidence))
        })
    }

    // Editing a citation or losing access to a record cannot resolve a
    // failed check. A replacement or a recorded qualification is required.
    fn pending(&self, revision: ReviewRevision<'_>, evidence: &Originals) -> bool {
        self.current().result["status"] != "match" && self.resolution(revision, evidence).is_none()
    }

    // A missing path can be corrected while keeping the claimed value. A
    // mistyped value can be corrected on the same field. Compare against the
    // first attempt so two successive edits cannot replace both operands.
    fn retains_comparison(&self, next: &Value) -> bool {
        let first = &self.attempts[0].result;
        let left = |row: &Value| row["field"].as_str().map(|s| field_pointer(s).into_owned());
        let a = &first["expected"];
        let b = &next["expected"];
        if first["clock"] != next["clock"]
            || a.is_object() != b.is_object()
            || a["evidence_id"] != b["evidence_id"]
        {
            return false;
        }
        left(first) == left(next) || a == b
    }

    fn replacement(&self) -> Value {
        let result = &self.current().result;
        let mut check = json!({"check_id":self.check_id, "evidence_id":self.record_id});
        for name in ["field", "clock", "role"] {
            if let Some(value) = result.get(name) {
                check[name] = value.clone();
            }
        }
        if result["expected"].is_object()
            || result["reason"] == "decode_json_required"
            || result["status"] == "missing_field"
        {
            check["equals"] = result["expected"].clone();
        }
        check
    }

    // Preserve explicit boundaries on either side, excluding unrelated preview
    // fields. A hint never changes an expectation or decodes data by itself.
    fn repair_decoders(&self) -> Vec<&str> {
        let attempt = self.current();
        let selectors = [
            &attempt.result["field"],
            &attempt.result["expected"]["field"],
        ];
        let mut decoders: Vec<_> = attempt
            .decode_json
            .iter()
            .map(String::as_str)
            .filter(|path| {
                selectors
                    .iter()
                    .any(|v| v.as_str().is_some_and(|field| decoder_applies(field, path)))
            })
            .collect();
        for path in attempt.result["decode_json_hints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !decoders.contains(&path) {
                decoders.push(path);
            }
        }
        decoders
    }

    fn retry_decoders(&self, evidence: &Originals) -> Option<Vec<&str>> {
        let attempt = self.current();
        if attempt.result["reason"] != "decode_json_required" {
            return None;
        }
        for id in [
            Some(self.record_id),
            attempt.result["expected"]["evidence_id"].as_i64(),
        ]
        .into_iter()
        .flatten()
        {
            if !evidence.get(&id).is_some_and(EvidenceState::is_verified) {
                return None;
            }
        }
        let paths = self.repair_decoders();
        (paths.len() <= MAX_DECODE_JSON_PATHS
            && paths
                .iter()
                .any(|path| !attempt.decode_json.iter().any(|old| old == path)))
        .then_some(paths)
    }

    fn check(&self, revision: ReviewRevision<'_>, evidence: &Originals, audit: bool) -> Value {
        let attempt = self.current();
        let mut item = attempt.result.clone();
        item["check_id"] = json!(self.check_id);
        item["checked_draft_sha256"] = json!(attempt.draft_sha256);
        item["checked_scope_sha256"] = json!(attempt.scope_sha256);
        item["checked_rendered_sha256"] = json!(attempt.rendered_sha256);
        item["checked_current_draft"] = json!(attempt.draft_sha256 == revision.draft_sha256);
        item["checked_current_revision"] = json!(attempt.applies(revision, evidence));
        if let Some(resolution) = self.resolution(revision, evidence) {
            item["observed_status"] = item["status"].clone();
            item["status"] = json!("resolved_unverified");
            item["resolution"] = json!(resolution);
        }
        if audit {
            item["attempts"] = json!(self.attempts);
            item["resolutions"] = json!(self.resolutions);
        }
        item
    }
}

impl CheckLedger {
    fn load(state: &State, path: &str) -> Result<Self> {
        let ledger: Self = state
            .report_review_checks(path)?
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        ensure!(
            ledger.checks.iter().all(|check| {
                check
                    .attempts
                    .last()
                    .is_some_and(|attempt| attempt.result.is_object())
            }),
            "Invalid report check journal"
        );
        Ok(ledger)
    }

    fn save(&self, state: &State, path: &str) -> Result<()> {
        state.save_report_review_checks(path, &serde_json::to_value(self)?)
    }

    fn check_mut(&mut self, id: u64) -> Result<&mut CheckHistory> {
        self.checks
            .iter_mut()
            .find(|check| check.check_id == id)
            .with_context(|| format!("Unknown report check {id}"))
    }

    fn failed(&self, revision: ReviewRevision<'_>, evidence: &Originals) -> Vec<Value> {
        self.checks.iter().filter(|check| {
            check.pending(revision, evidence)
        }).map(|check| {
            let result = &check.current().result;
            let mut failed = json!({"check_id":check.check_id,"record_id":check.record_id,
                "status":result["status"],"reason":result["reason"],
                "rendered_report_changed":check.current().rendered_sha256 != revision.rendered_sha256,
                "expected":result["expected"],"recovery":"replace_check_or_amend_draft_and_resolve_unverified"});
            for name in ["field", "clock", "role", "actual_origin"] {
                if let Some(value) = result.get(name) {
                    failed[name] = value.clone();
                }
            }
            for name in ["actual", "actual_json", "compared_actual", "compared_actual_json", "failed_side", "expected_type", "actual_type", "next_action"] {
                if let Some(actual) = result.get(name) {
                    if actual.to_string().len() <= MAX_FAILED_VALUE_BYTES {
                        failed[name] = actual.clone();
                    } else if matches!(name, "actual" | "actual_json" | "compared_actual" | "compared_actual_json") {
                        failed["actual_omitted_due_to_limit"] = json!(true);
                    }
                }
            }
            if failed.get("next_action").is_none() {
                failed["next_action"] = failed["recovery"].clone();
            }
            if crate::architecture::enabled("checks") {
                check.describe_failure(&mut failed, revision, evidence);
            }
            failed
        }).collect()
    }

    // Batch only identical decoder sets. Applying an additional decoder from
    // another check could change a string into an object on one side.
    fn retry_args(
        &self,
        revision: ReviewRevision<'_>,
        evidence: &Originals,
        path: &str,
        token: &str,
    ) -> Option<Value> {
        let mut pending = self
            .checks
            .iter()
            .filter(|check| check.pending(revision, evidence))
            .filter_map(|check| Some((check.check_id, check.retry_decoders(evidence)?)));
        let (first, paths) = pending.next()?;
        let ids: Vec<_> = std::iter::once(first)
            .chain(pending.filter_map(|(id, other)| (other == paths).then_some(id)))
            .take(MAX_CHECKS)
            .collect();
        Some(
            json!({"path":path,"snapshot":token,"expected_sha256":revision.draft_sha256,
            "retry_decode":ids, "decode_json":paths}),
        )
    }

    fn consider(
        &mut self,
        record_id: i64,
        check_id: Option<u64>,
        result: Value,
        revision: ReviewRevision<'_>,
        originals: &Originals,
        decoders: &[String],
    ) -> Result<(u64, bool)> {
        if let Some(id) = check_id {
            let history = self.check_mut(id)?;
            ensure!(
                history.pending(revision, originals),
                "Check {id} has no unresolved result to replace"
            );
            ensure!(
                history.record_id == record_id,
                "Replacement check {id} must still use [E{}]",
                history.record_id
            );
            if let Some(role) = history.current().result.get("role") {
                ensure!(
                    *role == result["role"],
                    "Replacement check {id} must keep role {role}. If the claim was withdrawn, amend the report and resolve the check."
                );
            }
            ensure!(
                history.retains_comparison(&result),
                "Check {id} changed the comparison. Keep the original field or expected value and the same evidence."
            );
            if history.current().result == result
                && history.current().decode_json == decoders
                && history.current().applies(revision, originals)
            {
                return Ok((id, false));
            }
            history
                .attempts
                .push(CheckAttempt::new(revision, originals, decoders, result));
            return Ok((id, true));
        }
        if let Some(existing) = self.checks.iter_mut().find(|check| {
            let prior = check.current();
            // Line positions and literal gaps can change while the comparison
            // stays the same. Keep a new attempt under its original ID.
            check.record_id == record_id
                && prior.decode_json == decoders
                && (prior.result == result
                    || (prior.result["status"] == "match"
                        && result["status"] == "match"
                        && prior.same_comparison(&result)))
        }) {
            if !existing.current().applies(revision, originals) {
                existing
                    .attempts
                    .push(CheckAttempt::new(revision, originals, decoders, result));
                return Ok((existing.check_id, true));
            }
            return Ok((existing.check_id, false));
        }
        // Bound the whole journal by serialized size when saving. The number
        // that fits on a response page must not limit the checks we enforce.
        let check_id = self.checks.len() as u64 + 1;
        self.checks.push(CheckHistory {
            check_id,
            record_id,
            resolutions: Vec::new(),
            attempts: vec![CheckAttempt::new(revision, originals, decoders, result)],
        });
        Ok((check_id, true))
    }

    fn resolve(
        &mut self,
        inputs: &[ResolveCheck],
        revision: ReviewRevision<'_>,
        evidence: &BTreeMap<i64, EvidenceState>,
    ) -> Result<Vec<Value>> {
        let mut ids = BTreeSet::new();
        let mut resolved = Vec::with_capacity(inputs.len());
        ensure!(
            inputs.len() <= MAX_RESOLVE_CHECKS,
            "Resolve at most {MAX_RESOLVE_CHECKS} checks per request"
        );
        for item in inputs {
            let id = item.check_id;
            ensure!(ids.insert(id), "Resolve each check only once per request");
            let reason = item.reason.trim();
            ensure!(
                (1..=512).contains(&reason.len()),
                "An unverified resolution requires a reason of 1–512 bytes"
            );
            let history = self.check_mut(id)?;
            ensure!(
                history.pending(revision, evidence),
                "Check {id} has no unresolved result"
            );
            if item.scope.is_some() {
                ensure!(
                    history.can_quote(revision, evidence),
                    "Check {id} has no eligible quote on this revision. Correct the check or amend the claim."
                );
            } else {
                ensure!(
                    history.current().rendered_sha256 != revision.rendered_sha256
                        && history.current().content_sha256 != revision.content_sha256,
                    "Amend the rendered report to remove or qualify the unsupported claim before resolving check {id} as unverified. Citation or whitespace changes alone do not qualify."
                );
            }
            let prior = &history.current().result;
            ensure!(
                history.record_id == item.evidence_id
                    && prior["field"] == json!(item.field)
                    && prior["clock"] == json!(item.clock),
                "Check {id} must identify [E{}] and its exact field or clock. Copy the failed check target.",
                history.record_id
            );
            let cited = crate::report::Citations::scan(reason).ids.evidence;
            ensure!(
                cited.is_empty() || cited.contains(&history.record_id),
                "The reason for check {id} cites other evidence without [E{}]. Explain the change to this claim.",
                history.record_id
            );
            ensure!(
                history.retry_decoders(evidence).is_none(),
                "Check {id} can be verified against the cited original. Copy retry_decode next_args before considering a qualification."
            );
            history.resolutions.push(CheckResolution {
                draft_sha256: revision.draft_sha256.to_owned(),
                scope_sha256: revision.scope_sha256.to_owned(),
                rendered_sha256: revision.rendered_sha256.to_owned(),
                resolved_at: Utc::now(),
                reason: reason.to_owned(),
                after_attempt: history.attempts.len(),
                scope: item.scope,
            });
            resolved.push(history.check(revision, evidence, false));
        }
        Ok(resolved)
    }
}

#[derive(Default)]
pub(crate) struct Reviews {
    captures: VecDeque<Capture>,
}

#[derive(Clone)]
struct Capture {
    session: String,
    token: String,
    request: Request,
    revision: ReviewedDraft,
    next_offset: Option<usize>,
    last_offset: usize,
    page: Value,
    missing_citations: Vec<String>,
    citation_warnings: Option<Arc<WarningAudit>>,
    evidence: BTreeMap<i64, EvidenceState>,
    finding_records: BTreeMap<i64, Vec<i64>>,
    timeline: TimelineReview,
    indexed_sources: Option<Value>,
    query_scope: Option<Value>,
    identifier_review: Option<Value>,
    claim_review: Value,
    finding_link_review: Option<Value>,
    checked_at: Option<DateTime<Utc>>,
    invalidated: bool,
}

#[derive(Serialize)]
pub(crate) struct Receipt<'a> {
    draft_sha256: &'a str,
    scope_sha256: &'a str,
    reviewed_markdown_sha256: &'a str,
    completed_at: DateTime<Utc>,
    check_count: usize,
    current_check_count: usize,
    current_passed_checks: usize,
    checks: Vec<Value>,
    decode_json: Vec<String>,
    unverified_at_review: usize,
    coverage: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    query_scope: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identifier_review: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding_link_review: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    field_literal_review: Option<Value>,
    timeline: &'a TimelineReview,
    #[serde(skip_serializing_if = "Option::is_none")]
    no_field_checks_reason: Option<&'a str>,
    resolved_unverified_checks: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    quote_warning: Option<Value>,
    narrative_assessed_by_core: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    citation_warnings: Option<&'a WarningAudit>,
    #[serde(skip)]
    evidence: &'a BTreeMap<i64, EvidenceState>,
}

impl Receipt<'_> {
    pub(crate) fn reviewed_original(&self, id: i64) -> Result<&EvidenceState> {
        self.evidence.get(&id).with_context(|| {
            format!("Original state for [E{id}] is missing from review. Review the draft again.")
        })
    }
}

impl Reviews {
    pub(crate) fn page(
        &mut self,
        state: &State,
        session: &str,
        mut request: Request,
        revision: ReviewRevision<'_>,
        read: impl FnMut(Request) -> Result<Value>,
    ) -> Result<Value> {
        let mut read = read;
        request.validate_draft_sha256(revision.draft_sha256)?;
        if let Some(reason) = &mut request.no_field_checks_reason {
            *reason = reason.trim().to_owned();
            ensure!(
                (1..=512).contains(&reason.len()),
                "Explain why there are no checkable record fields in 1–512 UTF-8 bytes."
            );
        }
        let offset = request.offset.unwrap_or_default();
        let path = request.path.clone();
        let mut ledger = CheckLedger::load(state, &path)?;
        let token = request.snapshot.take();
        let current = self.captures.iter().find(|item| {
            item.session == session
                && item.request.path == path
                && !item.invalidated
                && item.revision.change(revision).is_none()
        });
        // Plain path + checks works both before and after the model opens a
        // review. Keep exact replays idempotent and replacements explicit.
        if token.is_none()
            && !request.restart
            && !request.checks.is_empty()
            && request.checks.iter().all(|check| check.check_id.is_none())
            && request.resolve_checks.is_empty()
            && request.no_field_checks_reason.is_none()
            && request.fields.is_none()
            && request.offset.is_none()
            && current.is_some_and(|old| {
                old.request.checks != request.checks
                    || old.request.decode_json != request.decode_json
            })
        {
            request.add_checks = true;
        }
        if token.is_some() || request.add_checks || !request.resolve_checks.is_empty() {
            ensure!(
                !request.restart,
                "Restart without a previous snapshot or offset"
            );
            let capture = self.captures.iter_mut().find(|item| {
                item.session == session
                    && item.request.path == path
                    && token.as_deref().is_none_or(|token| item.token == token)
            });
            let Some(capture) = capture else {
                return Ok(restart_page(
                    &path,
                    revision,
                    &ledger,
                    "snapshot_unavailable",
                ));
            };
            if let Some(reason) = capture.revision.change(revision) {
                return Ok(restart_page(&path, revision, &ledger, reason));
            }
            if capture.invalidated {
                return Ok(restart_page(&path, revision, &ledger, "evidence_changed"));
            }
            if request.recheck {
                return capture.recheck(state, request, ledger, read);
            }
            if !request.retry_decode.is_empty() {
                ensure!(
                    request.retry_decode.len() <= MAX_CHECKS,
                    "Retry at most {MAX_CHECKS} checks"
                );
                for &id in &request.retry_decode {
                    let history = ledger.check_mut(id)?;
                    ensure!(
                        history.pending(revision, &capture.evidence)
                            && history
                                .retry_decoders(&capture.evidence)
                                .is_some_and(|paths| paths == request.decode_json),
                        "Check {id} no longer has these pending JSON boundaries. Send only path for current next_args."
                    );
                    request
                        .checks
                        .push(serde_json::from_value(history.replacement())?);
                }
                request.add_checks = true;
            }
            if !request.resolve_checks.is_empty() {
                ensure!(
                    !request.add_checks
                        && request.checks.is_empty()
                        && request.fields.is_none()
                        && request.decode_json.is_empty()
                        && request.offset.is_none(),
                    "Resolve checks using the current draft path and resolve_checks"
                );
                let resolved =
                    ledger.resolve(&request.resolve_checks, revision, &capture.evidence)?;
                if request
                    .resolve_checks
                    .iter()
                    .any(|item| item.scope.is_some())
                {
                    ensure!(
                        token.is_some() && request.expected_sha256.is_some(),
                        "Copy the complete quote acknowledgement with its snapshot and draft SHA-256."
                    );
                    if !capture.verify_quotes(request, &ledger, read)? {
                        capture.invalidated = true;
                        return Ok(restart_page(
                            &path,
                            revision,
                            &CheckLedger::load(state, &path)?,
                            "evidence_changed",
                        ));
                    }
                }
                ledger.save(state, &path)?;
                let mut page = capture.response(&ledger);
                page["resolved_checks"] = json!(resolved);
                return Ok(page);
            }
            if request.add_checks {
                crate::report_review::validate_check_batch(request.checks.len(), true)?;
                let mut replacements = BTreeSet::new();
                let mut changed = Vec::new();
                for check in &request.checks {
                    if let Some(id) = check.check_id {
                        ensure!(
                            replacements.insert(id),
                            "Replace each failed check only once per request"
                        );
                        let prior = ledger.check_mut(id)?;
                        ensure!(
                            prior.pending(revision, &capture.evidence),
                            "Check {id} has no unresolved result to replace"
                        );
                        ensure!(
                            prior.record_id == check.evidence_id,
                            "Replacement check {id} must still use [E{}]",
                            prior.record_id
                        );
                        if !prior.retains_comparison(&check.comparison()) {
                            changed.push(id);
                        }
                    }
                }
                ensure!(
                    changed.is_empty(),
                    "Checks {changed:?} change the original comparison. No changes saved. Correct a field with the original equals, or correct equals on the original field. Keep clocks and record pairs. Add different claims without check_id. For withdrawn claims, amend the report and use resolve_checks."
                );
                let decoders = request.decode_json.clone();
                let mut page = read(request)?;
                capture.validate_page(&page)?;
                let originals = reviewed_records(&page)?;
                if page["unresolved_citations"] != 0
                    || originals
                        .iter()
                        .any(|(id, original)| capture.evidence.get(id) != Some(original))
                {
                    capture.invalidated = true;
                    let (written, evaluated) = read_checks(
                        &mut ledger,
                        &mut page,
                        revision,
                        &decoders,
                        CheckMode::Failures,
                    )?;
                    ensure!(
                        evaluated == replacements,
                        "Check results did not include the requested replacements"
                    );
                    if written > 0 {
                        ledger.save(state, &path)?;
                    }
                    return Ok(restart_page(&path, revision, &ledger, "evidence_changed"));
                }
                let prior_count = ledger.checks.len();
                let (written, evaluated) =
                    read_checks(&mut ledger, &mut page, revision, &decoders, CheckMode::All)?;
                ensure!(
                    evaluated == replacements,
                    "Check results did not include the requested replacements"
                );
                if written > 0 {
                    ledger.save(state, &path)?;
                }
                page["added_checks"] = json!(ledger.checks.len() - prior_count);
                page["updated_checks"] = json!(written - (ledger.checks.len() - prior_count));
                capture.decorate(&mut page, &ledger);
                return Ok(page);
            }
            if offset != capture.last_offset {
                let next = capture.next_offset.context(
                    "No more review previews. Resume with the draft path to see the review status.",
                )?;
                ensure!(
                    next == offset,
                    "Copy preview_next_args with the same snapshot and offset {next}."
                );
                let mut page_request = capture.request.clone();
                page_request.offset = Some(offset);
                let mut staged = capture.clone();
                let written = staged.accept(offset, read(page_request)?, &mut ledger)?;
                if written > 0 {
                    ledger.save(state, &path)?;
                }
                *capture = staged;
            }
            return Ok(capture.response(&ledger));
        }
        ensure!(
            request.checks.iter().all(|check| check.check_id.is_none()),
            "Use add_checks to replace an existing check"
        );
        ensure!(
            offset == 0,
            "Start report_review with the draft path. Optional preview pages use preview_next_args."
        );
        // A reason is an explicit decision about this draft and its cited
        // evidence. Reinspect the current revision instead of reusing a page.
        if !request.restart
            && request.no_field_checks_reason.is_none()
            && let Some(old) = current
        {
            ensure!(
                (request.checks.is_empty() || request.checks == old.request.checks)
                    && (request.fields.is_none() || request.fields == old.request.fields)
                    && (request.decode_json.is_empty()
                        || request.decode_json == old.request.decode_json),
                "Resume report_review with the draft path or restart with different preview options"
            );
            let mut page = old.response(&ledger);
            page["resumed"] = json!(true);
            return Ok(page);
        }
        let recovery = if request.restart {
            Some("requested_restart")
        } else {
            ledger
                .latest_review
                .as_ref()
                .map(|prior| prior.change(revision).unwrap_or("snapshot_unavailable"))
        };
        request.restart = false;
        let mut inspection = request.clone();
        inspection.verify_all = true;
        let page = read(inspection)?;
        let mut capture = Capture {
            session: session.to_owned(),
            token: crate::core::secret()?,
            request,
            revision: ReviewedDraft::new(revision),
            next_offset: None,
            last_offset: 0,
            page: Value::Null,
            missing_citations: Vec::new(),
            citation_warnings: None,
            evidence: BTreeMap::new(),
            finding_records: BTreeMap::new(),
            timeline: TimelineReview::default(),
            indexed_sources: None,
            query_scope: None,
            identifier_review: None,
            claim_review: Value::Null,
            finding_link_review: None,
            checked_at: None,
            invalidated: false,
        };
        capture.accept(offset, page, &mut ledger)?;
        ledger.latest_review = Some(capture.revision.clone());
        ledger.save(state, &path)?;
        self.captures
            .retain(|old| old.session != session || old.request.path != path);
        if self.captures.len() == MAX_REVIEWS {
            self.captures.pop_front();
        }
        let mut page = capture.response(&ledger);
        page["resumed"] = json!(false);
        if let Some(reason) = recovery
            && !capture.invalidated
        {
            page["recovery_reason"] = json!(reason);
        }
        self.captures.push_back(capture);
        Ok(page)
    }

    pub(crate) fn changed(&mut self, path: &str, draft_sha256: &str) {
        self.captures
            .retain(|item| item.request.path != path || item.revision.draft_sha256 == draft_sha256);
    }

    pub(crate) fn completed(
        &self,
        state: &State,
        session: &str,
        path: &str,
        revision: ReviewRevision<'_>,
    ) -> Result<Receipt<'_>> {
        let capture = self
            .captures
            .iter()
            .find(|item| item.session == session && item.request.path == path)
            .context("Complete report_review for the current draft before publishing.")?;
        ensure!(
            capture.revision.draft_sha256 == revision.draft_sha256
                && capture.revision.scope_sha256 == revision.scope_sha256,
            "The report draft or its cited Findings changed since review. Review it again before publishing."
        );
        ensure!(
            capture.revision.rendered_sha256 == revision.rendered_sha256,
            "The rendered Markdown changed since review. Review it again before publishing."
        );
        let ledger = CheckLedger::load(state, path)?;
        let matched = capture.matched_fields(&ledger).records;
        if let Some(reason) = capture.publication_blocker(&ledger, &matched) {
            anyhow::bail!(reason);
        }
        let checks: Vec<_> = ledger
            .checks
            .iter()
            .map(|check| check.check(revision, &capture.evidence, true))
            .collect();
        let current = checks
            .iter()
            .filter(|check| check["checked_current_revision"] == true);
        let current_check_count = current.clone().count();
        let current_passed_checks = current.filter(|check| check["status"] == "match").count();
        let decoders: BTreeSet<_> = capture
            .request
            .decode_json
            .iter()
            .cloned()
            .chain(ledger.checks.iter().flat_map(|item| {
                item.attempts
                    .iter()
                    .flat_map(|attempt| attempt.decode_json.iter().cloned())
            }))
            .collect();
        let checked_at = capture.checked_at.context("Missing mechanical review")?;
        let completed_at = ledger
            .checks
            .iter()
            .flat_map(|item| {
                item.attempts
                    .iter()
                    .map(|attempt| attempt.checked_at)
                    .chain(
                        item.resolutions
                            .iter()
                            .map(|resolution| resolution.resolved_at),
                    )
            })
            .fold(checked_at, |latest, value| latest.max(value));
        Ok(Receipt {
            draft_sha256: &capture.revision.draft_sha256,
            scope_sha256: &capture.revision.scope_sha256,
            reviewed_markdown_sha256: &capture.revision.rendered_sha256,
            completed_at,
            check_count: checks.len(),
            current_check_count,
            current_passed_checks,
            checks,
            decode_json: decoders.into_iter().collect(),
            unverified_at_review: capture.unverified_at_review(),
            coverage: capture.coverage(&ledger, &matched),
            query_scope: capture.query_scope.as_ref(),
            identifier_review: capture.identifier_review.as_ref(),
            finding_link_review: capture.finding_link_review.as_ref(),
            field_literal_review: capture.field_literal_review(&ledger),
            timeline: &capture.timeline,
            no_field_checks_reason: capture.field_exception(&matched),
            resolved_unverified_checks: ledger
                .checks
                .iter()
                .filter(|check| check.resolution(revision, &capture.evidence).is_some())
                .count(),
            quote_warning: capture.quote_warning(&ledger),
            narrative_assessed_by_core: false,
            citation_warnings: capture.citation_warnings.as_deref(),
            evidence: &capture.evidence,
        })
    }
}

// Only pass current matches against verified originals. Rebuild the same
// summary at publication because either side of a comparison may have changed.
#[derive(Default)]
pub(crate) struct FieldMatches {
    records: BTreeSet<i64>,
    selectors: BTreeSet<String>,
    comparisons: usize,
}

impl FieldMatches {
    pub(crate) fn include(&mut self, check: &Value) {
        if !check["field"].is_string() {
            return;
        }
        self.comparisons += 1;
        for (id, operand) in [
            (&check["record_id"], check),
            (&check["expected"]["evidence_id"], &check["expected"]),
        ] {
            if let (Some(id), Some(field)) = (id.as_i64(), operand["field"].as_str()) {
                self.records.insert(id);
                self.selectors.insert(field_pointer(field).into_owned());
            }
        }
    }

    pub(crate) fn summary(&self, cited: usize, verified: usize) -> Value {
        let names: Vec<_> = self
            .selectors
            .iter()
            .filter(|s| s.len() <= 80 && !s.chars().any(char::is_control))
            .take(6)
            .collect();
        json!({
            "cited_records": cited,
            "originals_verified": verified,
            "matched_field_checks": self.comparisons,
            "records_with_field_matches": self.records.len(),
            "matched_selectors": names,
            "selectors_omitted": self.selectors.len() - names.len(),
            "narrative_assessed_by_core": false
        })
    }
}

impl Capture {
    // A clock, a cached excerpt, and a check on an earlier draft cannot
    // establish the value of a field in a currently verified original.
    fn matched_fields(&self, ledger: &CheckLedger) -> FieldMatches {
        let mut matched = FieldMatches::default();
        for history in &ledger.checks {
            let attempt = history.current();
            let result = &attempt.result;
            if result["field"].is_string()
                && result["status"] == "match"
                && result["content_origin"] == "verified_original"
                && attempt.applies(self.revision.revision(), &self.evidence)
                && attempt
                    .evidence
                    .as_ref()
                    .is_some_and(EvidenceState::is_verified)
                && attempt
                    .compared_evidence
                    .as_ref()
                    .is_none_or(EvidenceState::is_verified)
            {
                matched.include(result);
            }
        }
        matched
    }

    fn field_exception(&self, matched: &BTreeSet<i64>) -> Option<&str> {
        // A later add_checks can supersede the original explanation.
        self.request.no_field_checks_reason.as_deref().filter(|_| {
            matched.is_empty() && self.evidence.values().any(EvidenceState::is_verified)
        })
    }

    // Preview pages advance sequentially. Count what Core returned, without
    // claiming the model read it or verified the narrative.
    fn field_literal_review(&self, ledger: &CheckLedger) -> Option<Value> {
        let mut candidates = Vec::new();
        let mut total = 0;
        for check in &ledger.checks {
            let attempt = check.current();
            let row = &attempt.result;
            let Some(gaps) = row.get("literal_gaps") else {
                continue;
            };
            if row["content_origin"] != "verified_original"
                || !attempt.applies(self.revision.revision(), &self.evidence)
            {
                continue;
            }
            total += gaps["total"].as_u64()?;
            for (index, position) in gaps["items"].as_array()?.iter().enumerate() {
                // Prefer table rows and one example per check before repeats.
                let rank = (position["table_row"] != true, index);
                candidates.push((rank, check, position));
            }
        }
        if total == 0 {
            return None;
        }
        candidates.sort_by_key(|(rank, ..)| *rank);
        let mut items = Vec::new();
        let mut remaining = 1536;
        for (_, check, position) in candidates.into_iter().take(8) {
            let row = &check.current().result;
            let mut item = position.clone();
            item["record_id"] = json!(check.record_id);
            item["check_id"] = json!(check.check_id);
            for key in ["field", "expected"] {
                if row[key].to_string().len() <= 96 {
                    item[key] = row[key].clone();
                }
            }
            let len = item.to_string().len() + 1;
            if len <= remaining {
                items.push(item);
                remaining -= len;
            }
        }
        Some(
            json!({"total":total,"items":items,"omitted":total-items.len() as u64,
            "advisory":true,"guidance":"Matched strings absent verbatim from direct record citation lines. Compare the specific claims with the verified values. An omission or paraphrase alone is not an error."}),
        )
    }

    fn coverage(&self, ledger: &CheckLedger, original_records: &BTreeSet<i64>) -> Value {
        let items = self.page["review_items"].as_u64();
        // Count only matches for this version of the draft, Findings and
        // originals. A comparison checks both values but is one comparison.
        let revision = self.revision.revision();
        let mut records = BTreeSet::new();
        // A literal key and its JSON Pointer are one field. Preserve the
        // first spelling for display without changing the recorded checks.
        let mut fields = BTreeMap::new();
        let mut other_fields = BTreeSet::new();
        let mut by_record = BTreeMap::<i64, BTreeMap<_, &str>>::new();
        let mut timestamps = 0;
        let mut comparisons = 0;
        // Count records, not replays or alternate spellings of a path. Role
        // labels belong to the investigator. Equal values alone do not assign
        // roles or establish identity across sources.
        let mut roles = BTreeMap::<&str, BTreeSet<i64>>::new();
        let mut absent_literals = Vec::new();
        let mut absent_count = 0;
        let mut links = BTreeSet::new();
        for check in &ledger.checks {
            let attempt = check.current();
            let result = &attempt.result;
            if !attempt.applies(revision, &self.evidence) || result["status"] != "match" {
                continue;
            }
            records.insert(check.record_id);
            if let Some(clock) = result["clock"].as_str() {
                timestamps += usize::from(clock != "timestamp_basis");
            }
            if let Some(field) = result["field"].as_str() {
                let key = result["resolved_field"].as_str().unwrap_or(field);
                let field = *fields.entry(field_pointer(field)).or_insert(field);
                if original_records.contains(&check.record_id)
                    && result["matches_original_time"] != true
                {
                    by_record
                        .entry(check.record_id)
                        .or_default()
                        .entry(field_pointer(key))
                        .or_insert(field);
                    other_fields.insert(field);
                    if let Some(role) = result["role"].as_str() {
                        roles.entry(role).or_default().insert(check.record_id);
                        if result["role_literal_in_cited_line"] == false {
                            absent_count += 1;
                            if absent_literals.len() < 4 {
                                absent_literals.push(json!({"check_id":check.check_id,
                                    "record_id":check.record_id,"role":role}));
                            }
                        }
                    }
                }
            }
            if let Some(other) = result["expected"]["evidence_id"].as_i64() {
                records.insert(other);
                comparisons += usize::from(other != check.record_id);
                if other != check.record_id
                    && original_records.contains(&check.record_id)
                    && original_records.contains(&other)
                    && result["matches_original_time"] != true
                    && result["compared_matches_original_time"] != true
                {
                    links.insert((check.record_id.min(other), check.record_id.max(other)));
                }
                if let Some(field) = result["expected"]["field"].as_str() {
                    let key = result["compared_resolved_field"].as_str().unwrap_or(field);
                    let field = *fields.entry(field_pointer(field)).or_insert(field);
                    if original_records.contains(&other)
                        && result["compared_matches_original_time"] != true
                    {
                        by_record
                            .entry(other)
                            .or_default()
                            .entry(field_pointer(key))
                            .or_insert(field);
                        other_fields.insert(field);
                    }
                }
            }
        }
        let mut coverage = json!({
            "evidence_records_located": self.evidence.len(),
            "verified_original_records": self.evidence.len() - self.unverified_at_review(),
            "records_with_verified_field_matches": original_records.len(),
            "preview_items_total": items,
            "preview_items_returned": self.next_offset.map(|n| n as u64).or(items),
            "matches_at_review":{
                "records":records.len(), "distinct_field_selectors":fields.len(),
                "timestamp_checks":timestamps, "cross_record_comparisons":comparisons,
            },
        });
        // One field check can be shared by many Findings. Show how much
        // remains unchecked even if every Finding links to that one record.
        if self.evidence.values().any(EvidenceState::is_verified) {
            let counts = |ids: Option<&[i64]>| {
                let includes = |id: &i64| ids.is_none_or(|ids| ids.contains(id));
                let count = |role: &str| {
                    roles.get(role).map_or(0, |records| {
                        records.iter().filter(|id| includes(id)).count()
                    })
                };
                json!({
                    "actor":count("actor"),"target":count("target"),"outcome":count("outcome"),
                    "compared_pairs":links.iter().filter(|(a,b)| includes(a) && includes(b)).count()
                })
            };
            let examples = self
                .finding_records
                .iter()
                .take(5)
                .map(|(id, ids)| {
                    let mut item = counts(Some(ids));
                    item["finding"] = json!(format!("F{id}"));
                    item["records"] = json!(ids.len());
                    item
                })
                .collect::<Vec<_>>();
            coverage["claim_checks_at_review"] = json!({
                "totals":counts(None),
                "finding_examples":examples,"findings_omitted":self.finding_records.len() - examples.len(),
                "role_meaning_assessed_by_core":false
            });
            if absent_count > 0 {
                coverage["claim_checks_at_review"]["role_literals_not_in_cited_lines"] =
                    json!({"total":absent_count,"examples":absent_literals});
            }
            let missing = self
                .evidence
                .iter()
                .filter(|(id, state)| state.is_verified() && !by_record.contains_key(id));
            let mut gaps = Vec::new();
            let mut gap_count = 0;
            for (finding, ids) in &self.finding_records {
                let checked = ids.iter().filter(|id| by_record.contains_key(id)).count();
                if checked < ids.len() {
                    gap_count += 1;
                    if gaps.len() < 5 {
                        gaps.push(json!({"finding":format!("F{finding}"),"matched":checked,"linked":ids.len(),
                            "unchecked":ids.iter().filter(|id| !by_record.contains_key(id)).take(3).map(|id|format!("E{id}")).collect::<Vec<_>>()}));
                    }
                }
            }
            // Aggregate coverage can hide a record where only a single
            // label was checked. Show the exact selector without inferring
            // any field's meaning or treating a count as a quality score.
            let single = by_record.iter().filter(|(_, fields)| fields.len() == 1);
            let examples = single
                .clone()
                .filter_map(|(id, fields)| {
                    let field = fields.values().next()?;
                    (field.len() <= 48 && !field.chars().any(char::is_control))
                        .then(|| json!({"ref":format!("E{id}"),"field":field}))
                })
                .take(5)
                .collect::<Vec<_>>();
            coverage["fields_except_original_time"] = json!({
                "single_selector_records":single.count(), "single_selector_examples":examples,
                "verified_records_checked":by_record.len(),
                "verified_records_unchecked":missing.clone().count(),
                "unchecked_examples":missing.take(5).map(|(id,_)| format!("E{id}")).collect::<Vec<_>>(),
                "distinct_selectors":other_fields.len(),
                "selector_examples":other_fields.iter().filter(|s| s.len() <= 48 && !s.chars().any(char::is_control)).take(4).collect::<Vec<_>>(),
                "findings_with_gaps":gap_count,"examples":gaps,
            });
        }
        if !self.finding_records.is_empty() {
            let uncovered = self
                .finding_records
                .iter()
                .filter(|(_, ids)| ids.iter().all(|id| !original_records.contains(id)))
                .map(|(id, _)| format!("F{id}"))
                .collect::<Vec<_>>();
            coverage["findings_without_linked_field_matches"] = json!({
                "count":uncovered.len(), "examples":uncovered.iter().take(8).collect::<Vec<_>>()
            });
        }
        if let Some(sources) = &self.indexed_sources {
            coverage["indexed_sources_at_review"] = sources.clone();
        }
        coverage
    }

    fn validate_page(&self, page: &Value) -> Result<()> {
        ensure!(
            page["draft_sha256"] == self.revision.draft_sha256
                && page["review_scope_sha256"] == self.revision.scope_sha256,
            "Cited Findings changed during review. Restart report_review from offset zero."
        );
        ensure!(
            page["reviewed_markdown_sha256"] == self.revision.rendered_sha256,
            "The rendered Markdown changed during review. Restart report_review from offset zero."
        );
        Ok(())
    }

    fn accept(
        &mut self,
        offset: usize,
        mut page: Value,
        ledger: &mut CheckLedger,
    ) -> Result<usize> {
        self.validate_page(&page)?;
        let next_offset = page["next_offset"]
            .as_u64()
            .map(usize::try_from)
            .transpose()?;
        ensure!(
            next_offset.is_none_or(|next| next > offset),
            "Invalid report review continuation"
        );
        let verification = page
            .as_object_mut()
            .and_then(|page| page.remove(MECHANICAL_AUDIT_KEY));
        let mut written = 0;
        let checks = if self.checked_at.is_none() {
            let verified: MechanicalReview =
                serde_json::from_value(verification.context("Missing mechanical review")?)?;
            self.evidence = verified.evidence;
            self.finding_records = verified.finding_records;
            self.timeline = verified.timeline;
            self.indexed_sources = verified.indexed_sources;
            self.query_scope = verified.query_scope;
            self.identifier_review = verified.identifier_review;
            self.claim_review = verified.claim_review;
            self.finding_link_review = verified.finding_link_review;
            self.missing_citations = verified.missing;
            self.checked_at = Some(Utc::now());
            verified.checks
        } else {
            None
        };
        // Preview cards read the originals independently, including on later pages.
        self.invalidated |= self.changed_originals(&page)?;
        if let Some(mut checks) = checks {
            self.invalidated |= self.changed_originals(&checks)?;
            let (count, replacements) = read_checks(
                ledger,
                &mut checks,
                self.revision.revision(),
                &self.request.decode_json,
                if self.invalidated {
                    CheckMode::Failures
                } else {
                    CheckMode::All
                },
            )?;
            ensure!(
                replacements.is_empty(),
                "Use add_checks to replace an unresolved check"
            );
            written = count;
        }
        if let Some(audit) = page
            .as_object_mut()
            .and_then(|page| page.remove(WARNING_AUDIT_KEY))
        {
            self.citation_warnings = Some(Arc::new(serde_json::from_value(audit)?));
        }
        self.next_offset = next_offset;
        self.last_offset = offset;
        self.page = page;
        Ok(written)
    }

    fn changed_originals(&self, page: &Value) -> Result<bool> {
        if page["items"].as_array().into_iter().flatten().any(|item| {
            item["status"] == "not_found"
                && !self
                    .missing_citations
                    .iter()
                    .any(|id| item["citation"] == *id)
        }) {
            return Ok(true);
        }
        Ok(reviewed_records(page)?
            .iter()
            .any(|(id, original)| self.evidence.get(id) != Some(original)))
    }

    fn publication_blocker(
        &self,
        ledger: &CheckLedger,
        matched: &BTreeSet<i64>,
    ) -> Option<&'static str> {
        if self.invalidated || self.checked_at.is_none() {
            return Some("Evidence changed or is unchecked. Restart report_review.");
        }
        if ledger
            .checks
            .iter()
            .any(|check| check.pending(self.revision.revision(), &self.evidence))
        {
            return Some("Resolve failed checks in report_review before publishing.");
        }
        if !self.missing_citations.is_empty() || self.blocking_warnings() > 0 {
            return Some("Resolve citation issues in report_review before publishing.");
        }
        if self.timeline.mismatched > 0 {
            return Some(
                "Timeline timestamps disagree with cited records. Verify the entire claim against each record, correct or withdraw unsupported claims and review again.",
            );
        }
        if self.claim_review["blocking"].as_u64().unwrap_or(0) > 0 {
            return Some(if crate::architecture::enabled("gate") {
                "A direct claim conflicts with its cited evidence, clock or saved count. Correct the statement or its citation and review the draft again."
            } else {
                "A direct claim conflicts with its cited original or clock. Correct the statement or its citation and review the draft again."
            });
        }
        if matched.is_empty()
            && self.evidence.values().any(EvidenceState::is_verified)
            && self.request.no_field_checks_reason.is_none()
        {
            return Some(
                "No fields matched verified originals. Use report_review with add_checks and checks, or explain why none apply in no_field_checks_reason.",
            );
        }
        None
    }

    fn response(&self, ledger: &CheckLedger) -> Value {
        if self.invalidated {
            return restart_page(
                &self.request.path,
                self.revision.revision(),
                ledger,
                "evidence_changed",
            );
        }
        let mut page = self.page.clone();
        // The preview request retains the initial check expressions. Replacements
        // live in the journal, so never replay a superseded mismatch on resume.
        for item in page["items"].as_array_mut().into_iter().flatten() {
            let Some(id) = record_id(item) else { continue };
            let Some(rows) = item.get_mut("checks").and_then(Value::as_array_mut) else {
                continue;
            };
            // Retain the card's original space allowance with a small margin for
            // corrections. Added checks can otherwise grow an already full page.
            let mut budget = Value::Array(std::mem::take(rows)).to_string().len() + 64;
            for check in ledger.checks.iter().filter(|check| {
                check.record_id == id
                    && check
                        .current()
                        .applies(self.revision.revision(), &self.evidence)
            }) {
                let mut row = check.current().result.clone();
                if check
                    .resolution(self.revision.revision(), &self.evidence)
                    .is_some_and(|resolution| resolution.scope.is_some())
                {
                    row["observed_status"] = row["status"].clone();
                    row["status"] = json!("resolved_unverified");
                    row.as_object_mut().unwrap().remove("next_action");
                }
                let fields = row.as_object_mut().expect("journal check is an object");
                fields.remove("content_origin");
                if fields.get("status").and_then(Value::as_str) != Some("record_not_found") {
                    fields.remove("record_id");
                }
                let size = row.to_string().len();
                if size > budget {
                    row = json!({"status":row["status"],"details_omitted_due_to_limit":true});
                } else {
                    budget -= size;
                }
                row["check_id"] = json!(check.check_id);
                rows.push(row);
            }
        }
        self.decorate(&mut page, ledger);
        page
    }

    fn decorate(&self, page: &mut Value, ledger: &CheckLedger) {
        let path = &self.request.path;
        let revision = self.revision.revision();
        let mut failed = ledger.failed(revision, &self.evidence);
        for (item, history) in failed.iter_mut().zip(
            ledger
                .checks
                .iter()
                .filter(|check| check.pending(revision, &self.evidence)),
        ) {
            let decoders = history.repair_decoders();
            if decoders.len() > MAX_DECODE_JSON_PATHS {
                item["recovery"] = json!(
                    "Too many decode boundaries for one check. Inspect each side separately and narrow the check or qualify the claim."
                );
                continue;
            }
            let mut replacement = json!({"path":path,"expected_sha256":revision.draft_sha256,"add_checks":true,"checks":[history.replacement()]});
            if !decoders.is_empty() {
                replacement["decode_json"] = json!(decoders);
            }
            // A path correction changes the selector, so offer explicit
            // arguments only. Never apply it through the decoder-only retry.
            let attempt = history.current();
            let args = &attempt.result["next_action"]["arguments"];
            if attempt.result["reason"] == "possible_encoded_field"
                && !attempt.result["expected"].is_object()
                && attempt.applies(revision, &self.evidence)
                && let Some(field) = args["fields"][0].as_str()
            {
                replacement["checks"][0]["field"] = json!(field);
                replacement["checks"][0]["equals"] = attempt.result["expected"].clone();
                replacement["decode_json"] = args["decode_json"].clone();
                item["recovery"] = json!(
                    "Check this candidate path before using replace_check. The expected value is unchanged."
                );
            }
            item["replace_check"] = replacement;
        }
        let matched = self.matched_fields(ledger);
        page["verification_scope"] = matched.summary(
            self.evidence.len(),
            self.evidence.values().filter(|v| v.is_verified()).count(),
        );
        page["verification_scope"]["claims"] = self.claim_review["summary"].clone();
        let matched_records = matched.records;
        if let Some(audit) = self.citation_warnings.as_ref() {
            if page.get("citation_warning_summary").is_none() {
                page["citation_warning_summary"] = warning_summary(audit.total, 0, audit.blocking);
                page["citation_warning_next_args"] =
                    warning_args(path, &self.revision.draft_sha256, 0);
            }
            if audit.blocking > 0 {
                page["citation_repair"] = citation_repair(path, &self.revision.draft_sha256);
            }
        }
        let ready = self.publication_blocker(ledger, &matched_records).is_none();
        let (review_state, next_tool, next_args) = if ready {
            (
                "publishable",
                "lia_finalize_report",
                json!({"path":path,"expected_sha256":revision.draft_sha256}),
            )
        } else if !failed.is_empty() {
            (
                "checks_pending",
                "lia_report_review",
                ledger
                    .retry_args(revision, &self.evidence, path, &self.token)
                    .unwrap_or_else(|| json!({"path":path})),
            )
        } else if self.blocking_warnings() > 0 {
            // Never send the reviewer back to the start of a list already
            // included in this response. An edit requires explicit confirmation.
            match page.get("citation_warning_next_args") {
                Some(next) => ("citations_pending", "lia_report_review", next.clone()),
                None => ("citations_pending", "lia_work_write", Value::Null),
            }
        } else if !self.missing_citations.is_empty() {
            (
                "citations_pending",
                "lia_report_review",
                json!({"path":path}),
            )
        } else if self.timeline.mismatched > 0 {
            let first = self.timeline.issues.first();
            if let Some(issue) = first.filter(|i| i["draft_row_truncated"] == false) {
                // The row is visible. Check what its source actually describes.
                (
                    "timeline_pending",
                    "lia_read",
                    json!({"ids":[issue["citation"]]}),
                )
            } else {
                let mut args = json!({"path":path, "expected_sha256":revision.draft_sha256});
                if let Some(line) = first.and_then(|item| item["draft_line"].as_u64()) {
                    args["start_line"] = json!(line);
                    args["line_count"] = json!(1);
                }
                ("timeline_pending", "lia_work_read", args)
            }
        } else if self.claim_review["blocking"].as_u64().unwrap_or(0) > 0 {
            let mut args = json!({"path":path,"expected_sha256":revision.draft_sha256});
            if let Some(line) = self.claim_review["issues"][0]["draft_line"].as_u64() {
                args["start_line"] = json!(line);
                args["line_count"] = json!(1);
            }
            ("claims_pending", "lia_work_read", args)
        } else {
            // The caller has to supply a claim or an explanation. A bare
            // path here would just return this same review again.
            ("field_review_needed", "lia_report_review", Value::Null)
        };
        page["path"] = json!(path);
        page["draft_revision_sha256"] = json!(self.revision.draft_sha256);
        page["snapshot"] = json!(self.token);
        page["next_offset"] = json!(self.next_offset);
        page["review_state"] = json!(review_state);
        page["next_tool"] = json!(next_tool);
        page["next_args"] = next_args;
        page["publishable"] = json!(ready);
        page["unresolved_citations"] = json!(self.missing_citations.len());
        page["unpassed_checks"] = json!(failed.len());
        page["narrative_assessed_by_core"] = json!(false);
        page["timeline"] = json!(self.timeline);
        page["claim_review"] = self.claim_review.clone();
        if let Some(scope) = &self.query_scope {
            page["query_scope"] = scope.clone();
        }
        if let Some(literals) = self.field_literal_review(ledger) {
            page["field_literal_review"] = literals;
        }
        if let Some(links) = &self.finding_link_review {
            page["finding_link_review"] = links.clone();
        }
        if let Some(identifiers) = &self.identifier_review {
            page["identifier_review"] = identifiers.clone();
        }
        if self.timeline.mismatched > 0
            || self.timeline.unassessed > 0
            || !self.timeline.timestamp_warnings.is_empty()
            || self.timeline.timestamp_warnings_omitted > 0
        {
            page["timeline_guidance"] = json!(
                "For timestamp_mismatch, verify the whole claim against the original. fraction_only means the fractional seconds disagree even with the clock unresolved. Move notes out of time cells. For missing_record_citation, cite the exact [E#] if available. Split distinct events. Inspect order, unassessed rows and timestamp_warnings before inferring a sequence. Correct the draft and stale Findings, then review again."
            );
        }
        if let Some(offset) = self.next_offset {
            page["preview_next_args"] = json!({"path":path,"snapshot":self.token,"offset":offset});
        }
        if !self.missing_citations.is_empty() {
            page["missing_citations"] =
                json!(&self.missing_citations[..self.missing_citations.len().min(16)]);
        }
        let current_check_count = ledger
            .checks
            .iter()
            .filter(|check| check.current().applies(revision, &self.evidence))
            .count();
        page["review_progress"] = json!({"unresolved_citations":self.missing_citations.len(),
            "coverage":self.coverage(ledger, &matched_records),
            "blocking_citation_warnings":self.blocking_warnings(),
            "unpassed_checks":failed.len(),"check_count":ledger.checks.len(),
            "current_check_count":current_check_count,"historical_check_count":ledger.checks.len()-current_check_count,
            "resolved_unverified_checks":ledger.checks.iter().filter(|check| check.resolution(revision, &self.evidence).is_some()).count(),
            "unverified_at_review":self.unverified_at_review(),"all_pages_read":self.next_offset.is_none(),
            "mechanical_review_complete":self.checked_at.is_some() && !self.invalidated});
        if let Some(reason) = self.field_exception(&matched_records) {
            page["no_field_checks_reason"] = json!(reason);
        }
        if ready {
            self.show_review_limits(page, !matched_records.is_empty());
        }
        if let Some(warning) = self.quote_warning(ledger) {
            page["verification_scope"]["quote_warning"] = warning.clone();
            if ready {
                page["before_publish"]["quote_warning"] = warning;
            }
        }
        if !failed.is_empty() {
            page["check_repair"] = if let Some(ids) = page["next_args"]["retry_decode"].as_array() {
                for item in failed
                    .iter_mut()
                    .filter(|item| ids.contains(&item["check_id"]))
                {
                    item["recovery"] = json!("retry_decode");
                    item["next_action"] = json!("Copy next_args alone for this batch.");
                }
                json!(
                    "Copy next_args alone to retry the listed checks on originals, keeping the fields, roles and expected values. Inspect any remaining mismatches."
                )
            } else {
                json!(
                    "Use replace_check. To fix a path, keep the original equals. To fix a value, keep the original field. A different claim needs a new check. After qualifying or withdrawing a claim, review the edit and use resolve_checks with check_id, evidence_id, field or clock and reason."
                )
            };
            show_failed_checks(page, failed);
            if crate::architecture::enabled("checks")
                && page["next_args"].get("retry_decode").is_none()
            {
                self.offer_recovery(page);
            }
        }
        if review_state == "field_review_needed" {
            page["field_check_args"] =
                json!({"path":path,"expected_sha256":revision.draft_sha256,"add_checks":true});
            page["field_check_guidance"] = json!(format!(
                "No field match on this revision. field_check_args is incomplete until you add checks at the top level. Start with one cited original. Set evidence_id to its number, field to its exact key and equals to the value asserted in the draft. Use up to {MAX_CHECKS} checks per call. If no field applies, send only path and no_field_checks_reason explaining why."
            ));
        }
        self.offer_recheck(page, ledger);
    }

    // Keep the limits next to the publication decision, including on check-only
    // replies. Field counts and preview progress never assess a claim's meaning.
    fn show_review_limits(&self, page: &mut Value, matched: bool) {
        let coverage = &page["review_progress"]["coverage"];
        let fields = &coverage["fields_except_original_time"];
        let single = fields["single_selector_records"].as_u64().unwrap_or(0);
        let missing = fields["verified_records_unchecked"].as_u64().unwrap_or(0);
        let mut limits = json!({});
        let mut guidance = Vec::new();
        if self.timeline.unassessed > 0 {
            limits["unassessed_timeline_rows"] = json!(self.timeline.unassessed);
            limits["missing_record_citations"] = json!(self.timeline.missing_record_citations);
            guidance.push("Check unassessed event times or state their limits.");
        }
        if let Some(warning) = self
            .indexed_sources
            .as_ref()
            .and_then(|v| v.get("period_warning"))
        {
            limits["source_period_warning"] = warning.clone();
            guidance.push("Check the interval. Use {{lia:range}} for one indexed source or {{lia:range Q3}} with the actual count ID for a subset.");
        }
        if let Some(warnings) = self
            .indexed_sources
            .as_ref()
            .and_then(crate::report_period::file_order_warnings)
        {
            limits["file_order_warnings"] = warnings;
            guidance.push("Recheck earliest or latest claims against time bounds. File position can differ. For a subset use its own Q.");
        }
        if let Some(warnings) = self
            .query_scope
            .as_ref()
            .and_then(|v| v.get("period_warnings"))
        {
            limits["query_period_warnings"] = warnings["total"].clone();
            guidance.push("Inspect query_scope.period_warnings. Recount with the claimed bounds or correct the stated scope.");
        }
        if let Some(candidates) = self
            .query_scope
            .as_ref()
            .and_then(|scope| scope.get("count_candidates"))
        {
            limits["count_candidates"] = candidates["total"].clone();
            guidance.push("Compare query_scope.count_candidates with the claim and its scope. Cite the supporting Q and reconcile repeated or negative claims.");
        }
        if let Some(count) = page["field_literal_review"].get("total") {
            limits["field_literal_gaps"] = count.clone();
            guidance.push("Check field_literal_review for cited lines that omit a verified value. Inspect conflicting claims first.");
        }
        if let Some(links) = &self.finding_link_review {
            limits["finding_link_gaps"] = links["total"].clone();
            guidance.push(
                "Compare the F citations in finding_link_review with the records on those lines.",
            );
        }
        if let Some(ids) = &self.identifier_review
            && (ids["not_found"] != 0 || ids["incomplete"] != 0 || ids["unreviewed"] != 0)
        {
            limits["identifiers"] = json!({"not_found":ids["not_found"], "incomplete":ids["incomplete"], "unreviewed":ids["unreviewed"]});
            guidance.push(
                "See identifier_review. Trace each unsupported literal to a source or remove it.",
            );
        }
        if matched {
            let claims = &coverage["claim_checks_at_review"]["totals"];
            limits["claim_checks"] = claims.clone();
            if let Some(gaps) =
                coverage["claim_checks_at_review"].get("role_literals_not_in_cited_lines")
            {
                limits["role_literals_not_in_cited_lines"] = gaps.clone();
                guidance.push("These matched strings do not appear verbatim on lines citing the record or its Finding. Check paraphrases and whether the fields support the claimed roles.");
            }
            if claims["actor"] == 0 || claims["target"] == 0 {
                guidance.push("If attributing an action, check the actor and target against the draft with role and literal equals. A type or description alone cannot identify the participants.");
            }
            if claims["outcome"] == 0 {
                guidance.push("If claiming an effect, check the recorded outcome or state what remains unknown.");
            }
            if self.evidence.len() > 1 && claims["compared_pairs"] == 0 {
                guidance.push("No record pairs compared beyond time. For claimed links compare scoped identifiers with equals:{evidence_id,field} or leave the link open.");
            }
            if claims["actor"] == 0
                || claims["target"] == 0
                || claims["outcome"] == 0
                || (self.evidence.len() > 1 && claims["compared_pairs"] == 0)
            {
                limits["additional_check_args"] = json!({"path":self.request.path,
                    "expected_sha256":self.revision.draft_sha256, "add_checks":true});
                guidance.push("For material claims use lia_report_review with additional_check_args plus checks. Supply evidence_id, field, role and the claimed value as equals. Omit role for pairs.");
            }
        }
        if matched && (single > 0 || missing > 0) {
            limits["fields_except_original_time"] = json!({
                "single_field_records":single, "unchecked_records":missing
            });
            if fields["distinct_selectors"] == 1 && fields["selector_examples"][0].is_string() {
                limits["fields_except_original_time"]["only_field"] =
                    fields["selector_examples"][0].clone();
            }
            limits["cross_record_comparisons"] =
                coverage["matches_at_review"]["cross_record_comparisons"].clone();
            guidance.push("A match confirms only the checked value. Check decisive fields with lia_report_review or qualify the claim.");
            page["review_progress"]["check_scope_note"] = json!(
                "See unchecked_examples and single_selector_examples for record IDs. Compare full values across records for a claimed link."
            );
        }
        // Preview pages contain distinct citation cards before extra occurrences.
        // Added checks return separate cards and do not move this cursor.
        if let (Some(next), Some(cards), Some(items)) = (
            self.next_offset,
            self.page["references"].as_u64(),
            self.page["review_items"].as_u64(),
        ) {
            let next = next as u64;
            limits["remaining_citation_cards"] = json!(cards.saturating_sub(next));
            limits["remaining_repeat_previews"] = json!(items.saturating_sub(next.max(cards)));
            guidance.push("Use preview_next_args if a material claim still needs context.");
        }
        if !limits.as_object().unwrap().is_empty() {
            if guidance.is_empty() {
                guidance.push("Role labels are investigator supplied. Matching fields alone cannot establish identity, cause or the accuracy of the narrative.");
            }
            limits["guidance"] = json!(guidance.join(" "));
            page["before_publish"] = limits;
        }
    }

    fn blocking_warnings(&self) -> usize {
        self.citation_warnings
            .as_ref()
            .map_or(0, |audit| audit.blocking)
    }

    fn unverified_at_review(&self) -> usize {
        self.evidence
            .values()
            .filter(|record| !record.is_verified())
            .count()
    }
}

fn show_failed_checks(page: &mut Value, mut failed: Vec<Value>) {
    // Keep complete repair arguments for a prefix of unresolved checks. As
    // they are corrected, the next response exposes the remaining failures.
    let mut remaining = MAX_FAILED_SUMMARY_BYTES - 2;
    let mut shown = 0;
    for item in &mut failed {
        let size = item.to_string().len() + 1;
        if size > remaining {
            if shown == 0 {
                // The caller still needs the selector to address this exact failure.
                item.as_object_mut().unwrap().retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "check_id"
                            | "record_id"
                            | "field"
                            | "clock"
                            | "role"
                            | "status"
                            | "reason"
                            | "failure_class"
                    )
                });
                page["failed_check_details_limited"] = json!(true);
                shown = 1;
            }
            break;
        }
        remaining -= size;
        shown += 1;
    }
    page["unpassed_checks"] = json!(failed.len());
    if shown < failed.len() {
        page["failed_checks_omitted"] = json!(failed.len() - shown);
        page["failed_check_guidance"] = json!(
            "Resolve the displayed checks to see the remaining failures. All outstanding checks block publication."
        );
        failed.truncate(shown);
    }
    page["failed_checks"] = Value::Array(failed);
}

fn restart_page(
    path: &str,
    revision: ReviewRevision<'_>,
    ledger: &CheckLedger,
    reason: &str,
) -> Value {
    let mut page = json!({"path":path,"draft_sha256":revision.draft_sha256,"draft_revision_sha256":revision.draft_sha256,"review_scope_sha256":revision.scope_sha256,
        "reviewed_markdown_sha256":revision.rendered_sha256,"review_state":"restart_required",
        "publishable":false,"next_offset":null,"recovery_reason":reason,"next_tool":"lia_report_review","next_args":{"path":path}});
    show_failed_checks(&mut page, ledger.failed(revision, &Originals::new()));
    page
}

fn reviewed_records(page: &Value) -> Result<Vec<(i64, EvidenceState)>> {
    page["items"]
        .as_array()
        .context("Missing report review items")?
        .iter()
        .filter(|item| item["status"] != "not_found")
        .filter_map(|item| item["record_id"].as_i64().map(|id| (id, item)))
        .map(|(id, item)| Ok((id, serde_json::from_value(item.clone())?)))
        .collect()
}

fn record_id(item: &Value) -> Option<i64> {
    item["record_id"]
        .as_i64()
        .or_else(|| item["citation"].as_str()?.strip_prefix('E')?.parse().ok())
}

enum CheckMode {
    All,
    Failures,
    Recheck,
}

fn read_checks(
    ledger: &mut CheckLedger,
    page: &mut Value,
    revision: ReviewRevision<'_>,
    decoders: &[String],
    mode: CheckMode,
) -> Result<(usize, BTreeSet<u64>)> {
    let reported = page["unpassed_checks"]
        .as_u64()
        .context("Missing field check counts")?;
    let mut observed = 0;
    let mut written = 0;
    let mut replacements = BTreeSet::new();
    let originals = reviewed_records(page)?.into_iter().collect::<Originals>();
    for item in page["items"]
        .as_array_mut()
        .context("Missing report review items")?
    {
        let record = record_id(item);
        let content_origin = item["content_origin"].clone();
        let Some(checks) = item["checks"].as_array_mut() else {
            continue;
        };
        let record_id = record.context("Review check does not identify a record")?;
        for check in checks {
            observed += u64::from(check["status"] != "match");
            let mut result = check.clone();
            let check_id = result
                .as_object_mut()
                .context("Invalid review check")?
                .remove("check_id")
                .map(serde_json::from_value::<u64>)
                .transpose()?;
            if let Some(id) = check_id {
                ensure!(
                    replacements.insert(id),
                    "Duplicate replacement check result {id}"
                );
            }
            if matches!(mode, CheckMode::Failures) && result["status"] == "match" {
                continue;
            }
            result["record_id"] = json!(record_id);
            result["content_origin"] = content_origin.clone();
            if matches!(mode, CheckMode::Recheck) {
                let history = ledger.check_mut(check_id.context("Missing replayed check ID")?)?;
                history.record_recheck(result, revision, &originals, decoders)?;
                written += 1;
                continue;
            }
            let (id, changed) =
                ledger.consider(record_id, check_id, result, revision, &originals, decoders)?;
            written += usize::from(changed);
            check["check_id"] = json!(id);
        }
    }
    ensure!(
        reported == observed,
        "Some review checks did not produce auditable results"
    );
    Ok((written, replacements))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "capture.md";
    const SESSION: &str = "reviewer";

    fn revision(draft_sha256: &str) -> ReviewRevision<'_> {
        ReviewRevision {
            draft_sha256,
            scope_sha256: "scope",
            rendered_sha256: draft_sha256.trim_end(),
            content_sha256: draft_sha256.trim_end(),
        }
    }

    fn state() -> Result<(tempfile::TempDir, State)> {
        let temp = tempfile::tempdir()?;
        let state = State::open(&temp.path().join("case.sqlite"))?;
        Ok((temp, state))
    }

    fn request(args: Value) -> Request {
        serde_json::from_value(args).unwrap()
    }

    fn start() -> Request {
        request(json!({"path":PATH}))
    }

    fn card(id: i64, check: Option<Value>) -> Value {
        let mut card = json!({"record_id":id,"citation":format!("E{id}"),
            "original_status":"verified","indexed_sha256":"source","verified_sha256":"source",
            "content_origin":"verified_original","materialized":false});
        if let Some(check) = check {
            card["checks"] = json!([check]);
        }
        card
    }

    fn check(expected: i64, actual: i64, id: Option<u64>) -> Value {
        let mut result = json!({"field":"/event/count","expected":expected,"actual":actual,
            "status":if expected == actual {"match"} else {"mismatch"}});
        if let Some(id) = id {
            result["check_id"] = json!(id);
        }
        result
    }

    fn page(draft: &str, next: Option<usize>, items: Vec<Value>) -> Result<Value> {
        let unpassed = items
            .iter()
            .flat_map(|row| row["checks"].as_array().into_iter().flatten())
            .filter(|check| check["status"] != "match")
            .count();
        let unresolved = items
            .iter()
            .filter(|row| row["status"] == "not_found")
            .count();
        let mut page = json!({"draft_sha256":draft,"review_scope_sha256":"scope",
            "reviewed_markdown_sha256":draft.trim_end(),"next_offset":next,
            "unresolved_citations":unresolved,"unpassed_checks":unpassed,"items":items});
        let verified = MechanicalReview {
            claim_review: Value::Null,
            indexed_sources: None,
            query_scope: None,
            identifier_review: None,
            finding_link_review: None,
            finding_records: BTreeMap::new(),
            timeline: TimelineReview::default(),
            evidence: reviewed_records(&page)?.into_iter().collect(),
            missing: page["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["status"] == "not_found")
                .filter_map(|item| item["citation"].as_str().map(str::to_owned))
                .collect(),
            checks: page["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["checks"].is_array())
                .then(|| page.clone()),
        };
        page[MECHANICAL_AUDIT_KEY] = serde_json::to_value(verified)?;
        Ok(page)
    }

    fn update(token: &Value, evidence: i64, expected: i64, id: Option<u64>) -> Request {
        request(
            json!({"path":PATH,"snapshot":token,"add_checks":true,"decode_json":["/event"],
            "checks":[{"check_id":id,"evidence_id":evidence,"field":"/event/count","equals":expected}]}),
        )
    }

    fn resolve(token: &Value, id: u64) -> Request {
        request(json!({"path":PATH,"snapshot":token,
            "resolve_checks":[{"check_id":id,"evidence_id":1,"field":"/event/count","reason":"The revised draft describes this claim as unverified."}]}))
    }

    #[test]
    fn edited_comparisons_remain_bound_to_the_original_operands() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let rev = revision("draft");
        let missing = json!({"field":"result","expected":"sent","status":"missing_field"});
        let first = reviews.page(&state, SESSION, start(), rev, |_| {
            page("draft", None, vec![card(1, Some(missing.clone()))])
        })?;
        let mut repair = first["failed_checks"][0]["replace_check"].clone();
        assert_eq!(repair["checks"][0]["equals"], "sent");
        repair["checks"][0]["field"] = json!("delivery");
        let retry = reviews.page(&state, SESSION, request(repair.clone()), rev, |_| {
            page(
                "draft",
                None,
                vec![card(
                    1,
                    Some(json!({"check_id":1,"field":"delivery",
                "expected":"sent","actual":"queued","status":"mismatch"})),
                )],
            )
        })?;
        assert_eq!(retry["unpassed_checks"], 1);
        // A second step cannot replace the other operand, even after a resume.
        let mut resumed = Reviews::default();
        resumed.page(&state, SESSION, start(), rev, |_| {
            page("draft", None, vec![card(1, None)])
        })?;
        for mut target in [
            json!({"field":"delivery","equals":"queued"}),
            json!({"field":"result","equals":{"evidence_id":1,"field":"state"}}),
            json!({"clock":"timestamp_basis","equals":"sent"}),
        ] {
            target["check_id"] = json!(1);
            target["evidence_id"] = json!(1);
            let next = request(json!({"path":PATH,"add_checks":true,"checks":[target]}));
            let error = resumed
                .page(&state, SESSION, next, rev, |_| {
                    panic!("reject before reading")
                })
                .unwrap_err();
            assert!(error.to_string().contains("original comparison"), "{error}");
        }
        assert!(resumed.completed(&state, SESSION, PATH, rev).is_err());
        let ledger = CheckLedger::load(&state, PATH)?;
        assert_eq!(ledger.checks[0].attempts.len(), 2);
        Ok(())
    }

    #[test]
    fn bulk_recheck_skips_missing_pairs_and_discards_batches_on_changed_originals() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let count = MAX_CHECKS as i64 + 1;
        let records = || (1..=count).map(|id| card(id, None)).collect::<Vec<_>>();
        let mut cards: Vec<_> = (1..=count)
            .map(|id| card(id, Some(check(id, id, None))))
            .collect();
        // Neither a removed record nor the remaining half of a pair can
        // support a comparison. Pending failures must never be reinterpreted.
        let mut pair = check(0, 0, None);
        pair["expected"] = json!({"evidence_id":count+1,"field":"/tag"});
        cards[0]["checks"]
            .as_array_mut()
            .unwrap()
            .extend([pair, check(99, 0, None)]);
        cards.push(card(count + 1, Some(check(1, 1, None))));
        reviews.page(&state, SESSION, start(), revision("old"), |_| {
            page("old", None, cards.clone())
        })?;
        let current = revision("new");
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            page("new", None, records())
        })?;
        assert_eq!(first["recheck_summary"]["available"], count);
        let mut calls = 0;
        let changed = reviews.page(
            &state,
            SESSION,
            request(first["recheck_args"].clone()),
            current,
            |plan| {
                calls += 1;
                let mut cards: Vec<_> = plan
                    .checks
                    .iter()
                    .map(|input| {
                        let id = input.evidence_id;
                        assert!(id <= count);
                        card(id, Some(check(id, id, input.check_id)))
                    })
                    .collect();
                if calls == 2 {
                    cards[0]["verified_sha256"] = json!("changed");
                }
                page("new", None, cards)
            },
        )?;
        assert_eq!(calls, 2);
        assert_eq!(changed["review_state"], "restart_required");
        let ledger = CheckLedger::load(&state, PATH)?;
        assert!(
            ledger
                .checks
                .iter()
                .all(|history| history.attempts.len() == 1)
        );
        let fresh = reviews.page(&state, SESSION, start(), current, |_| {
            page("new", None, records())
        })?;
        let result = reviews.page(
            &state,
            SESSION,
            request(fresh["recheck_args"].clone()),
            current,
            |plan| {
                let items = plan
                    .checks
                    .iter()
                    .map(|input| {
                        let id = input.evidence_id;
                        card(
                            id,
                            Some(check(id, if id == 1 { 0 } else { id }, input.check_id)),
                        )
                    })
                    .collect();
                page("new", None, items)
            },
        )?;
        assert_eq!(
            result["recheck_summary"],
            json!({"rechecked":count,"failed":1})
        );
        assert_eq!(result["review_state"], "checks_pending");
        assert_eq!(result["unpassed_checks"], 2);
        assert_eq!(result["publishable"], false);
        Ok(())
    }

    #[test]
    fn preview_advice_tracks_repeated_claims_independently_of_field_aliases() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let current = revision("draft");
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            let mut response = page("draft", Some(1), vec![card(1, None)])?;
            response["references"] = json!(1);
            response["review_items"] = json!(2);
            Ok(response)
        })?;
        for field in ["status", "/status", "value"] {
            let args = request(json!({"path":PATH,"add_checks":true,
                "checks":[{"evidence_id":1,"field":field,"equals":4}]}));
            let checked = reviews.page(&state, SESSION, args, current, |_| {
                let mut result = check(4, 4, None);
                result["field"] = json!(field);
                page("draft", None, vec![card(1, Some(result))])
            })?;
            assert_eq!(checked["publishable"], true);
            assert_eq!(checked["preview_next_args"], first["preview_next_args"]);
            let advice = &checked["before_publish"];
            assert_eq!(advice["remaining_citation_cards"], 0);
            assert_eq!(advice["remaining_repeat_previews"], 1);
            if field == "value" {
                assert!(advice.get("fields_except_original_time").is_none());
            } else {
                assert_eq!(
                    advice["fields_except_original_time"]["only_field"],
                    "status"
                );
            }
        }
        let last = reviews.page(
            &state,
            SESSION,
            request(first["preview_next_args"].clone()),
            current,
            |_| {
                let mut response = page(
                    "draft",
                    None,
                    vec![json!({"citation":"E1","review_item":"occurrence"})],
                )?;
                response["references"] = json!(1);
                response["review_items"] = json!(2);
                Ok(response)
            },
        )?;
        // Paging through all occurrences clears the preview advice. Two
        // unrelated labels on a single record still do not check attribution.
        let limits = &last["before_publish"];
        assert!(limits.get("remaining_citation_cards").is_none());
        assert!(limits.get("remaining_repeat_previews").is_none());
        assert!(limits.get("fields_except_original_time").is_none());
        assert_eq!(limits["claim_checks"]["actor"], 0);
        assert_eq!(limits["claim_checks"]["target"], 0);
        assert!(
            limits["guidance"]
                .as_str()
                .unwrap()
                .contains("actor and target")
        );
        assert_eq!(last["review_progress"]["all_pages_read"], true);
        Ok(())
    }

    #[test]
    fn blocking_warnings_continue_after_preview_then_require_explicit_edits() -> Result<()> {
        let (_temp, state) = state()?;
        for shown in [1, 2] {
            let mut reviews = Reviews::default();
            let result = reviews.page(&state, SESSION, start(), revision("draft"), |_| {
                let mut response = page("draft", None, vec![])?;
                response[WARNING_AUDIT_KEY] = json!({
                    "total":2,"blocking":1,"kinds":["bare","malformed","range","group"],
                    "rendered_byte_spans_delta":[[0,2,0],[3,4,1]]
                });
                response["citation_warning_summary"] = warning_summary(2, shown, 1);
                if shown < 2 {
                    response["citation_warning_next_args"] = warning_args(PATH, "draft", shown);
                }
                Ok(response)
            })?;
            assert_eq!(result["review_state"], "citations_pending");
            assert_eq!(result["publishable"], false);
            if shown < 2 {
                assert_eq!(result["next_tool"], "lia_report_review");
                assert_eq!(result["next_args"], warning_args(PATH, "draft", shown));
            } else {
                assert_eq!(result["next_tool"], "lia_work_write");
                assert!(result["next_args"].is_null());
                assert_eq!(
                    result["citation_repair"]["arguments"]["expected_sha256"],
                    "draft"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn omitted_decoder_survives_edits_and_repairs_preserve_the_other_side() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let rhs = json!({"evidence_id":2,"field":"/packet/value"});
        let mut pair = json!({"field":"/event/value","expected":rhs,"actual":"ok",
            "failed_side":"expected","reason":"decode_json_required","status":"not_checked",
            "decode_json_hints":["/packet"]});
        let initial = request(json!({"path":PATH,"decode_json":["/event","/other"],
            "fields":["/other/item"]}));
        let failed = reviews.page(&state, SESSION, initial, revision("draft"), |_| {
            page(
                "draft",
                None,
                vec![card(1, Some(pair.clone())), card(2, None)],
            )
        })?;
        assert_eq!(failed["review_state"], "checks_pending");
        // Even a successful outer field check on the same record cannot verify the nested value.
        let mut resumed = Reviews::default();
        let edited = revision("edited");
        let outer = json!({"field":"label","expected":"ok","actual":"ok","status":"match"});
        let stale = resumed.page(&state, SESSION, start(), edited, |_| {
            page(
                "edited",
                None,
                vec![card(1, Some(outer.clone())), card(2, None)],
            )
        })?;
        assert_eq!(stale["publishable"], false);
        assert_eq!(stale["review_progress"]["historical_check_count"], 1);
        assert!(resumed.completed(&state, SESSION, PATH, edited).is_err());
        let replacement = &stale["failed_checks"][0]["replace_check"];
        assert_eq!(replacement["expected_sha256"], "edited");
        assert_eq!(replacement["decode_json"], json!(["/event", "/packet"]));
        assert_eq!(replacement["checks"][0]["equals"], rhs);
        pair = json!({"field":"/event/value","check_id":1,"expected":rhs,
            "actual":"ok","compared_actual":"ok","status":"match"});
        let fixed = resumed.page(
            &state,
            SESSION,
            request(replacement.clone()),
            edited,
            |_| {
                page(
                    "edited",
                    None,
                    vec![card(1, Some(pair.clone())), card(2, None)],
                )
            },
        )?;
        assert_eq!(fixed["publishable"], true);
        let audit = resumed.completed(&state, SESSION, PATH, edited)?;
        let attempts = &audit.checks[0]["attempts"];
        assert_eq!(attempts[0]["result"]["reason"], "decode_json_required");
        assert_eq!(attempts[1]["decode_json"], json!(["/event", "/packet"]));
        Ok(())
    }

    #[test]
    fn comparison_repair_and_history_are_bound_to_both_records() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let rev = revision("draft");
        let rhs = json!({"evidence_id":2,"field":"/event/source"});
        let pair = json!({"field":"key","expected":rhs,"actual":"abc","compared_actual":"xyz","status":"mismatch"});
        let check_pair = |result| page("draft", None, vec![card(1, Some(result)), card(2, None)]);
        let initial = request(
            json!({"path":PATH,"decode_json":["/event","/other"],"fields":["/other/item"]}),
        );
        let failed = reviews.page(&state, SESSION, initial, rev, |_| check_pair(pair.clone()))?;
        assert_eq!(failed["publishable"], false);
        let row = &failed["failed_checks"][0];
        assert_eq!(row["compared_actual"], "xyz");
        let replacement = &row["replace_check"];
        assert_eq!(replacement["checks"][0]["equals"], rhs);
        assert_eq!(replacement["decode_json"], json!(["/event"]));
        let mut repaired = pair;
        repaired["check_id"] = row["check_id"].clone();
        repaired["field"] = json!("alternate");
        repaired["actual"] = json!("xyz");
        repaired["status"] = json!("match");
        let mut literal = repaired.clone();
        literal["expected"] = json!("xyz");
        assert!(
            reviews
                .page(&state, SESSION, request(replacement.clone()), rev, |_| {
                    check_pair(literal.clone())
                })
                .is_err()
        );
        let page_after =
            reviews.page(&state, SESSION, request(replacement.clone()), rev, |_| {
                check_pair(repaired.clone())
            })?;
        assert_eq!(page_after["publishable"], true);
        let receipt = reviews.completed(&state, SESSION, PATH, rev)?;
        assert_eq!(receipt.current_passed_checks, 1);
        let check = &receipt.checks[0];
        assert_eq!(check["attempts"][0]["result"]["status"], "mismatch");
        assert_eq!(
            check["attempts"][1]["compared_evidence"]["verified_sha256"],
            "source"
        );
        let mut changed = card(2, None);
        changed["verified_sha256"] = json!("changed");
        let mut restarted = Reviews::default();
        let new = restarted.page(&state, SESSION, start(), rev, |_| {
            page("draft", None, vec![card(1, None), changed.clone()])
        })?;
        assert_eq!(new["review_progress"]["historical_check_count"], 1);
        assert_eq!(new["review_progress"]["current_check_count"], 0);
        Ok(())
    }

    #[test]
    fn inspection_completes_without_paging_and_optional_previews_stay_revision_bound() -> Result<()>
    {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let current = revision("draft");
        let mut cached = card(2, Some(check(9, 9, None)));
        cached["original_status"] = json!("missing");
        cached["verified_sha256"] = Value::Null;
        cached["content_origin"] = json!("cached_excerpt");
        cached["materialized"] = json!(true);
        let explained = request(
            json!({"path":PATH,"no_field_checks_reason":"The original only establishes the record position."}),
        );
        let first = reviews.page(&state, SESSION, explained, current, |request| {
            assert!(request.verify_all);
            let mut page = page(
                "draft",
                Some(2),
                vec![
                    card(1, None),
                    json!({"citation":"E1","review_item":"occurrence"}),
                    cached.clone(),
                ],
            )?;
            page["items"].as_array_mut().unwrap().pop();
            Ok(page)
        })?;
        assert_eq!(first["review_state"], "publishable");
        assert_eq!(first["review_progress"]["all_pages_read"], false);
        assert_eq!(first["review_progress"]["mechanical_review_complete"], true);
        assert!(first.get("field_check_args").is_none());
        let token = first["snapshot"].as_str().unwrap();
        let ready = reviews.completed(&state, SESSION, PATH, current)?;
        assert!(!ready.reviewed_original(2)?.is_verified());
        assert_eq!(ready.current_passed_checks, 1);

        let next = first["preview_next_args"].clone();
        let mut skipped = next.clone();
        skipped["offset"] = json!(next["offset"].as_u64().unwrap() + 1);
        let error = reviews
            .page(&state, SESSION, request(skipped), current, |_| panic!())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("offset {}", next["offset"]))
        );
        let wrong_session = reviews.page(
            &state,
            "other",
            request(next.clone()),
            current,
            |_| panic!(),
        )?;
        assert_eq!(wrong_session["review_state"], "restart_required");
        assert_eq!(wrong_session["next_args"], json!({"path":PATH}));
        let guarded_update = json!({"path":PATH,"add_checks":true,"expected_sha256":"draft",
            "checks":[{"evidence_id":1,"field":"count","equals":9}]});
        let prior_checks = state.report_review_checks(PATH)?;
        let wrong_session = reviews.page(
            &state,
            "other",
            request(guarded_update.clone()),
            current,
            |_| panic!("A draft hash cannot select a review in another session"),
        )?;
        assert_eq!(wrong_session["review_state"], "restart_required");
        assert_eq!(wrong_session["recovery_reason"], "snapshot_unavailable");
        assert!(wrong_session.get("snapshot").is_none());
        let mut stale_update = guarded_update.clone();
        stale_update["expected_sha256"] = json!("new-draft");
        let stale = reviews.page(
            &state,
            SESSION,
            request(stale_update),
            revision("new-draft"),
            |_| panic!("A matching hash cannot bind an obsolete capture"),
        )?;
        assert_eq!(stale["recovery_reason"], "draft_changed");
        assert_eq!(state.report_review_checks(PATH)?, prior_checks);
        let wrong_scope = ReviewRevision {
            scope_sha256: "different",
            ..current
        };
        let stale = reviews.page(
            &state,
            SESSION,
            request(next.clone()),
            wrong_scope,
            |_| panic!(),
        )?;
        assert_eq!(stale["recovery_reason"], "review_scope_changed");
        let changed = reviews.page(
            &state,
            SESSION,
            request(guarded_update),
            wrong_scope,
            |_| panic!("Omitting the snapshot does not bypass scope checks"),
        )?;
        assert_eq!(changed["recovery_reason"], "review_scope_changed");
        let wrong_offset = request(json!({"path":PATH,"snapshot":token,"offset":3}));
        assert!(
            reviews
                .page(&state, SESSION, wrong_offset, current, |_| panic!())
                .is_err()
        );
        let resumed = reviews.page(&state, SESSION, start(), current, |_| {
            panic!("Cached start must resume")
        })?;
        assert_eq!(resumed["resumed"], true);
        assert_eq!(resumed["preview_next_args"], next);

        let last = reviews.page(
            &state,
            SESSION,
            request(next.clone()),
            current,
            |invocation| {
                assert_eq!(invocation.offset, Some(2));
                page("draft", None, vec![cached.clone()])
            },
        )?;
        assert_eq!(last["snapshot"], token);
        assert_eq!(last["next_tool"], "lia_finalize_report");
        assert_eq!(last["next_args"]["expected_sha256"], "draft");
        assert_eq!(
            reviews.page(&state, SESSION, request(next), current, |_| panic!())?,
            last
        );
        let receipt = reviews.completed(&state, SESSION, PATH, current)?;
        assert!(!receipt.reviewed_original(2)?.is_verified());
        let audit = serde_json::to_value(receipt)?;
        assert_eq!(audit["unverified_at_review"], 1);
        assert_eq!(audit["checks"][0]["content_origin"], "cached_excerpt");
        let error = reviews
            .completed(&state, SESSION, PATH, wrong_scope)
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("The report draft or its cited Findings changed since review")
        );
        reviews.changed(PATH, "revised");
        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        Ok(())
    }

    #[test]
    fn optional_and_resumed_previews_use_the_corrected_checks() -> Result<()> {
        let (_temp, state) = state()?;
        let current = revision("draft");
        let mut reviews = Reviews::default();
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            let mut page = page(
                "draft",
                Some(1),
                vec![card(1, None), card(2, Some(check(9, 8, None)))],
            )?;
            page["items"].as_array_mut().unwrap().pop();
            page["unpassed_checks"] = json!(0);
            Ok(page)
        })?;
        assert_eq!(first["unpassed_checks"], 1);
        assert!(first["items"][0].get("checks").is_none());
        let corrected = reviews.page(
            &state,
            SESSION,
            update(&first["snapshot"], 2, 8, Some(1)),
            current,
            |_| page("draft", None, vec![card(2, Some(check(8, 8, Some(1))))]),
        )?;
        let preview = reviews.page(
            &state,
            SESSION,
            request(corrected["preview_next_args"].clone()),
            current,
            |_| page("draft", None, vec![card(2, Some(check(9, 8, None)))]),
        )?;
        let resumed = reviews.page(&state, SESSION, start(), current, |_| panic!())?;
        for result in [preview, resumed] {
            assert_eq!(result["publishable"], true);
            assert_eq!(result["unpassed_checks"], 0);
            assert_eq!(result["items"][0]["checks"], json!([check(8, 8, Some(1))]));
        }
        Ok(())
    }

    #[test]
    fn preview_cannot_mix_a_changed_original_with_an_earlier_receipt() -> Result<()> {
        for changed in [json!({"citation":"E2","status":"not_found"}), {
            let mut card = card(2, None);
            card["verified_sha256"] = Value::Null;
            card["original_status"] = json!("missing");
            card
        }] {
            let (_temp, state) = state()?;
            let current = revision("draft");
            let mut reviews = Reviews::default();
            let first = reviews.page(
                &state,
                SESSION,
                request(json!({"path":PATH,
                "no_field_checks_reason":"The draft references unstructured excerpts."})),
                current,
                |_| {
                    let mut page = page("draft", Some(1), vec![card(1, None), card(2, None)])?;
                    page["items"].as_array_mut().unwrap().pop();
                    Ok(page)
                },
            )?;
            assert_eq!(first["publishable"], true);
            assert_eq!(first["review_progress"]["current_check_count"], 0);
            let preview = reviews.page(
                &state,
                SESSION,
                request(first["preview_next_args"].clone()),
                current,
                |_| page("draft", None, vec![changed.clone()]),
            )?;
            assert_eq!(preview["publishable"], false);
            assert_eq!(preview["recovery_reason"], "evidence_changed");
            assert!(preview.get("preview_next_args").is_none());
            assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        }
        Ok(())
    }

    #[test]
    fn pending_checks_past_the_first_response_still_block_publication() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let current = revision("draft");
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, (1..=24).map(|id| card(id, None)).collect())
        })?;
        let mut latest = first.clone();
        for id in 1..=24 {
            latest = reviews.page(
                &state,
                SESSION,
                update(&first["snapshot"], id, 9, None),
                current,
                |_| page("draft", None, vec![card(id, Some(check(9, 8, None)))]),
            )?;
        }
        assert_eq!(latest["unpassed_checks"], 24);
        assert_eq!(latest["review_progress"]["check_count"], 24);
        let shown = latest["failed_checks"].as_array().unwrap();
        assert_eq!(latest["failed_checks_omitted"], 24 - shown.len());
        assert!(serde_json::to_vec(shown)?.len() <= MAX_FAILED_SUMMARY_BYTES);
        for id in 1..=24 {
            assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
            let repair = &latest["failed_checks"][0];
            assert_eq!(repair["record_id"], id);
            let mut args = repair["replace_check"].clone();
            args["checks"][0]["equals"] = json!(8);
            latest = reviews.page(&state, SESSION, request(args), current, |_| {
                page(
                    "draft",
                    None,
                    vec![card(id, Some(check(8, 8, Some(id as u64))))],
                )
            })?;
        }
        let receipt = reviews.completed(&state, SESSION, PATH, current)?;
        assert_eq!(receipt.current_passed_checks, 24);
        assert_eq!(receipt.checks[23]["attempts"].as_array().unwrap().len(), 2);
        Ok(())
    }

    #[test]
    fn invalid_batches_leave_the_review_pending_with_distinct_repairs() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let current = revision("draft");
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, vec![card(1, None)])
        })?;
        for (n, help) in [
            (0, "evidence_id, field and equals"),
            (MAX_CHECKS + 1, "None applied"),
        ] {
            let batch = vec![json!({"evidence_id":1,"field":"count","equals":5}); n];
            let input = request(json!({"path":PATH,"snapshot":first["snapshot"],
                "add_checks":true,"checks":batch}));
            let error = reviews
                .page(&state, SESSION, input, current, |_| panic!())
                .unwrap_err();
            assert!(error.to_string().contains(help), "{error}");
            assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_the_selected_failure_is_replaced_and_its_history_is_kept() -> Result<()> {
        let (_temp, state) = state()?;
        let mut reviews = Reviews::default();
        let current = revision("draft");
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, vec![card(1, None), card(2, None)])
        })?;
        let snapshot = &first["snapshot"];
        assert_eq!(
            first["field_check_args"],
            json!({"path":PATH,"expected_sha256":"draft","add_checks":true})
        );
        assert!(
            first["field_check_guidance"]
                .as_str()
                .unwrap()
                .contains("value asserted in the draft")
        );
        assert_eq!(first["next_tool"], "lia_report_review");
        assert_eq!(first["review_state"], "field_review_needed");
        assert!(first["next_args"].is_null());
        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        for evidence in [1, 2] {
            let failed = reviews.page(
                &state,
                SESSION,
                update(snapshot, evidence, 9, None),
                current,
                |_| page("draft", None, vec![card(evidence, Some(check(9, 8, None)))]),
            )?;
            assert_eq!(failed["review_state"], "checks_pending");
            assert_eq!(failed["review_progress"]["all_pages_read"], true);
            assert_eq!(
                failed["failed_checks"].as_array().unwrap().len(),
                evidence as usize
            );
            assert_eq!(failed["failed_checks"][0]["actual"], 8);
            assert!(failed["failed_checks"][0]["next_action"].is_string());
            assert_eq!(failed["publishable"], false);
            assert!(failed.get("field_check_args").is_none());
        }

        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        assert!(
            reviews
                .page(
                    &state,
                    SESSION,
                    update(snapshot, 2, 8, Some(1)),
                    current,
                    |_| panic!("Wrong E must not be evaluated")
                )
                .is_err()
        );

        for expected in 10..26 {
            let retry = reviews.page(
                &state,
                SESSION,
                update(snapshot, 1, expected, Some(1)),
                current,
                |_| {
                    page(
                        "draft",
                        None,
                        vec![card(1, Some(check(expected, 8, Some(1))))],
                    )
                },
            )?;
            assert_eq!(retry["failed_checks"][0]["expected"], expected);
            assert_eq!(retry["review_progress"]["all_pages_read"], true);
        }

        let fixed = reviews.page(
            &state,
            SESSION,
            update(snapshot, 1, 8, Some(1)),
            current,
            |_| page("draft", None, vec![card(1, Some(check(8, 8, Some(1))))]),
        )?;
        assert_eq!(fixed["updated_checks"], 1);
        assert_eq!(fixed["failed_checks"][0]["check_id"], 2);
        assert_eq!(fixed["publishable"], false);
        let fixed = reviews.page(
            &state,
            SESSION,
            update(snapshot, 2, 8, Some(2)),
            current,
            |_| page("draft", None, vec![card(2, Some(check(8, 8, Some(2))))]),
        )?;
        assert_eq!(fixed["publishable"], true);
        assert!(fixed.get("field_check_args").is_none());
        assert!(fixed.get("field_check_guidance").is_none());
        let audit = serde_json::to_value(reviews.completed(&state, SESSION, PATH, current)?)?;
        assert_eq!(audit["check_count"], 2);
        assert_eq!(audit["decode_json"], json!(["/event"]));
        for entry in audit["checks"].as_array().unwrap() {
            assert_eq!(entry["status"], "match");
            assert_eq!(entry["checked_current_draft"], true);
            assert_eq!(entry["attempts"][0]["result"]["status"], "mismatch");
            let attempts = entry["attempts"].as_array().unwrap();
            assert_eq!(attempts.last().unwrap()["result"]["status"], "match");
        }
        assert_eq!(audit["checks"][0]["attempts"].as_array().unwrap().len(), 18);
        assert_eq!(audit["checks"][1]["attempts"].as_array().unwrap().len(), 2);
        Ok(())
    }

    #[test]
    fn mismatches_require_a_recheck_or_resolution_after_substantive_edits() -> Result<()> {
        let (temp, state) = state()?;
        let current = revision("draft");
        let mut reviews = Reviews::default();
        let first = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, vec![card(1, None)])
        })?;
        let other = reviews.page(&state, "other", start(), current, |_| {
            page("draft", None, vec![card(1, Some(check(9, 8, None)))])
        })?;
        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        let resumed = reviews.page(&state, SESSION, start(), current, |_| panic!())?;
        assert_eq!(resumed["failed_checks"][0]["check_id"], 1);
        assert_eq!(resumed["review_state"], "checks_pending");
        let restarted = reviews.page(
            &state,
            SESSION,
            request(json!({"path":PATH,"restart":true})),
            current,
            |_| page("draft", None, vec![card(1, None)]),
        )?;
        assert_eq!(restarted["recovery_reason"], "requested_restart");
        assert_eq!(restarted["failed_checks"][0]["check_id"], 1);
        assert_ne!(restarted["snapshot"], first["snapshot"]);

        drop(reviews);
        drop(state);
        let state = State::open(&temp.path().join("case.sqlite"))?;
        let mut reviews = Reviews::default();
        let unavailable = reviews.page(
            &state,
            "other",
            request(json!({"path":PATH,"snapshot":other["snapshot"]})),
            current,
            |_| panic!(),
        )?;
        assert_eq!(unavailable["recovery_reason"], "snapshot_unavailable");
        assert_eq!(unavailable["failed_checks"][0]["actual"], 8);
        let recovered = reviews.page(
            &state,
            SESSION,
            request(unavailable["next_args"].clone()),
            current,
            |_| page("draft", None, vec![card(1, None)]),
        )?;
        assert_eq!(recovered["recovery_reason"], "snapshot_unavailable");
        assert!(
            reviews
                .page(
                    &state,
                    SESSION,
                    resolve(&recovered["snapshot"], 1),
                    current,
                    |_| panic!()
                )
                .is_err()
        );

        let whitespace_revision = revision("draft  \n");
        assert!(
            reviews
                .completed(&state, SESSION, PATH, whitespace_revision)
                .is_err()
        );
        let whitespace = reviews.page(&state, SESSION, start(), whitespace_revision, |_| {
            page("draft  \n", None, vec![card(1, None)])
        })?;
        assert_eq!(whitespace["review_progress"]["current_check_count"], 1);
        assert_eq!(whitespace["failed_checks"][0]["status"], "mismatch");
        assert_eq!(
            whitespace["failed_checks"][0]["rendered_report_changed"],
            false
        );
        assert_eq!(whitespace["publishable"], false);
        assert!(
            reviews
                .completed(&state, SESSION, PATH, whitespace_revision)
                .is_err()
        );
        assert!(
            reviews
                .page(
                    &state,
                    SESSION,
                    resolve(&whitespace["snapshot"], 1),
                    whitespace_revision,
                    |_| panic!()
                )
                .is_err()
        );

        let amended_revision = revision("amended");
        let amended = reviews.page(&state, SESSION, start(), amended_revision, |_| {
            page("amended", None, vec![card(1, None)])
        })?;
        assert_eq!(amended["recovery_reason"], "draft_changed");
        assert_eq!(amended["review_state"], "checks_pending");
        assert_eq!(amended["review_progress"]["historical_check_count"], 1);
        assert_eq!(amended["failed_checks"][0]["check_id"], 1);
        assert_eq!(amended["failed_checks"][0]["rendered_report_changed"], true);
        let resolved = reviews.page(
            &state,
            SESSION,
            resolve(&amended["snapshot"], 1),
            amended_revision,
            |_| panic!("Resolution is unverified"),
        )?;
        assert_eq!(
            resolved["resolved_checks"][0]["status"],
            "resolved_unverified"
        );
        assert_eq!(
            resolved["resolved_checks"][0]["observed_status"],
            "mismatch"
        );
        assert_eq!(resolved["review_state"], "field_review_needed");
        let explained = reviews.page(
            &state,
            SESSION,
            request(json!({"path":PATH,
            "no_field_checks_reason":"All unsupported claims were removed."})),
            amended_revision,
            |_| page("amended", None, vec![card(1, None)]),
        )?;
        assert_eq!(explained["publishable"], true);
        let audit =
            serde_json::to_value(reviews.completed(&state, SESSION, PATH, amended_revision)?)?;
        assert_eq!(audit["resolved_unverified_checks"], 1);
        assert_eq!(audit["checks"][0]["checked_current_draft"], false);
        assert_eq!(
            audit["checks"][0]["attempts"][0]["result"]["status"],
            "mismatch"
        );
        assert_eq!(
            audit["checks"][0]["resolutions"][0]["draft_sha256"],
            "amended"
        );

        let reedited_revision = revision("reedited");
        let reedited = reviews.page(&state, SESSION, start(), reedited_revision, |_| {
            page("reedited", None, vec![card(1, None)])
        })?;
        assert_eq!(reedited["review_state"], "checks_pending");
        assert_eq!(reedited["review_progress"]["historical_check_count"], 1);
        let fixed = reviews.page(
            &state,
            SESSION,
            update(&reedited["snapshot"], 1, 8, Some(1)),
            reedited_revision,
            |_| page("reedited", None, vec![card(1, Some(check(8, 8, Some(1))))]),
        )?;
        assert_eq!(fixed["publishable"], true);
        let audit =
            serde_json::to_value(reviews.completed(&state, SESSION, PATH, reedited_revision)?)?;
        assert_eq!(
            audit["checks"][0]["attempts"][0]["result"]["status"],
            "mismatch"
        );
        assert_eq!(
            audit["checks"][0]["resolutions"][0]["draft_sha256"],
            "amended"
        );
        assert_eq!(
            audit["checks"][0]["attempts"][1]["result"]["status"],
            "match"
        );
        Ok(())
    }

    #[test]
    fn lost_original_invalidates_review_and_preserves_failed_attempt() -> Result<()> {
        let (_temp, state) = state()?;
        let current = revision("draft");
        let mut reviews = Reviews::default();
        let initial = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, vec![card(1, None)])
        })?;
        let unavailable = reviews.page(
            &state,
            SESSION,
            update(&initial["snapshot"], 1, 8, None),
            current,
            |_| {
                page(
                    "draft",
                    None,
                    vec![json!({"citation":"E1","status":"not_found",
                "checks":[{"field":"/event/count","expected":8,"status":"record_not_found"}]})],
                )
            },
        )?;
        assert_eq!(unavailable["review_state"], "restart_required");
        assert_eq!(unavailable["recovery_reason"], "evidence_changed");
        assert_eq!(
            unavailable["failed_checks"][0]["status"],
            "record_not_found"
        );
        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        let resumed = reviews.page(&state, SESSION, start(), current, |_| {
            page("draft", None, vec![card(1, None)])
        })?;
        // The record has returned, but the new preview did not recheck the field.
        assert_eq!(resumed["review_state"], "checks_pending");
        assert_eq!(resumed["review_progress"]["historical_check_count"], 1);
        assert_ne!(resumed["snapshot"], initial["snapshot"]);
        assert!(reviews.completed(&state, SESSION, PATH, current).is_err());
        let id = resumed["failed_checks"][0]["check_id"].as_u64();
        let checked = reviews.page(
            &state,
            SESSION,
            update(&resumed["snapshot"], 1, 8, id),
            current,
            |_| page("draft", None, vec![card(1, Some(check(8, 8, id)))]),
        )?;
        assert_eq!(checked["review_state"], "publishable");
        let audit = reviews.completed(&state, SESSION, PATH, current)?;
        let attempts = &audit.checks[0]["attempts"];
        assert_eq!(attempts[0]["result"]["status"], "record_not_found");
        assert_eq!(attempts[1]["result"]["status"], "match");
        Ok(())
    }
}
