//! A failed field comparison stays open until the investigator corrects it,
//! qualifies the report, or explicitly limits a verified quotation to text.
use super::*;

fn failure_class(result: &Value) -> &'static str {
    if matches!(
        result["content_origin"].as_str(),
        Some("cached_excerpt" | "unavailable")
    ) {
        return "original_unavailable";
    }
    match (result["status"].as_str(), result["reason"].as_str()) {
        (Some("original_unavailable" | "record_not_found"), _)
        | (_, Some("comparison_record_not_found")) => "original_unavailable",
        (Some("mismatch"), Some("type_mismatch")) => "type_mismatch",
        (Some("mismatch"), _) => "value_mismatch",
        (_, Some("decode_json_required" | "possible_encoded_field")) => "decode_required",
        (_, Some("invalid_json")) => "decode_failed",
        (Some("missing_field"), _) | (_, Some("missing_field")) => "missing_field",
        (Some("parse_failed"), _) | (_, Some("parse_failed")) => "parse_failed",
        (_, Some("clock_unavailable")) => "clock_unavailable",
        (
            _,
            Some("same_field" | "ambiguous_field" | "comparison_requires_nonempty_safe_scalars"),
        ) => "invalid_selector",
        (
            _,
            Some(
                "byte_limit"
                | "record_too_large_for_review_use_lia_read"
                | "field_omitted"
                | "original_timestamp_truncated",
            ),
        ) => "review_limit",
        _ => "not_checked",
    }
}

impl CheckHistory {
    pub(super) fn can_quote(&self, revision: ReviewRevision<'_>, evidence: &Originals) -> bool {
        let attempt = self.current();
        let row = &attempt.result;
        crate::architecture::enabled("checks")
            && row["original_quote"].is_object()
            && row["expected"].is_string()
            && row["field"].is_string()
            && row["role"].is_null()
            && row["clock"].is_null()
            && row["content_origin"] == "verified_original"
            && evidence.get(&self.record_id).is_some_and(EvidenceState::is_verified)
            && attempt.applies(revision, evidence)
            && self.repair_decoders().is_empty()
            // A failed repair must never turn a contradiction into a quote.
            && self.attempts.iter().all(|prior| {
                prior.same_comparison(row)
                    && matches!(prior.result["status"].as_str(), Some("missing_field" | "parse_failed"))
            })
    }

    pub(super) fn describe_failure(
        &self,
        failed: &mut Value,
        revision: ReviewRevision<'_>,
        evidence: &Originals,
    ) {
        let row = &self.current().result;
        failed["failure_class"] = json!(failure_class(row));
        if self.can_quote(revision, evidence) {
            failed["original_quote"] = row["original_quote"].clone();
            failed["recovery"] = json!("original_quote_only");
            failed["next_action"] =
                json!("Check the quote and its context before acknowledging it.");
        }
    }
}

impl Capture {
    // Only offer acknowledgements whose complete text and context fit the
    // displayed failure list. Hidden failures remain pending for later calls.
    pub(super) fn offer_recovery(&self, page: &mut Value) {
        let failed = page["failed_checks"].as_array().expect("pending checks");
        let quotes = failed.iter()
            .filter(|item| item["original_quote"].is_object())
            .take(MAX_RESOLVE_CHECKS)
            .map(|item| json!({
                "check_id":item["check_id"],"evidence_id":item["record_id"],
                "field":item["field"],"scope":"original_quote_only",
                "reason":"I accept only the literal text in context. The selected field remains unverified."
            }))
            .collect::<Vec<_>>();
        if !quotes.is_empty() {
            page["next_args"] = json!({"path":self.request.path,"snapshot":self.token,
                "expected_sha256":self.revision.draft_sha256,"resolve_checks":quotes});
            page["check_repair"] = json!(
                "Read expected and any omitted text in original_quote. Only if the claim relies on that exact text alone, copy next_args to acknowledge the listed quotes. Fields and interpretations remain unverified. Otherwise correct the selector or qualify the claim."
            );
            return;
        }
        let first = &failed[0];
        let action = &first["next_action"];
        let (tool, args) = match action["tool"].as_str() {
            Some(tool @ ("lia_sources" | "lia_read")) if action["arguments"].is_object() => {
                (tool, action["arguments"].clone())
            }
            _ if first["expected"]["evidence_id"].is_i64()
                && first["expected"]["evidence_id"] != first["record_id"] =>
            {
                (
                    "lia_read",
                    json!({"ids":[first["record_id"],first["expected"]["evidence_id"]]}),
                )
            }
            _ => ("lia_read", json!({"id":format!("E{}", first["record_id"])})),
        };
        let advice = match first["failure_class"].as_str() {
            Some("value_mismatch" | "type_mismatch") => {
                "The compared values disagree. Inspect the original, correct the claim or the mistaken operand, and recheck."
            }
            Some("original_unavailable") => {
                "The original is unavailable. Restore access and restart review, or withdraw the unsupported claim."
            }
            Some("invalid_selector") => {
                "Choose a distinct, unambiguous scalar selector from the original."
            }
            Some("parse_failed" | "missing_field") => {
                "No value was compared. Inspect the source and correct the parser or selector. Repeating the same check cannot verify it."
            }
            _ => "Inspect the cited original and correct the specific check before retrying.",
        };
        page["next_tool"] = json!(tool);
        page["next_args"] = args;
        page["check_repair"] = json!(format!(
            "{advice} Edit replace_check, keeping the original field or equals. For a withdrawn or qualified claim, review the amended draft and send resolve_checks with check_id, evidence_id, field or clock and reason. no_field_checks_reason cannot clear failures."
        ));
    }

    // Re-read the exact checks with their saved selectors and typed literals.
    // Nothing from the caller can supply the quote text or its offsets.
    pub(super) fn verify_quotes(
        &self,
        mut request: Request,
        ledger: &CheckLedger,
        mut read: impl FnMut(Request) -> Result<Value>,
    ) -> Result<bool> {
        let mut pending = BTreeMap::new();
        for input in request
            .resolve_checks
            .drain(..)
            .filter(|item| item.scope.is_some())
        {
            let history = ledger
                .checks
                .iter()
                .find(|h| h.check_id == input.check_id)
                .context("Missing quote check")?;
            let previous = &history.current().result;
            let mut replay = history.replacement();
            replay["equals"] = previous["expected"].clone();
            request.checks.push(serde_json::from_value(replay)?);
            pending.insert(history.check_id, previous);
        }
        request.add_checks = true;
        let page = read(request)?;
        self.validate_page(&page)?;
        if page["unresolved_citations"] != 0 || self.changed_originals(&page)? {
            return Ok(false);
        }
        for card in page["items"].as_array().context("Missing quote records")? {
            for row in card["checks"].as_array().into_iter().flatten() {
                let id = row["check_id"].as_u64().context("Missing quote ID")?;
                let previous = pending.remove(&id).context("Unexpected quote ID")?;
                if card["record_id"] != previous["record_id"]
                    || card["content_origin"] != "verified_original"
                    || ["status", "field", "expected", "original_quote"]
                        .iter()
                        .any(|&key| row[key] != previous[key])
                {
                    return Ok(false);
                }
            }
        }
        Ok(pending.is_empty())
    }

    pub(super) fn quote_warning(&self, ledger: &CheckLedger) -> Option<Value> {
        let mut ids = ledger
            .checks
            .iter()
            .filter(|history| {
                history
                    .resolution(self.revision.revision(), &self.evidence)
                    .is_some_and(|resolution| resolution.scope.is_some())
            })
            .map(|history| history.check_id);
        let examples = ids.by_ref().take(MAX_CHECKS).collect::<Vec<_>>();
        (!examples.is_empty()).then(|| json!({
            "check_ids":examples,"additional_checks":ids.count(),
            "warning":"Only literal text in the original was confirmed. The selected fields and their interpretation remain unverified. Check omitted context in the review."
        }))
    }
}

#[cfg(test)]
mod tests;
