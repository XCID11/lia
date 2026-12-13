//! Replay the original comparisons, never the previous verdicts.
use super::*;

impl CheckHistory {
    fn replayable(&self, revision: ReviewRevision<'_>, records: &Originals) -> bool {
        let prior = self.current();
        let verified = |id| records.get(&id).is_some_and(EvidenceState::is_verified);
        prior.result["status"] == "match"
            && !prior.applies(revision, records)
            && verified(self.record_id)
            && prior.result["expected"]["evidence_id"]
                .as_i64()
                .is_none_or(verified)
    }

    pub(super) fn record_recheck(
        &mut self,
        result: Value,
        revision: ReviewRevision<'_>,
        originals: &Originals,
        decoders: &[String],
    ) -> Result<()> {
        let prior = self.current();
        ensure!(
            self.replayable(revision, originals)
                && prior.same_comparison(&result)
                && self.repair_decoders() == decoders,
            "Recheck did not reproduce the saved comparison. Restart the review."
        );
        self.attempts
            .push(CheckAttempt::new(revision, originals, decoders, result));
        Ok(())
    }
}

impl Capture {
    pub(super) fn offer_recheck(&self, page: &mut Value, ledger: &CheckLedger) {
        let revision = self.revision.revision();
        let eligible = ledger
            .checks
            .iter()
            .filter(|check| check.replayable(revision, &self.evidence))
            .count();
        if eligible == 0 || self.invalidated {
            return;
        }
        page["recheck_args"] = json!({
            "path":self.request.path, "expected_sha256":revision.draft_sha256,
            "snapshot":self.token, "recheck":true
        });
        page["recheck_summary"] = json!({"available":eligible,
            "guidance":"Copy recheck_args alone to verify earlier matches on this revision. Removed or unavailable records are skipped. Check new or changed claims separately."});
        if page["review_state"] == "field_review_needed" {
            page["next_args"] = page["recheck_args"].clone();
            page["field_check_guidance"] = json!(
                "Copy recheck_args alone to repeat prior comparisons. Submit checks for changed claims separately."
            );
        }
    }

    pub(super) fn recheck(
        &mut self,
        state: &State,
        mut request: Request,
        mut ledger: CheckLedger,
        mut read: impl FnMut(Request) -> Result<Value>,
    ) -> Result<Value> {
        let revision = self.revision.revision();
        let mut groups = BTreeMap::<Vec<String>, Vec<usize>>::new();
        for (index, history) in ledger.checks.iter().enumerate() {
            if history.replayable(revision, &self.evidence) {
                let paths = history
                    .repair_decoders()
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                groups.entry(paths).or_default().push(index);
            }
        }
        let mut checked = 0;
        let mut failed = 0;
        request.recheck = false;
        request.add_checks = true;
        // Decode paths are explicit and can change selection semantics.
        // Keep different sets apart and journal the whole operation once.
        for (paths, indices) in groups {
            let mut remaining = indices.as_slice();
            while !remaining.is_empty() {
                let mut plan = request.clone();
                plan.decode_json = paths.clone();
                let mut expected = BTreeSet::new();
                // Comparisons originally made in separate calls may exceed the
                // combined selector limit. Bound the whole plan conservatively.
                let mut bytes = serde_json::to_vec(&paths)?.len() + 32;
                for &index in remaining.iter().take(MAX_CHECKS) {
                    let history = &ledger.checks[index];
                    let mut check = history.replacement();
                    check["equals"] = history.current().result["expected"].clone();
                    bytes += serde_json::to_vec(&check)?.len();
                    if !expected.is_empty() && bytes > crate::projection::MAX_SELECTION_BYTES {
                        break;
                    }
                    expected.insert(history.check_id);
                    plan.checks.push(serde_json::from_value(check)?);
                }
                remaining = &remaining[expected.len()..];
                let mut page = read(plan)?;
                self.validate_page(&page)?;
                if page["unresolved_citations"] != 0 || self.changed_originals(&page)? {
                    self.invalidated = true;
                    // Discard any staged batches. No partial success is durable.
                    return Ok(restart_page(
                        &request.path,
                        revision,
                        &CheckLedger::load(state, &request.path)?,
                        "evidence_changed",
                    ));
                }
                let (written, ids) =
                    read_checks(&mut ledger, &mut page, revision, &paths, CheckMode::Recheck)?;
                ensure!(
                    ids == expected && written == expected.len(),
                    "Incomplete recheck. Restart the review."
                );
                checked += written;
                failed += page["unpassed_checks"]
                    .as_u64()
                    .context("Missing check count")?;
            }
        }
        if checked != 0 {
            ledger.save(state, &request.path)?;
        }
        let mut result = self.response(&ledger);
        result["recheck_summary"] = json!({"rechecked":checked,"failed":failed});
        Ok(result)
    }
}
