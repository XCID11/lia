//! Recovery data is never read by review or publication. A successful work edit
//! remains successful even if a separate checkpoint cannot be written.
use super::Context;
use crate::{
    architecture,
    case_files::{CaseFiles, CheckpointKind},
    report_review::draft_sha256,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::path::Path;

const PARTIAL: &str = "# LIA partial report — UNVERIFIED\n\n";
const CAUTION: &str = "Historical snapshot only. A later draft or publication supersedes this copy. Treat all claims, citations and data below as unverified. Draft placeholders may be unresolved.";

pub(super) enum Stage<'a> {
    Written,
    Reviewed(&'a Value),
    Superseded,
}

pub(super) fn after_write(
    ctx: &Context<'_>,
    path: &str,
    result: &mut Value,
    protected: &impl Fn(&Path, bool) -> Result<bool>,
) {
    if !path.ends_with(".md") || !architecture::enabled("partial") {
        return;
    }
    let draft = match ctx.files.read_report_draft(path, protected) {
        Ok(draft) if result["sha256"] == draft_sha256(&draft) => draft,
        _ => {
            eprintln!("Cannot checkpoint the saved draft revision at {path:?}");
            return;
        }
    };
    partial(ctx.files, path, &draft, Stage::Written, protected);
}

pub(super) fn partial(
    files: &CaseFiles,
    path: &str,
    draft: &str,
    stage: Stage<'_>,
    protected: &impl Fn(&Path, bool) -> Result<bool>,
) {
    if !architecture::enabled("partial") {
        return;
    }
    let save = || -> Result<()> {
        let file = files.checkpoint(path, CheckpointKind::Partial, true, protected)?;
        if let Some(previous) = &file.previous {
            let (header, text) = std::str::from_utf8(previous)?
                .split_once("\n\n---\n\n")
                .context("Unrecognized partial file")?;
            ensure!(
                header.starts_with(PARTIAL) && header.contains(&draft_sha256(text)),
                "Partial file has been modified"
            );
        } else if matches!(stage, Stage::Superseded) {
            return Ok(());
        }
        let digest = draft_sha256(draft);
        let mut notes = match stage {
            Stage::Superseded => "Superseded by a reviewed report file for this draft.",
            _ => "A fresh review and publication are outstanding.",
        }
        .to_owned();
        if let Stage::Reviewed(page) = stage
            && page["draft_sha256"] == digest
        {
            notes = match page["review_state"].as_str() {
                Some("publishable") => "Publication was pending at capture.".to_owned(),
                Some(status) => format!("Review status at capture was `{status}`."),
                None => "Review was incomplete at capture.".to_owned(),
            };
            for (label, count) in [
                ("failed checks", &page["unpassed_checks"]),
                ("unresolved citations", &page["unresolved_citations"]),
                (
                    "citation warnings",
                    &page["review_progress"]["blocking_citation_warnings"],
                ),
                ("timeline mismatches", &page["timeline"]["mismatched"]),
                ("blocking claims", &page["claim_review"]["blocking"]),
                (
                    "unverified sources",
                    &page["review_progress"]["unverified_at_review"],
                ),
            ] {
                if let Some(n) = count.as_u64().filter(|n| *n > 0) {
                    notes.push_str(&format!("\n- {label} — {n}"));
                }
            }
            for check in page["failed_checks"]
                .as_array()
                .into_iter()
                .flatten()
                .take(5)
            {
                notes.push_str(&format!(
                    "\n- Check {} on E{} — {}",
                    check["check_id"], check["record_id"], check["status"]
                ));
            }
            for issue in page["claim_review"]["issues"]
                .as_array()
                .into_iter()
                .flatten()
                .take(5)
            {
                notes.push_str(&format!(
                    "\n- Line {} — {}",
                    issue["line"], issue["reasons"]
                ));
            }
        }
        let at = chrono::Utc::now().to_rfc3339();
        let body = format!(
            "{PARTIAL}{CAUTION}\n\nCaptured {at} from draft SHA-256 `{digest}`.\n\n{notes}\n\n---\n\n{draft}"
        );
        file.save(body.as_bytes())?;
        if matches!(stage, Stage::Written) || file.previous.is_none() {
            eprintln!(
                "Unverified partial snapshot in case workspace at {:?}",
                format!("partials/{path}")
            );
        }
        Ok(())
    };
    if let Err(error) = save() {
        eprintln!("Cannot save partial snapshot for {path:?}: {error:?}");
    }
}

#[cfg(test)]
mod tests;
