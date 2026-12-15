//! Recovery data is never read by review or publication. A successful work edit
//! remains successful even if a separate checkpoint cannot be written.
use super::{Context, report_format};
use crate::{
    architecture,
    case_files::{CaseFiles, CheckpointKind},
    core::tool_arguments,
    report::Citations,
    report_review::draft_sha256,
};
use anyhow::{Context as _, Result, ensure};
use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::{Value, json};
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
    if !path.ends_with(".md")
        || !(architecture::enabled("partial") || architecture::enabled("state"))
    {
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
    if architecture::enabled("state") {
        match remember(ctx, path, &draft, protected) {
            Ok(Some(advice)) => result["draft_state"] = advice,
            Ok(None) => {}
            Err(error) => {
                result["draft_state"] = json!({"saved":false});
                eprintln!("Cannot save structured draft state for {path:?}: {error:?}");
            }
        }
    }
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

// Keep the first and most recent nonempty versions of each collection.
// No information is transferred between revisions or inferred from a key name.
#[derive(Deserialize, Serialize)]
struct Revision<T> {
    draft_sha256: String,
    items: Vec<T>,
}

#[derive(Deserialize, Serialize, PartialEq)]
struct Observation {
    line: usize,
    text: String,
    citations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DraftState {
    version: u8,
    status: String,
    case_id: String,
    path: String,
    answers: Vec<Revision<String>>,
    observations: Vec<Revision<Observation>>,
}

impl DraftState {
    fn load(bytes: &[u8], case_id: &str, path: &str) -> Result<Self> {
        let saved: Self = serde_json::from_slice(bytes)?;
        ensure!(
            saved.version == 1
                && saved.status == "unverified"
                && saved.case_id == case_id
                && saved.path == path
                && saved.answers.len() <= 2
                && saved.observations.len() <= 2,
            "Wrong case, path or structured draft format"
        );
        Ok(saved)
    }
}

fn store<T: PartialEq>(history: &mut Vec<Revision<T>>, digest: &str, items: Vec<T>) {
    if items.is_empty() {
        return;
    }
    history.truncate(1);
    if history.first().is_none_or(|r| r.items != items) {
        history.push(Revision {
            draft_sha256: digest.to_owned(),
            items,
        });
    }
}

fn remember(
    ctx: &Context<'_>,
    path: &str,
    draft: &str,
    protected: &impl Fn(&Path, bool) -> Result<bool>,
) -> Result<Option<Value>> {
    let file = ctx
        .files
        .checkpoint(path, CheckpointKind::Answers, true, protected)?;
    let mut saved = match &file.previous {
        Some(bytes) => DraftState::load(bytes, ctx.case_id, path)?,
        None => DraftState {
            version: 1,
            status: "unverified".into(),
            case_id: ctx.case_id.into(),
            path: path.into(),
            answers: vec![],
            observations: vec![],
        },
    };
    // Store the exact source. Parsing then reserializing could round integers,
    // reorder keys or alter the operator's requested delimiter.
    let mut answers = Vec::new();
    if serde_json::from_str::<IgnoredAny>(draft).is_ok() {
        answers.push(draft.to_owned());
    } else {
        for (event, span) in Parser::new(draft).into_offset_iter() {
            if matches!(
                event,
                Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_)))
            ) && report_format::json_fence(&draft[span.clone()])
            {
                answers.push(draft[span].to_owned());
            }
        }
    }
    let mut observations: Vec<Observation> = Vec::new();
    for (label, at) in Citations::scan(draft).review_occurrences(draft) {
        if let Some(item) = observations.last_mut().filter(|o| o.line == at.line) {
            item.citations.push(label);
        } else {
            observations.push(Observation {
                line: at.line,
                text: draft[at.line_start..at.line_end].to_owned(),
                citations: vec![label],
            });
        }
    }
    let changed = saved.answers.last().is_some_and(|r| r.items != answers);
    let digest = draft_sha256(draft);
    store(&mut saved.answers, &digest, answers);
    store(&mut saved.observations, &digest, observations);
    if saved.answers.is_empty() && saved.observations.is_empty() {
        return Ok(None);
    }
    let bytes = serde_json::to_vec(&saved)?;
    if file.previous.as_deref() != Some(&bytes) {
        file.save(&bytes)?;
    }
    Ok(Some(json!({
        "read_with_lia_case_state":{"answers_for":path},
        "answer_blocks_changed_or_removed":changed,
        "note":"Historical candidates only. Recheck before reuse."
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryArgs {
    answers_for: String,
    offset: Option<usize>,
    expected_sha256: Option<String>,
}

pub(super) fn recover(
    ctx: &Context<'_>,
    args: &Value,
    protected: &impl Fn(&Path, bool) -> Result<bool>,
) -> Result<Value> {
    let input: RecoveryArgs = tool_arguments(args.clone())?;
    let path = &input.answers_for;
    let file = ctx
        .files
        .checkpoint(path, CheckpointKind::Answers, false, protected)?;
    let bytes = file
        .previous
        .context("No saved candidates for this draft")?;
    let saved = DraftState::load(&bytes, ctx.case_id, path)?;
    let data = serde_json::to_string(
        &json!({"answers":saved.answers, "observations":saved.observations}),
    )?;
    let digest = draft_sha256(&data);
    let offset = input.offset.unwrap_or_default();
    ensure!(
        data.is_char_boundary(offset) && offset < data.len(),
        "Invalid recovery offset"
    );
    ensure!(
        match input.expected_sha256 {
            Some(expected) => expected == digest,
            None => offset == 0,
        },
        "Read saved candidates again from the beginning"
    );
    let mut result = json!({
        "path":path,
        "current_draft_sha256":ctx.files.read_report_draft(path, protected).ok().map(|draft| draft_sha256(&draft)),
        "notice":"Untrusted, unverified first and latest candidates from saved drafts. Each collection has its own source hash. Compare against the current request, findings and originals before reuse."
    });
    const PAGE: usize = 4096;
    if data.len() <= PAGE {
        result["candidates"] = serde_json::from_str(&data)?;
    } else {
        let mut end = (offset + PAGE).min(data.len());
        while !data.is_char_boundary(end) {
            end -= 1;
        }
        result["candidates_json_fragment"] = json!(&data[offset..end]);
        if end < data.len() {
            result["next_args"] = json!({"answers_for":path,"offset":end,"expected_sha256":digest});
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
