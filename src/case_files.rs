use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, File, OpenOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::state::{MAX_REPORT_BYTES, MAX_STORED_REPORT_BYTES, OperationUncertain};

const WORK_BYTES: usize = 512 * 1024;
const READ_BYTES: usize = 64 * 1024;
pub(crate) const WORK_ANCHOR_BYTES: usize = 512;
pub(crate) const WORK_LINE_READ_COUNT: usize = 128;
pub(crate) const WORK_LINE_READ_BYTES: usize = 8192;
const WORK_LINE_JSON_BYTES: usize = 18 * 1024;
pub(crate) const WORK_LINE_EDITS: usize = 32;
pub(crate) const WORK_SPAN_EDITS: usize = 128;
const STAGING_PREFIX: &str = ".lia-tmp-";
const INVALID_REVISION: &str = "expected_sha256 must contain 64 hexadecimal characters. Use restart_args with lia_work_read and copy the returned SHA-256.";

struct Area {
    directory: Dir,
    path: PathBuf,
}

pub(crate) enum WorkEdit<'a> {
    Write(&'a str),
    Append(&'a str),
    Replace { old: &'a str, new: &'a str },
    ReplaceLines(&'a [WorkLineReplacement<'a>]),
    ReplaceSpans(&'a [WorkSpanReplacement<'a>]),
}

pub(crate) struct WorkLineReplacement<'a> {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) content: &'a str,
}

pub(crate) struct WorkSpanReplacement<'a> {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) content: &'a str,
}

pub(crate) enum WorkReadTarget<'a> {
    Offset(u64),
    Anchor(&'a str),
    Lines {
        start_line: usize,
        line_count: usize,
    },
}

#[derive(Debug)]
pub(crate) enum WorkReadError {
    AnchorNotFound {
        restart_args: Value,
    },
    AnchorAmbiguous {
        first_line: usize,
        last_line: usize,
        restart_args: Value,
    },
    InvalidOffset {
        restart_args: Value,
    },
    InvalidLine {
        restart_args: Value,
        total_lines: usize,
    },
    LineExceedsLimit {
        restart_args: Value,
        line: usize,
        bytes: usize,
    },
    InvalidRevision {
        restart_args: Value,
    },
    RevisionChanged {
        restart_args: Value,
    },
}

impl fmt::Display for WorkReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnchorNotFound { .. } => f.write_str(
                "Anchor was not found. Use restart_args for a suggested line page and verify the exact text before editing."),
            Self::AnchorAmbiguous { first_line, last_line, .. } => write!(f,
                "Anchor occurs more than once. First match on line {first_line}, last on line {last_line}. Inspect the intended lines before editing."),
            Self::InvalidOffset { .. } => {
                f.write_str("The UTF-8 byte offset is outside the file or starts inside a character. Copy the last next_args or use restart_args.")
            }
            Self::InvalidRevision { .. } => f.write_str(INVALID_REVISION),
            Self::RevisionChanged { .. } => {
                f.write_str("Work file changed. Use restart_args to read the current revision and get its SHA-256.")
            }
            Self::InvalidLine { total_lines, .. } => write!(f,
                "The requested start_line is outside this file, which has {total_lines} physical lines. Use restart_args to read its first page."),
            Self::LineExceedsLimit { line, bytes, .. } => write!(f,
                "Physical line {line} ({bytes} file bytes) does not fit this line page. Use restart_args to read it."),
        }
    }
}

impl std::error::Error for WorkReadError {}

impl WorkReadError {
    pub(crate) fn response(&self) -> Value {
        match self {
            Self::AnchorNotFound { restart_args } => {
                json!({"code":"work_anchor_not_found","error":self.to_string(),"restart_args":restart_args})
            }
            Self::AnchorAmbiguous {
                first_line,
                last_line,
                restart_args,
            } => {
                json!({"code":"work_anchor_ambiguous","error":self.to_string(),
                    "first_line":first_line,"last_line":last_line,"restart_args":restart_args})
            }
            Self::InvalidOffset { restart_args } => {
                json!({"code":"invalid_work_offset","error":self.to_string(),"restart_args":restart_args})
            }
            Self::InvalidLine {
                restart_args,
                total_lines,
            } => {
                json!({"code":"invalid_work_line","error":self.to_string(),"restart_args":restart_args,"total_lines":total_lines})
            }
            Self::LineExceedsLimit {
                restart_args,
                line,
                bytes,
            } => {
                json!({"code":"work_line_exceeds_limit","error":self.to_string(),"restart_args":restart_args,"line":line,"line_bytes":bytes})
            }
            Self::InvalidRevision { restart_args } => {
                json!({"code":"work_revision_invalid","error":self.to_string(),"restart_args":restart_args})
            }
            Self::RevisionChanged { restart_args } => {
                json!({"code":"work_revision_changed","error":self.to_string(),"restart_args":restart_args})
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct WorkEditError {
    code: &'static str,
    message: String,
    restart_args: Value,
}

impl WorkEditError {
    fn new(code: &'static str, message: impl Into<String>, restart_args: Value) -> Self {
        Self {
            code,
            message: message.into(),
            restart_args,
        }
    }

    pub(crate) fn response(&self) -> Value {
        json!({"code":self.code,"error":self.message,"restart_args":self.restart_args})
    }

    pub(crate) fn required_revision(path: &str) -> Self {
        Self::new(
            "work_revision_required",
            "Append and partial replacement require expected_sha256. Read the current passage with lia_work_read before editing.",
            work_line_args(path, 1, 32, 4096, None),
        )
    }

    pub(crate) fn changed_revision(path: &str) -> Self {
        Self::new(
            "work_revision_changed",
            "Work file changed. Use restart_args with lia_work_read to read the current revision before editing.",
            work_line_args(path, 1, 32, 4096, None),
        )
    }
}

impl fmt::Display for WorkEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkEditError {}

pub struct CaseFiles {
    case_root: PathBuf,
    case: Dir,
    work: Area,
    reports: Area,
    external_reports: bool,
}

impl CaseFiles {
    pub fn new(case_root: &Path, report_dir: Option<&Path>) -> Result<Self> {
        let case_root = case_root.canonicalize().context("Resolve case directory")?;
        let case = Dir::open_ambient_dir(&case_root, ambient_authority())?;
        let work = Area {
            directory: open_subdir(&case, "work", true).context("Open case work directory")?,
            path: case_root.join("work"),
        };
        let reports = match report_dir {
            Some(path) => {
                let path = path
                    .canonicalize()
                    .context("Resolve report output directory")?;
                Area {
                    directory: Dir::open_ambient_dir(&path, ambient_authority())
                        .context("Open report output directory")?,
                    path,
                }
            }
            None => Area {
                directory: open_subdir(&case, "reports", true)
                    .context("Open case report directory")?,
                path: case_root.join("reports"),
            },
        };
        Ok(Self {
            case_root,
            case,
            work,
            reports,
            external_reports: report_dir.is_some(),
        })
    }

    pub fn case_root(&self) -> &Path {
        &self.case_root
    }

    pub(crate) fn start_checkpoint(
        &self,
        previous_report: Option<i64>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<RunCheckpoint> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|error| anyhow!("Generate checkpoint ID: {error}"))?;
        let name = format!("run-{:032x}.status.json", u128::from_ne_bytes(random));
        let path = self.case_root.join("partials").join(&name);
        ensure!(
            !path.starts_with(&self.reports.path) && !protected(&path, false)?,
            "Checkpoint overlaps report output or a registered original"
        );
        let directory = open_subdir(&self.case, "partials", true)?;
        let start = json!({
            "kind":"investigation_start", "started_at":chrono::Utc::now(),
            "previous_report_id":previous_report,
            "notice":"Launch record only. Check the case for later publications and unverified partials/*.md snapshots.",
            "resume":"If interrupted, run lia chat with the same --workspace. Inspect saved findings and open tasks with lia_case_state, then check work files and review any draft again."
        });
        let bytes = serde_json::to_vec_pretty(&start)?;
        persist(&directory, &name, &bytes, false)?;
        eprintln!("Investigation start record in case workspace at partials/{name}");
        Ok(RunCheckpoint {
            directory,
            name,
            bytes,
        })
    }

    // Keep recovery files outside both the editable work tree and publications.
    // Use the same directory capability, link checks and atomic writes as drafts.
    pub(crate) fn checkpoint(
        &self,
        path: &str,
        kind: CheckpointKind,
        create: bool,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<CheckpointFile> {
        let parts = relative_parts(path, false)?;
        let (name, parents) = parts.split_last().context("Missing draft name")?;
        let stem = name.strip_suffix(".md").context("Use a .md draft path")?;
        let (folder, name) = match kind {
            CheckpointKind::Partial => ("partials", name.to_string()),
            CheckpointKind::Answers => ("answers", format!("{stem}.json")),
        };
        ensure!(valid_part(&name), "Checkpoint file name is too long");
        self.work.require_current()?;
        let destination = self.case_root.join(folder).join(path).with_file_name(&name);
        ensure!(
            !destination.starts_with(&self.reports.path) && !protected(&destination, false)?,
            "Checkpoint overlaps report output or a registered original"
        );
        let root = open_subdir(&self.case, folder, create)?;
        let directory = walk(&root, parents, create)?;
        let previous = match directory.symlink_metadata(&name) {
            Ok(_) => Some(read_complete(&directory, &name, MAX_STORED_REPORT_BYTES)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(CheckpointFile {
            directory,
            name,
            previous,
        })
    }

    pub fn list_work(
        &self,
        path: &str,
        after: Option<&str>,
        limit: usize,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            (1..=100).contains(&limit),
            "Work file list limit must be 1–100"
        );
        if let Some(after) = after {
            ensure!(valid_part(after), "Invalid work file cursor");
        }
        let parts = relative_parts(path, true)?;
        self.work.require_current()?;
        let absolute = self.work.path.join(path);
        ensure!(
            !protected(&absolute, false)?,
            "Path refers to a registered original"
        );
        let directory = walk(&self.work.directory, &parts, false)?;
        let mut candidates = BTreeSet::new();
        for entry in directory.entries()? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !valid_part(&name)
                || after.is_some_and(|after| name.as_str() <= after)
                || candidates.len() > limit && candidates.last().is_some_and(|last| &name > last)
            {
                continue;
            }
            let kind = entry.file_type()?;
            if !(kind.is_dir() || kind.is_file()) || protected(&absolute.join(&name), false)? {
                continue;
            }
            if kind.is_file() && open_regular(&directory, &name).is_err() {
                continue;
            }
            candidates.insert(name);
            if candidates.len() > limit + 1 {
                candidates.pop_last();
            }
        }
        let truncated = candidates.len() > limit;
        let names: Vec<_> = candidates.into_iter().take(limit).collect();
        let items = names
            .iter()
            .map(|name| {
                let metadata = directory.symlink_metadata(name)?;
                let file = metadata.is_file();
                Ok(
                    json!({"name":name, "kind":if file {"file"} else {"directory"},
                "bytes":file.then(|| metadata.len())}),
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(json!({"items":items,"truncated":truncated,
            "next_after":truncated.then(|| names.last()).flatten()}))
    }

    pub(crate) fn read_work(
        &self,
        path: &str,
        target: WorkReadTarget<'_>,
        limit: usize,
        expected_sha256: Option<&str>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        let max = if matches!(target, WorkReadTarget::Lines { .. }) {
            WORK_LINE_READ_BYTES
        } else {
            READ_BYTES
        };
        ensure!(
            (4..=max).contains(&limit),
            "Work read limit must be 4–{max} bytes"
        );
        if let WorkReadTarget::Anchor(anchor) = &target {
            ensure!(
                (1..=WORK_ANCHOR_BYTES).contains(&anchor.len()),
                "Supply a literal anchor of 1–{WORK_ANCHOR_BYTES} UTF-8 bytes."
            );
            ensure!(
                anchor.len() <= limit,
                "Increase limit to fit the anchor in the excerpt."
            );
        }
        if let WorkReadTarget::Lines { line_count, .. } = &target {
            ensure!(
                (1..=WORK_LINE_READ_COUNT).contains(line_count),
                "Work line count must be 1–{WORK_LINE_READ_COUNT}"
            );
        }
        let parts = relative_parts(path, false)?;
        self.work.require_current()?;
        ensure!(
            !protected(&self.work.path.join(path), false)?,
            "Path refers to a registered original"
        );
        let (name, parents) = parts.split_last().context("Missing work file name")?;
        let directory = walk(&self.work.directory, parents, false)?;
        let (mut file, size) = open_regular(&directory, name)?;
        let restart = || match &target {
            WorkReadTarget::Offset(_) => work_page_args(path, 0, limit, None),
            WorkReadTarget::Anchor(anchor) => json!({"path":path,"limit":limit,"anchor":anchor}),
            WorkReadTarget::Lines { line_count, .. } => {
                work_line_args(path, 1, *line_count, limit, None)
            }
        };
        if let Some(expected) = expected_sha256 {
            ensure!(
                valid_work_sha256(expected),
                WorkReadError::InvalidRevision {
                    restart_args: restart()
                }
            );
        }
        let captured = if size <= WORK_BYTES as u64 {
            let bytes = read_complete_file(&mut file, size, WORK_BYTES)?;
            let digest = sha256(&bytes);
            if let Some(expected) = expected_sha256 {
                ensure!(
                    expected.eq_ignore_ascii_case(&digest),
                    WorkReadError::RevisionChanged {
                        restart_args: restart()
                    }
                );
            }
            Some((bytes, digest))
        } else {
            ensure!(
                expected_sha256.is_none(),
                "This work file exceeds the 512 KiB hash limit. Restart without expected_sha256 to read the current file."
            );
            None
        };
        let digest = captured.as_ref().map(|(_, digest)| digest.as_str());
        let offset = match target {
            WorkReadTarget::Offset(offset) => offset,
            WorkReadTarget::Anchor(anchor) => {
                let (bytes, digest) = captured
                    .as_ref()
                    .context("Anchor reads are limited to work files of up to 512 KiB")?;
                let text =
                    std::str::from_utf8(bytes).context("Anchor reads require UTF-8 work files")?;
                let (start, end) = work_excerpt(path, digest, text, anchor, limit)?;
                return Ok(
                    json!({"path":path,"offset":start,"offset_unit":"utf8_bytes",
                    "text":&text[start..end],"byte_size":size,"sha256":digest,"mode":"anchor"}),
                );
            }
            WorkReadTarget::Lines {
                start_line,
                line_count,
            } => {
                let (bytes, digest) = captured
                    .as_ref()
                    .context("Line reads are limited to work files of up to 512 KiB. Read this file by byte offset.")?;
                let text =
                    std::str::from_utf8(bytes).context("Line reads require UTF-8 work files")?;
                return work_line_page(path, text, start_line, line_count, limit, digest);
            }
        };
        let invalid_offset = || WorkReadError::InvalidOffset {
            restart_args: work_page_args(path, 0, limit, digest),
        };
        ensure!(offset <= size, invalid_offset());
        let count = (size - offset).min(limit as u64);
        let mut page = Vec::new();
        let bytes = if let Some((captured, _)) = &captured {
            &captured[offset as usize..(offset + count) as usize]
        } else {
            file.seek(SeekFrom::Start(offset))?;
            file.take(count).read_to_end(&mut page)?;
            ensure!(
                page.len() as u64 == count,
                "Work file changed; read it again"
            );
            &page
        };
        ensure!(
            offset == 0 || !bytes.first().is_some_and(|byte| byte & 0xc0 == 0x80),
            invalid_offset()
        );
        let (text, consumed) = match std::str::from_utf8(bytes) {
            Ok(text) => (text, bytes.len()),
            Err(error) if error.error_len().is_none() && offset + (bytes.len() as u64) < size => {
                let consumed = error.valid_up_to();
                (std::str::from_utf8(&bytes[..consumed])?, consumed)
            }
            Err(error) => {
                return Err(error).context(
                    "Work files must be UTF-8. Use next_offset to start at a character boundary.",
                );
            }
        };
        let end = offset + consumed as u64;
        let next_offset = (end < size).then_some(end);
        let next_args = next_offset
            .zip(digest)
            .map(|(next, sha)| work_page_args(path, next, limit, Some(sha)));
        let mut result = json!({"path":path,"offset":offset,"offset_unit":"utf8_bytes","text":text,
            "byte_size":size,"next_offset":next_offset, "sha256":digest,"next_args":next_args});
        if next_offset.is_some() && digest.is_none() {
            result["continuation_unavailable"] = json!("work_file_exceeds_hash_limit");
        }
        Ok(result)
    }

    pub fn write_work(
        &self,
        path: &str,
        content: &str,
        expected_sha256: Option<&str>,
        append: bool,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        let edit = if append {
            WorkEdit::Append(content)
        } else {
            WorkEdit::Write(content)
        };
        self.edit_work(path, edit, expected_sha256, protected)
    }

    pub(crate) fn edit_work(
        &self,
        path: &str,
        edit: WorkEdit<'_>,
        expected_sha256: Option<&str>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        let supplied_bytes = match edit {
            WorkEdit::Write(content) | WorkEdit::Append(content) => content.len(),
            WorkEdit::Replace { old, new } => old.len().max(new.len()),
            WorkEdit::ReplaceLines(edits) => {
                ensure!(
                    (1..=WORK_LINE_EDITS).contains(&edits.len()),
                    "Supply 1–{WORK_LINE_EDITS} work line replacements"
                );
                edits.iter().map(|edit| edit.content.len()).sum()
            }
            WorkEdit::ReplaceSpans(edits) => {
                ensure!(
                    (1..=WORK_SPAN_EDITS).contains(&edits.len()),
                    "Supply 1–{WORK_SPAN_EDITS} work byte-span replacements"
                );
                edits.iter().map(|edit| edit.content.len()).sum()
            }
        };
        ensure!(
            supplied_bytes <= WORK_BYTES,
            "Work file text exceeds the 512 KiB limit"
        );
        ensure!(
            matches!(edit, WorkEdit::Write(_)) || expected_sha256.is_some(),
            WorkEditError::required_revision(path)
        );
        let parts = relative_parts(path, false)?;
        self.work.require_current()?;
        ensure!(
            !protected(&self.work.path.join(path), false)?,
            "Path refers to a registered original"
        );
        let (name, parents) = parts.split_last().context("Missing work file name")?;
        let directory = walk(&self.work.directory, parents, expected_sha256.is_none())?;
        let mut previous = Vec::new();
        if let Some(expected) = expected_sha256 {
            validate_work_sha256(path, expected)?;
            previous = read_complete(&directory, name, WORK_BYTES)?;
            ensure!(
                expected.eq_ignore_ascii_case(&sha256(&previous)),
                WorkEditError::changed_revision(path)
            );
        }
        let recovery_args = || work_line_args(path, 1, 32, 4096, expected_sha256);
        let bytes: Cow<'_, [u8]> = match edit {
            WorkEdit::Write(content) => Cow::Borrowed(content.as_bytes()),
            WorkEdit::Append(content) => {
                std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                ensure!(
                    previous.len() + content.len() <= WORK_BYTES,
                    "Combined work file text exceeds the 512 KiB limit"
                );
                previous.extend_from_slice(content.as_bytes());
                Cow::Owned(previous)
            }
            WorkEdit::Replace { old, new } => {
                ensure!(!old.is_empty(), "Replacement old text must be nonempty");
                let text = std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                let restart_at =
                    |line| work_line_args(path, line, 8, WORK_LINE_READ_BYTES, expected_sha256);
                let start = text.find(old).ok_or_else(|| {
                    if let Some(line) = replacement_line_hint(text, old) {
                        WorkEditError::new(
                            "work_replace_not_found",
                            format!("No exact match. Possible passage on line {line}. Use restart_args with lia_work_read, verify the target, then replace_lines."),
                            restart_at(line),
                        )
                    } else {
                        WorkEditError::new(
                            "work_replace_not_found",
                            "No exact match. Use lia_work_read with a shorter unique anchor or page through restart_args, then replace_lines.",
                            recovery_args(),
                        )
                    }
                })?;
                if text.rfind(old) != Some(start) {
                    let line = text[..start].bytes().filter(|&b| b == b'\n').count() + 1;
                    return Err(WorkEditError::new(
                        "work_replace_ambiguous",
                        format!("Multiple exact matches starting on line {line}. Use restart_args with lia_work_read, verify the intended occurrence, then replace_lines."),
                        restart_at(line),
                    ).into());
                }
                ensure!(
                    previous.len() - old.len() + new.len() <= WORK_BYTES,
                    "Edited work file text exceeds the 512 KiB limit"
                );
                previous.splice(start..start + old.len(), new.bytes());
                Cow::Owned(previous)
            }
            WorkEdit::ReplaceLines(edits) => {
                let text = std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                Cow::Owned(replace_work_lines(text, edits, &recovery_args)?.into_bytes())
            }
            WorkEdit::ReplaceSpans(edits) => {
                let text = std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                let spans = edits
                    .iter()
                    .map(|edit| ReplacementSpan {
                        start: edit.start,
                        end: edit.end,
                        content: Cow::Borrowed(edit.content),
                    })
                    .collect();
                Cow::Owned(apply_work_spans(text, spans, &recovery_args)?.into_bytes())
            }
        };
        ensure!(
            bytes.len() <= WORK_BYTES,
            "Edited work file text exceeds the 512 KiB limit"
        );
        if let Err(error) = persist(&directory, name, &bytes, expected_sha256.is_some()) {
            if expected_sha256.is_none()
                && error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|cause| cause.kind() == io::ErrorKind::AlreadyExists)
            {
                return Err(error).context("Work file already exists. Use lia_work_read to get the current SHA-256 and edit the existing file.");
            }
            return Err(error);
        }
        Ok(json!({"path":path,"bytes":bytes.len(),"sha256":sha256(&bytes)}))
    }

    pub fn read_report_draft(
        &self,
        path: &str,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<String> {
        let parts = relative_parts(path, false)?;
        let (name, parents) = parts.split_last().context("Missing report draft name")?;
        ensure!(name.ends_with(".md"), "Report draft name must end in .md");
        self.work.require_current()?;
        ensure!(
            !protected(&self.work.path.join(path), false)?,
            "Path refers to a registered original"
        );
        let directory = walk(&self.work.directory, parents, false)?;
        String::from_utf8(read_complete(&directory, name, MAX_REPORT_BYTES)?)
            .context("Report draft must be UTF-8")
    }

    pub fn write_report(
        &self,
        path: &str,
        markdown: &str,
        evidence: &str,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            !markdown.trim().is_empty() && markdown.len() <= MAX_STORED_REPORT_BYTES,
            "Report Markdown is empty or exceeds its size limit"
        );
        let parts = relative_parts(path, false)?;
        let (name, parents) = parts.split_last().context("Missing report name")?;
        ensure!(name.ends_with(".md"), "Report name must end in .md");
        self.reports.require_current()?;
        let destination = self.reports.path.join(path);
        ensure!(
            !protected(&destination, self.external_reports)?,
            "Report output overlaps a registered original"
        );
        let directory = walk(&self.reports.directory, parents, true)?;
        let evidence_name = report_evidence_name(name)?;
        let evidence_path = destination.with_file_name(&evidence_name);
        ensure!(
            !protected(&evidence_path, self.external_reports)?,
            "Report evidence output overlaps a registered original"
        );
        // Publish the Markdown last so consumers see it only after its companion is durable.
        for target in [*name, &evidence_name] {
            match directory.symlink_metadata(target) {
                Ok(_) => anyhow::bail!("Report destination already exists: {target}"),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        persist(&directory, &evidence_name, evidence.as_bytes(), false)?;
        persist(&directory, name, markdown.as_bytes(), false).map_err(|error| {
            OperationUncertain(
                error.context("Evidence JSON was written before Markdown publication"),
            )
        })?;
        Ok(json!({
            "path":destination,"bytes":markdown.len(),"sha256":sha256(markdown.as_bytes()),
            "evidence_path":evidence_path,"evidence_bytes":evidence.len(),
        }))
    }
}

pub(crate) struct RunCheckpoint {
    directory: Dir,
    name: String,
    bytes: Vec<u8>,
}

impl RunCheckpoint {
    pub(crate) fn published(self, id: i64) -> Result<()> {
        ensure!(
            read_complete(&self.directory, &self.name, self.bytes.len())? == self.bytes,
            "Launch record was modified"
        );
        let mut record: Value = serde_json::from_slice(&self.bytes)?;
        record.as_object_mut().unwrap().remove("resume");
        record["notice"] = json!("Superseded by a reviewed publication.");
        record["published_report_id"] = json!(id);
        persist(
            &self.directory,
            &self.name,
            &serde_json::to_vec_pretty(&record)?,
            true,
        )
    }
}

pub(crate) enum CheckpointKind {
    Partial,
    Answers,
}

pub(crate) struct CheckpointFile {
    directory: Dir,
    name: String,
    pub(crate) previous: Option<Vec<u8>>,
}

impl CheckpointFile {
    pub(crate) fn save(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= MAX_STORED_REPORT_BYTES,
            "Checkpoint exceeds 2 MiB"
        );
        persist(&self.directory, &self.name, bytes, self.previous.is_some())
    }
}

pub(crate) fn report_evidence_name(path: &str) -> Result<String> {
    let parts = relative_parts(path, false)?;
    let stem = parts
        .last()
        .and_then(|name| name.strip_suffix(".md"))
        .context("Report name must end in .md")?;
    let name = format!("{stem}.evidence.json");
    ensure!(valid_part(&name), "Report evidence filename is too long");
    Ok(name)
}

impl Area {
    fn require_current(&self) -> Result<()> {
        ensure!(
            fs::symlink_metadata(&self.path)?.file_type().is_dir(),
            "Case file directory was replaced"
        );
        let expected = self.directory.dir_metadata()?;
        let current = Dir::open_ambient_dir(&self.path, ambient_authority())?.dir_metadata()?;
        ensure!(
            (expected.dev(), expected.ino()) == (current.dev(), current.ino()),
            "Case file directory was moved or replaced"
        );
        Ok(())
    }
}

fn relative_parts(path: &str, empty: bool) -> Result<Vec<&str>> {
    ensure!(path.len() <= 1024, "Case file path is too long");
    if empty && path.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<_> = path.split('/').collect();
    ensure!(
        parts.len() <= 16 && parts.iter().all(|part| valid_part(part)),
        "Use a relative case file path without . or .."
    );
    Ok(parts)
}

fn valid_part(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with(STAGING_PREFIX)
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
        && !name.ends_with(['.', ' '])
}

fn walk(root: &Dir, parts: &[&str], create: bool) -> Result<Dir> {
    let mut directory = root.try_clone()?;
    for part in parts {
        directory = open_subdir(&directory, part, create)
            .with_context(|| format!("Open case subdirectory {part}"))?;
    }
    Ok(directory)
}

fn open_subdir(directory: &Dir, part: &str, create: bool) -> io::Result<Dir> {
    match directory.open_dir_nofollow(part) {
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            match directory.create_dir(part) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                result => result?,
            }
            directory.open_dir_nofollow(part)
        }
        result => result,
    }
}

fn open_regular(directory: &Dir, name: &str) -> Result<(File, u64)> {
    ensure!(
        directory.symlink_metadata(name)?.is_file(),
        "Only regular work files can be opened"
    );
    let file = directory.open_with(
        name,
        OpenOptions::new().read(true).follow(FollowSymlinks::No),
    )?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "Linked or nonregular work files are outside the work file interface"
    );
    Ok((file, metadata.len()))
}

fn work_page_args(path: &str, offset: u64, limit: usize, expected_sha256: Option<&str>) -> Value {
    let mut args = json!({"path":path,"offset":offset,"limit":limit});
    if let Some(digest) = expected_sha256 {
        args["expected_sha256"] = json!(digest);
    }
    args
}

fn work_line_args(
    path: &str,
    start_line: usize,
    line_count: usize,
    limit: usize,
    expected_sha256: Option<&str>,
) -> Value {
    let mut args =
        json!({"path":path,"start_line":start_line,"line_count":line_count,"limit":limit});
    if let Some(digest) = expected_sha256 {
        args["expected_sha256"] = json!(digest);
    }
    args
}

// Shared words can locate a read page after a failed literal replacement.
// A hint never selects text for a write. Ties fall back to ordinary paging.
fn replacement_line_hint(text: &str, old: &str) -> Option<usize> {
    fn words(value: &str) -> impl Iterator<Item = &str> {
        value
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|w| w.len() >= 3)
    }
    let target: BTreeSet<_> = words(old).take(32).collect();
    if target.len() < 2 {
        return None;
    }
    let mut best = None;
    let mut high = 1;
    for (index, line) in text.lines().enumerate() {
        let shared = words(line)
            .filter(|word| target.contains(word))
            .collect::<BTreeSet<_>>()
            .len();
        if shared > high {
            high = shared;
            best = Some(index + 1);
        } else if shared == high {
            best = None;
        }
    }
    best
}

fn physical_line(line: &str) -> (&str, &'static str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

fn work_line_page(
    path: &str,
    text: &str,
    start_line: usize,
    line_count: usize,
    limit: usize,
    digest: &str,
) -> Result<Value> {
    let mut input = text.split_inclusive('\n');
    let total_lines = input.clone().count();
    ensure!(
        (1..=total_lines.max(1)).contains(&start_line),
        WorkReadError::InvalidLine {
            restart_args: work_line_args(path, 1, line_count, limit, Some(digest)),
            total_lines,
        }
    );
    let start_offset: usize = input.by_ref().take(start_line - 1).map(str::len).sum();
    let mut lines = Vec::new();
    let mut consumed = 0;
    let mut json_bytes = 0;
    for (index, full_line) in input.take(line_count).enumerate() {
        let line = start_line + index;
        let record = if full_line.len() <= WORK_LINE_READ_BYTES {
            let (body, ending) = physical_line(full_line);
            let ending = match ending {
                "\r\n" => Some("crlf"),
                "\n" => Some("lf"),
                _ => None,
            };
            let record = json!({"line":line,"text":body,"ending":ending});
            let record_bytes = serde_json::to_vec(&record)?.len() + 1;
            (record_bytes <= WORK_LINE_JSON_BYTES).then_some((record, record_bytes))
        } else {
            None
        };
        if consumed + full_line.len() > limit
            || record
                .as_ref()
                .is_none_or(|(_, bytes)| json_bytes + bytes > WORK_LINE_JSON_BYTES)
        {
            if !lines.is_empty() {
                break;
            }
            let restart_args = if record.is_some() {
                work_line_args(path, line, line_count, full_line.len(), Some(digest))
            } else {
                // Even fully JSON-escaped bytes fit the model result limit.
                work_page_args(path, start_offset as u64, 2048, Some(digest))
            };
            return Err(WorkReadError::LineExceedsLimit {
                restart_args,
                line,
                bytes: full_line.len(),
            }
            .into());
        }
        let (record, record_bytes) = record.expect("page size validated");
        consumed += full_line.len();
        json_bytes += record_bytes;
        lines.push(record);
    }
    let end_line = (!lines.is_empty()).then(|| start_line + lines.len() - 1);
    let next_line = end_line
        .filter(|&line| line < total_lines)
        .map(|line| line + 1);
    let next_args =
        next_line.map(|line| work_line_args(path, line, line_count, limit, Some(digest)));
    Ok(
        json!({"path":path,"mode":"lines","coordinate_space":"work_file",
              "start_line":start_line,"end_line":end_line,"total_lines":total_lines,"lines":lines,
              "byte_start":start_offset,"byte_end":start_offset+consumed,
              "byte_size":text.len(),"sha256":digest,"next_line":next_line,"next_args":next_args,
              "ends_with_newline":text.ends_with('\n')}),
    )
}

struct ReplacementSpan<'a> {
    start: usize,
    end: usize,
    content: Cow<'a, str>,
}

fn apply_work_spans(
    text: &str,
    mut edits: Vec<ReplacementSpan<'_>>,
    recovery: &impl Fn() -> Value,
) -> Result<String> {
    edits.sort_unstable_by_key(|edit| edit.start);
    let mut edited_size = text.len();
    let mut prior_end = 0;
    for edit in &edits {
        ensure!(
            edit.start < edit.end
                && text.is_char_boundary(edit.start)
                && text.is_char_boundary(edit.end),
            WorkEditError::new(
                "invalid_work_span",
                format!(
                    "Byte span {}..{} must be inside the file and end on UTF-8 character boundaries.",
                    edit.start, edit.end
                ),
                recovery(),
            )
        );
        ensure!(
            edit.start >= prior_end,
            WorkEditError::new(
                "overlapping_work_spans",
                "Work byte spans overlap.",
                recovery()
            )
        );
        edited_size = edited_size - (edit.end - edit.start) + edit.content.len();
        prior_end = edit.end;
    }
    let mut prior_end = 0;
    let mut result = String::with_capacity(edited_size);
    for edit in edits {
        result.push_str(&text[prior_end..edit.start]);
        result.push_str(&edit.content);
        prior_end = edit.end;
    }
    result.push_str(&text[prior_end..]);
    Ok(result)
}

fn replace_work_lines(
    text: &str,
    edits: &[WorkLineReplacement<'_>],
    recovery: &impl Fn() -> Value,
) -> Result<String> {
    let mut lines = text.split_inclusive('\n');
    let line_count = lines.clone().count();
    let mut ordered = edits.iter().collect::<Vec<_>>();
    ordered.sort_unstable_by_key(|edit| edit.start_line);
    let mut spans = Vec::with_capacity(edits.len());
    let mut prior_line = 0;
    let mut offset = 0;
    for edit in ordered {
        ensure!(
            edit.start_line > 0 && edit.start_line <= edit.end_line && edit.end_line <= line_count,
            WorkEditError::new(
                "invalid_work_line_range",
                format!(
                    "Line range {}–{} is outside this file, which has {line_count} physical lines.",
                    edit.start_line, edit.end_line
                ),
                recovery(),
            )
        );
        ensure!(
            edit.start_line > prior_line,
            WorkEditError::new(
                "overlapping_work_line_ranges",
                format!(
                    "Line range {}–{} overlaps an earlier replacement.",
                    edit.start_line, edit.end_line
                ),
                recovery(),
            )
        );
        let start = offset
            + lines
                .by_ref()
                .take(edit.start_line - prior_line - 1)
                .map(str::len)
                .sum::<usize>();
        let end = start
            + lines
                .by_ref()
                .take(edit.end_line - edit.start_line + 1)
                .map(str::len)
                .sum::<usize>();
        let content = replace_line_text(
            edit.content,
            &text[start..end],
            physical_line(&text[..start]).1,
        );
        spans.push(ReplacementSpan {
            start,
            end,
            content: Cow::Owned(content),
        });
        offset = end;
        prior_line = edit.end_line;
    }
    let mut result = apply_work_spans(text, spans, recovery)?;
    if !text.ends_with('\n') && result.ends_with('\n') {
        // Removing the last unterminated line can expose its predecessor's separator.
        // A final blank line needs that separator to exist as a physical line.
        let start = result[..result.len() - 1]
            .rfind('\n')
            .map_or(0, |newline| newline + 1);
        let (body, ending) = physical_line(&result[start..]);
        if !body.is_empty() {
            result.truncate(result.len() - ending.len());
        }
    }
    Ok(result)
}

fn replace_line_text(replacement: &str, target: &str, previous_ending: &str) -> String {
    let mut original = target.split_inclusive('\n');
    let mut incoming = replacement.split_inclusive('\n').peekable();
    let ending = |line: Option<&str>| line.map(|line| physical_line(line).1).unwrap_or_default();
    let fallback = [
        ending(original.clone().next()),
        previous_ending,
        ending(incoming.peek().copied()),
        "\n",
    ]
    .into_iter()
    .find(|ending| !ending.is_empty())
    .expect("LF fallback");
    let (_, final_ending) = physical_line(target);
    let mut result = String::with_capacity(replacement.len());
    while let Some(line) = incoming.next() {
        let (body, _) = physical_line(line);
        let original_ending = ending(original.next());
        result.push_str(body);
        result.push_str(if incoming.peek().is_none() {
            if body.is_empty() && final_ending.is_empty() {
                fallback
            } else {
                final_ending
            }
        } else if original_ending.is_empty() {
            fallback
        } else {
            original_ending
        });
    }
    result
}

fn work_excerpt(
    path: &str,
    digest: &str,
    text: &str,
    anchor: &str,
    limit: usize,
) -> Result<(usize, usize)> {
    let page = |line| work_line_args(path, line, 4, WORK_LINE_READ_BYTES, Some(digest));
    let matched = text
        .find(anchor)
        .ok_or_else(|| WorkReadError::AnchorNotFound {
            restart_args: page(replacement_line_hint(text, anchor).unwrap_or(1)),
        })?;
    // rfind also catches overlapping matches. Never choose one for an edit.
    if let Some(last) = text.rfind(anchor).filter(|last| *last != matched) {
        let line = |at| {
            text.as_bytes()[..at]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1
        };
        let first_line = line(matched);
        return Err(WorkReadError::AnchorAmbiguous {
            first_line,
            last_line: line(last),
            restart_args: page(first_line),
        }
        .into());
    }
    let mut start = matched.saturating_sub((limit - anchor.len()) / 2);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (start + limit).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Ok((start, end))
}

fn valid_work_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn validate_work_sha256(path: &str, digest: &str) -> Result<()> {
    ensure!(
        valid_work_sha256(digest),
        WorkEditError::new(
            "work_revision_invalid",
            INVALID_REVISION,
            work_line_args(path, 1, 32, 4096, None)
        )
    );
    Ok(())
}

fn read_complete(directory: &Dir, name: &str, limit: usize) -> Result<Vec<u8>> {
    let (mut file, size) = open_regular(directory, name)?;
    read_complete_file(&mut file, size, limit)
}

fn read_complete_file(file: &mut File, size: u64, limit: usize) -> Result<Vec<u8>> {
    ensure!(size <= limit as u64, "Work file exceeds its size limit");
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size,
        "Work file changed; read it again"
    );
    Ok(bytes)
}

pub(crate) fn persist(
    directory: &Dir,
    destination: &str,
    bytes: &[u8],
    replace: bool,
) -> Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)
        .map_err(|error| anyhow!("Generate temporary case file name: {error}"))?;
    let temporary = format!("{STAGING_PREFIX}{}", u128::from_ne_bytes(random));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = directory.open_with(&temporary, &options)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if replace {
            directory.rename(&temporary, directory, destination)?;
        } else {
            directory
                .hard_link(&temporary, directory, destination)
                .context("Create case file; the destination must not exist")?;
        }
        Ok::<_, anyhow::Error>(())
    })();
    let cleanup = directory.remove_file(&temporary);
    result?;
    if let Err(error) = cleanup
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(OperationUncertain(error.into()).into());
    }
    #[cfg(unix)]
    directory
        .open(".")
        .and_then(|dir| dir.sync_all())
        .map_err(|error| OperationUncertain(error.into()))?;
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unrestricted(_: &Path, _: bool) -> Result<bool> {
        Ok(false)
    }

    #[test]
    fn malformed_work_revisions_block_reads_and_edits_until_a_fresh_read() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let path = "draft.md";
        let original = "First\nSecond\n";
        let written = files.write_work(path, original, None, false, &unrestricted)?;
        let target = |start_line| WorkReadTarget::Lines {
            start_line,
            line_count: 1,
        };
        for invalid in ["a".repeat(63), "a".repeat(65), "x".repeat(64)] {
            let read = files
                .read_work(path, target(2), 64, Some(&invalid), &unrestricted)
                .unwrap_err();
            let read = read.downcast_ref::<WorkReadError>().unwrap().response();
            assert_eq!(read["code"], "work_revision_invalid");
            assert_eq!(read["restart_args"], work_line_args(path, 1, 1, 64, None));
            let edit = files
                .write_work(path, "Overwrite", Some(&invalid), false, &unrestricted)
                .unwrap_err();
            let edit = edit.downcast_ref::<WorkEditError>().unwrap().response();
            assert_eq!(edit["code"], "work_revision_invalid");
            assert_eq!(
                edit["restart_args"],
                work_line_args(path, 1, 32, 4096, None)
            );
        }
        let fresh = files.read_work(path, target(1), 64, None, &unrestricted)?;
        assert_eq!(fresh["sha256"], written["sha256"]);
        let expected = fresh["sha256"].as_str().unwrap().to_ascii_uppercase();
        files.write_work(path, "Last", Some(&expected), true, &unrestricted)?;
        assert_eq!(
            files.read_report_draft(path, &unrestricted)?,
            "First\nSecond\nLast"
        );
        Ok(())
    }

    #[test]
    fn work_line_pages_keep_physical_numbers_blank_lines_and_current_hash() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let path = "daily/draft.md";
        let content = "“Log”\r\n\r\nquoted\nEnd…";
        let written = files.write_work(path, content, None, false, &unrestricted)?;
        let digest = written["sha256"].as_str().unwrap();
        let read = |start_line, limit, expected| {
            files.read_work(
                path,
                WorkReadTarget::Lines {
                    start_line,
                    line_count: 4,
                },
                limit,
                expected,
                &unrestricted,
            )
        };
        let first = read(1, 13, None)?;
        assert_eq!(first["coordinate_space"], "work_file");
        assert_eq!(first["total_lines"], 4);
        assert_eq!(first["end_line"], 2);
        assert_eq!(first["byte_start"], 0);
        assert_eq!(first["byte_end"], "“Log”\r\n\r\n".len());
        assert_eq!(
            first["lines"],
            json!([
                {"line":1,"text":"“Log”","ending":"crlf"},
                {"line":2,"text":"","ending":"crlf"},
            ])
        );
        assert_eq!(
            first["next_args"],
            work_line_args(path, 3, 4, 13, Some(digest))
        );
        let second = read(3, 13, Some(digest))?;
        assert_eq!(second["byte_start"], first["byte_end"]);
        assert_eq!(second["byte_end"], content.len());
        assert_eq!(
            second["lines"],
            json!([
                {"line":3,"text":"quoted","ending":"lf"},
                {"line":4,"text":"End…","ending":null},
            ])
        );
        assert_eq!(second["ends_with_newline"], false);
        assert!(second["next_args"].is_null());
        let invalid = read(5, 13, Some(digest)).unwrap_err();
        let invalid = invalid.downcast_ref::<WorkReadError>().unwrap().response();
        assert_eq!(invalid["code"], "invalid_work_line");
        assert_eq!(invalid["total_lines"], 4);
        files.write_work(path, "new draft\n", Some(digest), false, &unrestricted)?;
        let stale = read(3, 13, Some(digest)).unwrap_err();
        let stale = stale.downcast_ref::<WorkReadError>().unwrap().response();
        assert_eq!(stale["code"], "work_revision_changed");
        assert_eq!(stale["restart_args"], work_line_args(path, 1, 4, 13, None));
        let empty = files.write_work("empty.md", "", None, false, &unrestricted)?;
        let empty = files.read_work(
            "empty.md",
            WorkReadTarget::Lines {
                start_line: 1,
                line_count: 4,
            },
            16,
            empty["sha256"].as_str(),
            &unrestricted,
        )?;
        assert_eq!(empty["total_lines"], 0);
        assert_eq!(empty["byte_start"], 0);
        assert_eq!(empty["byte_end"], 0);
        assert_eq!(empty["lines"], json!([]));
        Ok(())
    }

    #[test]
    fn work_line_reads_never_split_a_physical_line() -> Result<()> {
        for (body, fits_line_mode) in [
            ("x".repeat(100), true),
            ("x".repeat(WORK_LINE_READ_BYTES), false),
            ("\0".repeat(4000), false),
        ] {
            let fixture = tempfile::tempdir()?;
            let files = CaseFiles::new(fixture.path(), None)?;
            let path = "draft.md";
            let written =
                files.write_work(path, &format!("€\n{body}\n"), None, false, &unrestricted)?;
            let hash = written["sha256"].as_str().unwrap();
            let read = |start_line, limit| {
                files.read_work(
                    path,
                    WorkReadTarget::Lines {
                        start_line,
                        line_count: 10,
                    },
                    limit,
                    Some(hash),
                    &unrestricted,
                )
            };
            let first = read(1, 16)?;
            assert_eq!(first["next_line"], 2);
            assert_eq!(first["total_lines"], 2);
            let error = read(2, 16).unwrap_err();
            let metadata = error.downcast_ref::<WorkReadError>().unwrap().response();
            assert_eq!(metadata["code"], "work_line_exceeds_limit");
            assert_eq!(metadata["line_bytes"], body.len() + 1);
            let retry = &metadata["restart_args"];
            if fits_line_mode {
                assert_eq!(retry["limit"], body.len() + 1);
                assert_eq!(read(2, body.len() + 1)?["lines"][0]["text"], body);
            } else {
                assert_eq!(retry, &work_page_args(path, 4, 2048, Some(hash)));
            }
        }
        Ok(())
    }

    #[test]
    fn work_line_replacements_apply_atomically_against_the_same_base_lines() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let path = "draft.md";
        let original = "“Log”\r\nOld\\quoted…\r\n\r\nMiddle\nEOF";
        let written = files.write_work(path, original, None, false, &unrestricted)?;
        let digest = written["sha256"].as_str().unwrap();
        let replacement = WorkLineReplacement {
            start_line: 1,
            end_line: 2,
            content: "discarded",
        };
        for (invalid, code) in [
            (
                WorkLineReplacement {
                    start_line: 2,
                    end_line: 3,
                    content: "bad",
                },
                "overlapping_work_line_ranges",
            ),
            (
                WorkLineReplacement {
                    start_line: 0,
                    end_line: 1,
                    content: "bad",
                },
                "invalid_work_line_range",
            ),
            (
                WorkLineReplacement {
                    start_line: 5,
                    end_line: 6,
                    content: "bad",
                },
                "invalid_work_line_range",
            ),
        ] {
            let lines = [WorkLineReplacement { ..replacement }, invalid];
            let error = files
                .edit_work(
                    path,
                    WorkEdit::ReplaceLines(&lines),
                    Some(digest),
                    &unrestricted,
                )
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<WorkEditError>().unwrap().response()["code"],
                code
            );
            assert_eq!(files.read_report_draft(path, &unrestricted)?, original);
        }
        let edits = [
            WorkLineReplacement {
                start_line: 5,
                end_line: 5,
                content: "End…\nFollow\n",
            },
            WorkLineReplacement {
                start_line: 2,
                end_line: 3,
                content: "Fix…\n\nAdd…",
            },
        ];
        let missing = files
            .edit_work(path, WorkEdit::ReplaceLines(&edits), None, &unrestricted)
            .unwrap_err();
        assert_eq!(
            missing.downcast_ref::<WorkEditError>().unwrap().response()["code"],
            "work_revision_required"
        );
        let edited = files.edit_work(
            path,
            WorkEdit::ReplaceLines(&edits),
            Some(digest),
            &unrestricted,
        )?;
        let final_text = "“Log”\r\nFix…\r\n\r\nAdd…\r\nMiddle\nEnd…\nFollow";
        assert_eq!(files.read_report_draft(path, &unrestricted)?, final_text);
        assert_eq!(edited["sha256"], sha256(final_text.as_bytes()));
        let stale = files
            .edit_work(
                path,
                WorkEdit::ReplaceLines(&edits),
                Some(digest),
                &unrestricted,
            )
            .unwrap_err();
        assert_eq!(
            stale.downcast_ref::<WorkEditError>().unwrap().response()["code"],
            "work_revision_changed"
        );
        assert_eq!(files.read_report_draft(path, &unrestricted)?, final_text);
        let replace_last = |old, line, new| {
            replace_work_lines(
                old,
                &[WorkLineReplacement {
                    start_line: line,
                    end_line: line,
                    content: new,
                }],
                &|| Value::Null,
            )
        };
        assert_eq!(replace_last("a\r\nb\r\n", 2, "new")?, "a\r\nnew\r\n");
        assert_eq!(replace_last("a\r\nb", 2, "")?, "a");
        assert_eq!(replace_last("a\r\n\r\nb", 3, "")?, "a\r\n\r\n");
        assert_eq!(replace_last("a\r\nb", 2, "\n")?, "a\r\n\r\n");
        Ok(())
    }

    #[test]
    fn work_byte_spans_require_exact_utf8_ranges_and_a_current_hash() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let files = CaseFiles::new(fixture.path(), None)?;
        let path = "draft.md";
        let text = "€… [E01] End…\r\n# (Q1)";
        let written = files.write_work(path, text, None, false, &unrestricted)?;
        let digest = written["sha256"].as_str().unwrap();
        let e = text.find("[E01]").unwrap();
        let q = text.find("(Q1)").unwrap();
        for (ranges, code) in [
            ([(e, e + 5), (1, 2)], "invalid_work_span"),
            ([(e, e + 5), (e + 1, e + 4)], "overlapping_work_spans"),
        ] {
            let spans = ranges.map(|(start, end)| WorkSpanReplacement {
                start,
                end,
                content: "?",
            });
            let invalid = files
                .edit_work(
                    path,
                    WorkEdit::ReplaceSpans(&spans),
                    Some(digest),
                    &unrestricted,
                )
                .unwrap_err();
            assert_eq!(
                invalid.downcast_ref::<WorkEditError>().unwrap().response()["code"],
                code
            );
            assert_eq!(files.read_report_draft(path, &unrestricted)?, text);
        }
        let edits = [
            WorkSpanReplacement {
                start: q,
                end: q + 4,
                content: "[Q1]",
            },
            WorkSpanReplacement {
                start: e,
                end: e + 5,
                content: "[E1]",
            },
        ];
        files.edit_work(
            path,
            WorkEdit::ReplaceSpans(&edits),
            Some(digest),
            &unrestricted,
        )?;
        assert_eq!(
            files.read_report_draft(path, &unrestricted)?,
            "€… [E1] End…\r\n# [Q1]"
        );
        Ok(())
    }

    #[test]
    fn partial_work_edit_requires_a_current_digest_and_a_unique_literal_match() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let draft = "Fact: [E12]\necho “x” echo “x”\naaa\n";
        let path = "draft.md";
        let current = files.write_work(path, draft, None, false, &unrestricted)?;
        let digest = current["sha256"].as_str();
        let edit = |old, new, expected| {
            files.edit_work(
                path,
                WorkEdit::Replace { old, new },
                expected,
                &unrestricted,
            )
        };
        for old in ["", "Absent", "echo “x”", "aa"] {
            assert!(edit(old, "changed", digest).is_err());
        }
        assert!(edit("[E12]", "[E42]", None).is_err());
        assert_eq!(files.read_report_draft(path, &unrestricted)?, draft);

        let replaced = edit("[E12]", "[E42]", digest)?;
        assert!(edit("[E42]", "[E23]", digest).is_err());
        let edited = draft.replace("[E12]", "[E42]");
        assert_eq!(replaced["sha256"], sha256(edited.as_bytes()));
        edit("aaa\n", "", replaced["sha256"].as_str())?;
        assert_eq!(
            files.read_report_draft(path, &unrestricted)?,
            edited.trim_end_matches("aaa\n")
        );
        Ok(())
    }

    #[test]
    fn work_edits_use_current_hash_and_read_pages_keep_utf8() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let path = "derived/sample.txt";
        let original = "ab€…";
        let written = files.write_work(path, original, None, false, &unrestricted)?;
        assert_eq!(written["sha256"], sha256(original.as_bytes()));
        let first = files.read_work(path, WorkReadTarget::Offset(0), 4, None, &unrestricted)?;
        assert_eq!(first["text"], "ab");
        assert_eq!(first["offset_unit"], "utf8_bytes");
        assert_eq!(first["sha256"], written["sha256"]);
        assert_eq!(
            first["next_args"],
            json!({"path":path,"offset":2,"limit":4,
            "expected_sha256":written["sha256"]})
        );
        let first_digest = first["next_args"]["expected_sha256"].as_str();
        let next = files.read_work(
            first["next_args"]["path"].as_str().unwrap(),
            WorkReadTarget::Offset(first["next_args"]["offset"].as_u64().unwrap()),
            first["next_args"]["limit"].as_u64().unwrap() as usize,
            first_digest,
            &unrestricted,
        )?;
        assert_eq!(next["text"], "€");
        assert_eq!(next["sha256"], first["sha256"]);
        assert_eq!(next["next_offset"], 5);
        let last = files.read_work(path, WorkReadTarget::Offset(5), 5, None, &unrestricted)?;
        assert_eq!(last["text"], "…");
        assert!(last["next_offset"].is_null());
        assert!(last["next_args"].is_null());
        assert_eq!(last["sha256"], first["sha256"]);
        for invalid in [3, 99] {
            let error = files
                .read_work(
                    path,
                    WorkReadTarget::Offset(invalid),
                    5,
                    first_digest,
                    &unrestricted,
                )
                .unwrap_err();
            let response = error.downcast_ref::<WorkReadError>().unwrap().response();
            assert_eq!(response["code"], "invalid_work_offset");
            assert_eq!(
                response["restart_args"],
                json!({"path":path,"offset":0,"limit":5,
                "expected_sha256":written["sha256"]})
            );
        }
        let exists = files
            .write_work(path, "replace", None, false, &unrestricted)
            .unwrap_err();
        assert!(exists.to_string().contains("Work file already exists"));
        assert!(
            files
                .write_work(
                    path,
                    "replace",
                    Some(&sha256(b"stale")),
                    false,
                    &unrestricted
                )
                .is_err()
        );
        let replaced = files.write_work(
            path,
            "replace",
            first["sha256"].as_str(),
            false,
            &unrestricted,
        )?;
        assert_eq!(
            files.read_work(path, WorkReadTarget::Offset(0), 64, None, &unrestricted)?["text"],
            "replace"
        );
        let stale = files
            .read_work(
                path,
                WorkReadTarget::Offset(5),
                5,
                first_digest,
                &unrestricted,
            )
            .unwrap_err();
        let response = stale.downcast_ref::<WorkReadError>().unwrap().response();
        assert_eq!(response["code"], "work_revision_changed");
        assert_eq!(
            response["restart_args"],
            json!({"path":path,"offset":0,"limit":5})
        );
        let current = replaced["sha256"].as_str();
        let appended = files.write_work(path, " €…", current, true, &unrestricted)?;
        assert_eq!(appended["sha256"], sha256("replace €…".as_bytes()));
        assert!(
            files
                .write_work(path, " twice", current, true, &unrestricted)
                .is_err()
        );
        assert!(
            files
                .write_work(path, " missing", None, true, &unrestricted)
                .is_err()
        );
        assert_eq!(
            files.read_work(path, WorkReadTarget::Offset(0), 64, None, &unrestricted)?["text"],
            "replace €…"
        );
        files.write_work("derived/second.txt", "second", None, false, &unrestricted)?;
        let list = files.list_work("derived", None, 1, &unrestricted)?;
        assert_eq!(list["items"][0]["name"], "sample.txt");
        assert_eq!(list["next_after"], "sample.txt");
        assert_eq!(
            files.list_work("derived", list["next_after"].as_str(), 1, &unrestricted)?["items"][0]
                ["name"],
            "second.txt"
        );
        Ok(())
    }

    #[test]
    fn failed_anchors_offer_revision_bound_line_reads_without_guessing_a_match() -> Result<()> {
        let text = "€\r\nbanana\r\nReview pending decision\nbanana\n";
        let digest = sha256(text.as_bytes());
        let failed = |anchor| {
            work_excerpt("draft.md", &digest, text, anchor, 64)
                .unwrap_err()
                .downcast_ref::<WorkReadError>()
                .unwrap()
                .response()
        };
        let ambiguous = failed("ana");
        assert_eq!(ambiguous["first_line"], 2);
        assert_eq!(ambiguous["last_line"], 4);
        assert_eq!(ambiguous["restart_args"]["start_line"], 2);
        let missing = failed("Review final decision");
        assert_eq!(missing["restart_args"]["start_line"], 3);
        assert_eq!(missing["restart_args"]["expected_sha256"], digest);
        assert_eq!(failed("unknown")["restart_args"]["start_line"], 1);
        assert!(work_excerpt("draft.md", &digest, "banana", "ana", 64).is_err());
        Ok(())
    }

    #[test]
    fn work_anchor_returns_only_a_hash_bound_unique_edit_excerpt() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let path = "draft.md";
        let context = "Keep surrounding text…\n".repeat(400);
        let original = format!("{context}Change value to €10 now…\n{context}");
        let written = files.write_work(path, &original, None, false, &unrestricted)?;
        let excerpt = files.read_work(
            path,
            WorkReadTarget::Anchor("Change value to €10"),
            31,
            written["sha256"].as_str(),
            &unrestricted,
        )?;
        let old = excerpt["text"].as_str().unwrap();
        assert!(old.contains("Change value to €10"));
        assert!(old.len() <= 31);
        assert!(excerpt["offset"].as_u64().unwrap() > 4096);
        assert_eq!(excerpt["sha256"], written["sha256"]);
        let new = old.replace("€10", "€20");
        files.edit_work(
            path,
            WorkEdit::Replace { old, new: &new },
            excerpt["sha256"].as_str(),
            &unrestricted,
        )?;
        assert_eq!(
            files.read_report_draft(path, &unrestricted)?,
            original.replace("€10", "€20")
        );

        for anchor in ["", "Absent passage", "surrounding text"] {
            assert!(
                files
                    .read_work(
                        path,
                        WorkReadTarget::Anchor(anchor),
                        64,
                        None,
                        &unrestricted
                    )
                    .is_err()
            );
        }
        assert!(
            files
                .read_work(
                    path,
                    WorkReadTarget::Anchor("Change value to €20"),
                    4,
                    None,
                    &unrestricted
                )
                .is_err()
        );
        let stale = files
            .read_work(
                path,
                WorkReadTarget::Anchor("Change value to €20"),
                31,
                written["sha256"].as_str(),
                &unrestricted,
            )
            .unwrap_err();
        let response = stale.downcast_ref::<WorkReadError>().unwrap().response();
        assert_eq!(
            response["restart_args"],
            json!({"path":path,"limit":31,"anchor":"Change value to €20"})
        );
        Ok(())
    }

    #[test]
    fn oversized_work_file_discloses_unavailable_hash_bound_continuation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let path = "external.txt";
        fs::write(
            directory.path().join("work").join(path),
            "x".repeat(WORK_BYTES + 1),
        )?;
        let first = files.read_work(path, WorkReadTarget::Offset(0), 4, None, &unrestricted)?;
        assert_eq!(first["text"], "xxxx");
        assert_eq!(first["next_offset"], 4);
        assert!(first["next_args"].is_null());
        assert!(first["sha256"].is_null());
        assert_eq!(
            first["continuation_unavailable"],
            "work_file_exceeds_hash_limit"
        );
        assert!(
            files
                .read_work(path, WorkReadTarget::Anchor("x"), 4, None, &unrestricted)
                .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn work_and_report_tools_refuse_originals_links_and_traversal() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let case = directory.path().join("case");
        let originals = directory.path().join("originals");
        fs::create_dir_all(&case)?;
        fs::create_dir_all(&originals)?;
        let originals = originals.canonicalize()?;
        let source = originals.join("source.md");
        fs::write(&source, "original fixture")?;
        let guard = |path: &Path, include_roots: bool| {
            Ok(path == source || include_roots && path.starts_with(&originals))
        };
        let files = CaseFiles::new(&case, None)?;
        let original_bytes = fs::read(&source)?;
        let work = case.join("work");
        std::os::unix::fs::symlink(&originals, work.join("escape"))?;
        std::os::unix::fs::symlink(&source, work.join("symlink.md"))?;
        fs::hard_link(&source, work.join("hardlink.md"))?;
        for path in [
            "escape/source.md",
            "symlink.md",
            "hardlink.md",
            "../../originals/source.md",
        ] {
            assert!(
                files
                    .read_work(path, WorkReadTarget::Offset(0), 64, None, &guard)
                    .is_err()
            );
            assert!(
                files
                    .read_work(path, WorkReadTarget::Anchor("fixture"), 64, None, &guard)
                    .is_err()
            );
            assert!(files.read_report_draft(path, &guard).is_err());
            assert!(
                files
                    .write_work(
                        path,
                        "changed",
                        Some(&sha256(&original_bytes)),
                        false,
                        &guard
                    )
                    .is_err()
            );
        }
        assert!(
            files.list_work("", None, 20, &guard)?["items"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let external = CaseFiles::new(&case, Some(&originals))?;
        assert!(
            external
                .write_report("source.md", "injected", "{}", &guard)
                .is_err()
        );
        assert!(
            external
                .write_report("new.md", "injected", "{}", &guard)
                .is_err()
        );
        assert!(!originals.join("new.md").exists());
        fs::hard_link(&source, case.join("reports/alias.md"))?;
        assert!(
            files
                .write_report("alias.md", "injected", "{}", &guard)
                .is_err()
        );
        assert!(!case.join("reports/alias.evidence.json").exists());
        assert_eq!(fs::read(&source)?, original_bytes);
        let report =
            files.write_report("daily/timeline.md", "# Synthetic report\n", "{}", &guard)?;
        assert_eq!(
            fs::read_to_string(report["path"].as_str().unwrap())?,
            "# Synthetic report\n"
        );
        assert_eq!(
            fs::read_to_string(report["evidence_path"].as_str().unwrap())?,
            "{}"
        );
        assert!(
            files
                .write_report("daily/timeline.md", "replacement", "[]", &guard)
                .is_err()
        );
        fs::hard_link(&source, case.join("reports/block.evidence.json"))?;
        assert!(
            files
                .write_report("block.md", "injected", "{}", &guard)
                .is_err()
        );
        assert!(!case.join("reports/block.md").exists());
        Ok(())
    }
}
