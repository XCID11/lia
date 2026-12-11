use std::collections::BTreeSet;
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
const STAGING_PREFIX: &str = ".lia-tmp-";

struct Area {
    directory: Dir,
    path: PathBuf,
}

pub(crate) enum WorkEdit<'a> {
    Write(&'a str),
    Append(&'a str),
    Replace { old: &'a str, new: &'a str },
}

pub struct CaseFiles {
    case_root: PathBuf,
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
            work,
            reports,
            external_reports: report_dir.is_some(),
        })
    }

    pub fn case_root(&self) -> &Path {
        &self.case_root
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

    pub fn read_work(
        &self,
        path: &str,
        offset: u64,
        limit: usize,
        expected_sha256: Option<&str>,
        protected: &impl Fn(&Path, bool) -> Result<bool>,
    ) -> Result<Value> {
        ensure!(
            (4..=READ_BYTES).contains(&limit),
            "Work read limit must be 4–65536 bytes"
        );
        let parts = relative_parts(path, false)?;
        self.work.require_current()?;
        ensure!(
            !protected(&self.work.path.join(path), false)?,
            "Path refers to a registered original"
        );
        let (name, parents) = parts.split_last().context("Missing work file name")?;
        let directory = walk(&self.work.directory, parents, false)?;
        let (mut file, size) = open_regular(&directory, name)?;
        if let Some(expected) = expected_sha256 {
            validate_work_sha256(expected)?;
        }
        let captured = if expected_sha256.is_some() || offset == 0 && size <= WORK_BYTES as u64 {
            let bytes = read_complete_file(&mut file, size, WORK_BYTES)?;
            let digest = sha256(&bytes);
            if let Some(expected) = expected_sha256 {
                ensure!(
                    expected.eq_ignore_ascii_case(&digest),
                    "Work file changed. Restart at offset 0 to get the new SHA-256."
                );
            }
            Some((bytes, digest))
        } else {
            None
        };
        ensure!(
            offset <= size,
            "UTF-8 byte offset exceeds the work file size. Use next_offset from the previous page."
        );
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
        let digest = captured.as_ref().map(|(_, digest)| digest);
        Ok(
            json!({"path":path,"offset":offset,"offset_unit":"utf8_bytes","text":text,"byte_size":size,
            "next_offset":(end < size).then_some(end), "sha256":digest}),
        )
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
        };
        ensure!(
            supplied_bytes <= WORK_BYTES,
            "Work file text exceeds the 512 KiB limit"
        );
        ensure!(
            matches!(edit, WorkEdit::Write(_)) || expected_sha256.is_some(),
            "Append and partial replacement require the current work file SHA-256"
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
            validate_work_sha256(expected)?;
            previous = read_complete(&directory, name, WORK_BYTES)?;
            ensure!(
                expected.eq_ignore_ascii_case(&sha256(&previous)),
                "Work file changed; read it again before editing"
            );
        }
        let bytes = match edit {
            WorkEdit::Write(content) => content.as_bytes(),
            WorkEdit::Append(content) => {
                std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                ensure!(
                    previous.len() + content.len() <= WORK_BYTES,
                    "Combined work file text exceeds the 512 KiB limit"
                );
                previous.extend_from_slice(content.as_bytes());
                previous.as_slice()
            }
            WorkEdit::Replace { old, new } => {
                ensure!(!old.is_empty(), "Replacement old text must be nonempty");
                let text = std::str::from_utf8(&previous).context("Work files must be UTF-8")?;
                let start = text
                    .find(old)
                    .context("Replacement old text was not found. Copy a literal passage from the current file.")?;
                ensure!(
                    text.rfind(old) == Some(start),
                    "Replacement old text must match exactly once. Include more surrounding text."
                );
                ensure!(
                    previous.len() - old.len() + new.len() <= WORK_BYTES,
                    "Edited work file text exceeds the 512 KiB limit"
                );
                previous.splice(start..start + old.len(), new.bytes());
                previous.as_slice()
            }
        };
        persist(&directory, name, bytes, expected_sha256.is_some())?;
        Ok(json!({"path":path,"bytes":bytes.len(),"sha256":sha256(bytes)}))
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

fn validate_work_sha256(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Use the 64-character hexadecimal work file SHA-256 from offset 0."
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

fn persist(directory: &Dir, destination: &str, bytes: &[u8], replace: bool) -> Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)
        .map_err(|error| anyhow!("Generate temporary case file name: {error}"))?;
    let temporary = format!("{STAGING_PREFIX}{}", u128::from_ne_bytes(random));
    let mut file = directory.open_with(
        &temporary,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No),
    )?;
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
    fn partial_work_edit_requires_a_current_digest_and_a_unique_literal_match() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let draft = "事実 [E12]\n繰り返し 繰り返し\naaa\n";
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
        for old in ["", "Absent", "繰り返し", "aa"] {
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
        let original = "ab時刻";
        let written = files.write_work(path, original, None, false, &unrestricted)?;
        assert_eq!(written["sha256"], sha256(original.as_bytes()));
        let first = files.read_work(path, 0, 4, None, &unrestricted)?;
        assert_eq!(first["text"], "ab");
        assert_eq!(first["offset_unit"], "utf8_bytes");
        assert_eq!(first["sha256"], written["sha256"]);
        let first_digest = first["sha256"].as_str();
        let next = files.read_work(
            path,
            first["next_offset"].as_u64().unwrap(),
            5,
            first_digest,
            &unrestricted,
        )?;
        assert_eq!(next["text"], "時");
        assert_eq!(next["sha256"], first["sha256"]);
        assert_eq!(next["next_offset"], 5);
        let last = files.read_work(path, 5, 5, None, &unrestricted)?;
        assert_eq!(last["text"], "刻");
        assert!(last["next_offset"].is_null());
        assert!(last["sha256"].is_null());
        assert!(
            files
                .read_work(path, 3, 5, first_digest, &unrestricted)
                .is_err()
        );
        assert!(
            files
                .write_work(path, "replace", None, false, &unrestricted)
                .is_err()
        );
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
            files.read_work(path, 0, 64, None, &unrestricted)?["text"],
            "replace"
        );
        let stale = files.read_work(path, 5, 5, first_digest, &unrestricted);
        assert!(
            stale
                .unwrap_err()
                .to_string()
                .contains("Restart at offset 0")
        );
        let current = replaced["sha256"].as_str();
        let appended = files.write_work(path, " 時刻", current, true, &unrestricted)?;
        assert_eq!(appended["sha256"], sha256("replace 時刻".as_bytes()));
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
            files.read_work(path, 0, 64, None, &unrestricted)?["text"],
            "replace 時刻"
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
            assert!(files.read_work(path, 0, 64, None, &guard).is_err());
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
