use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

const SYSTEM_PATH: &str = "prompts/SYSTEM.md";
const SYSTEM: &str = include_str!("../prompts/SYSTEM.md");
pub(crate) const REPORTING_SKILL: &str = include_str!("../skills/reporting/SKILL.md");
pub(crate) const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
const MAX_FRONTMATTER_BYTES: usize = 16 * 1024;

const SKILLS: &[(&str, &str)] = &[
    (
        "log-discovery",
        include_str!("../skills/log-discovery/SKILL.md"),
    ),
    (
        "log-parsing",
        include_str!("../skills/log-parsing/SKILL.md"),
    ),
    (
        "log-investigation",
        include_str!("../skills/log-investigation/SKILL.md"),
    ),
    (
        "log-classification",
        include_str!("../skills/log-classification/SKILL.md"),
    ),
    ("reporting", REPORTING_SKILL),
];

#[derive(Default, Serialize)]
pub struct ExportSummary {
    pub created: Vec<String>,
    pub existing: Vec<String>,
}

#[derive(Deserialize)]
struct Frontmatter {
    name: String,
    description: String,
}

/// Select the standard skills and any overrides from an explicitly trusted directory.
/// Each entry indicates whether the selected skill is local.
pub(crate) fn selected_skills(config_dir: Option<&Path>) -> Result<BTreeMap<String, bool>> {
    let config_dir = config_dir
        .map(|directory| {
            let canonical = directory.canonicalize().with_context(|| {
                format!("open skill configuration directory {}", directory.display())
            })?;
            ensure!(
                canonical.is_dir(),
                "{} is not a directory",
                canonical.display()
            );
            Ok::<_, anyhow::Error>(canonical)
        })
        .transpose()?;

    let mut skills = BTreeMap::new();
    for &(name, content) in SKILLS {
        validate_frontmatter(name, content.as_bytes())?;
        skills.insert(name.to_owned(), false);
    }
    let Some(root) = config_dir else {
        return Ok(skills);
    };
    let directory = root.join("skills");
    if !directory_exists(&directory)? {
        return Ok(skills);
    }
    for entry in fs::read_dir(&directory)
        .with_context(|| format!("list skills in {}", directory.display()))?
    {
        let entry = entry?;
        let file_type = entry.file_type()?;
        ensure!(
            !file_type.is_symlink(),
            "skill path {} is a symlink",
            entry.path().display()
        );
        if !file_type.is_dir() {
            continue;
        }
        let file = entry.path().join("SKILL.md");
        let Some(file_metadata) = regular_file_metadata(&file)? else {
            continue;
        };
        validate_size(&file, file_metadata.len())?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("skill name in {} must be UTF-8", file.display()))?;
        let reader = File::open(&file).with_context(|| format!("open {}", file.display()))?;
        validate_frontmatter(&name, reader)
            .with_context(|| format!("read skill metadata in {}", file.display()))?;
        skills.insert(name, true);
    }
    Ok(skills)
}

pub(crate) fn configured_system_prompt(root: &Path) -> Result<Option<PathBuf>> {
    let path = root.join(SYSTEM_PATH);
    if !directory_exists(&root.join("prompts"))? {
        return Ok(None);
    }
    let Some(metadata) = regular_file_metadata(&path)? else {
        return Ok(None);
    };
    validate_size(&path, metadata.len())?;
    ensure!(
        !read_document(&path)?.trim().is_empty(),
        "System prompt {} is empty",
        path.display()
    );
    Ok(Some(path))
}

/// Write missing defaults into a user-selected directory.
pub fn export_defaults(dir: &Path) -> Result<ExportSummary> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let root = dir.canonicalize()?;
    let mut summary = ExportSummary::default();

    let defaults = [(SYSTEM_PATH.to_owned(), SYSTEM)].into_iter().chain(
        SKILLS
            .iter()
            .map(|&(name, content)| (skill_path(name), content)),
    );
    for (relative, content) in defaults {
        let file = Path::new(&relative);
        let mut directory = root.clone();
        for component in file.parent().context("default has no parent")?.components() {
            directory.push(component.as_os_str());
            if !directory_exists(&directory)? {
                match fs::create_dir(&directory) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        ensure!(
                            directory_exists(&directory)?,
                            "{} was removed",
                            directory.display()
                        );
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("create {}", directory.display()));
                    }
                }
            }
        }

        let path = root.join(file);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(content.as_bytes())
                    .with_context(|| format!("write {}", path.display()))?;
                summary.created.push(relative);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(file_exists(&path)?, "{} was removed", path.display());
                summary.existing.push(relative);
            }
            Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
        }
    }
    Ok(summary)
}

fn skill_path(name: &str) -> String {
    format!("skills/{name}/SKILL.md")
}

fn read_document(path: &Path) -> Result<String> {
    let mut content = String::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take((MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_string(&mut content)
        .with_context(|| format!("read UTF-8 Markdown in {}", path.display()))?;
    validate_size(path, content.len() as u64)?;
    Ok(content)
}

fn validate_size(path: &Path, bytes: u64) -> Result<()> {
    ensure!(
        bytes <= MAX_DOCUMENT_BYTES as u64,
        "Markdown document {} exceeds {MAX_DOCUMENT_BYTES} bytes",
        path.display()
    );
    Ok(())
}

fn validate_frontmatter(name: &str, reader: impl Read) -> Result<()> {
    let header = read_frontmatter(reader)?;
    ensure!(
        (1..=64).contains(&header.name.len())
            && header
                .name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !header.name.starts_with('-')
            && !header.name.ends_with('-')
            && !header.name.contains("--"),
        "invalid skill name {:?}",
        header.name
    );
    ensure!(
        header.name == name,
        "skill name {:?} must match its directory {name:?}",
        header.name
    );
    let description = header.description.trim();
    ensure!(
        (1..=1024).contains(&description.chars().count()),
        "skill description must contain 1 to 1024 characters"
    );
    Ok(())
}

fn read_frontmatter(reader: impl Read) -> Result<Frontmatter> {
    let mut reader = BufReader::new(reader.take((MAX_FRONTMATTER_BYTES + 1) as u64));
    let mut line = String::new();
    let mut offset = reader
        .read_line(&mut line)
        .context("read skill frontmatter")?;
    let delimiter = |line: &str| line.trim_end_matches(['\r', '\n']) == "---";
    ensure!(
        delimiter(line.trim_start_matches('\u{feff}')),
        "SKILL.md must start with YAML frontmatter"
    );
    let mut yaml = String::new();
    loop {
        line.clear();
        let size = reader
            .read_line(&mut line)
            .context("read skill frontmatter")?;
        offset += size;
        if size == 0 || offset > MAX_FRONTMATTER_BYTES {
            bail!("missing YAML frontmatter delimiter within {MAX_FRONTMATTER_BYTES} bytes");
        }
        if delimiter(&line) {
            return serde_yaml::from_str(&yaml).context("parse skill frontmatter");
        }
        yaml.push_str(&line);
    }
}

fn file_exists(path: &Path) -> Result<bool> {
    Ok(regular_file_metadata(path)?.is_some())
}

fn regular_file_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "{} must be a regular file",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    metadata.nlink() == 1,
                    "{} must not be a hard link",
                    path.display()
                );
            }
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn directory_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_dir(), "{} must be a directory", path.display());
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_and_selects_defaults_without_overwriting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let embedded = selected_skills(None)?;
        let export = export_defaults(dir.path())?;
        assert_eq!(export.created.len(), 6);
        assert!(export.existing.is_empty());
        assert_eq!(embedded.len(), 5);
        assert!(!embedded.contains_key("evtxecmd"));
        assert!(!dir.path().join(skill_path("evtxecmd")).exists());
        assert!(embedded.values().all(|local| !local));

        let local = selected_skills(Some(dir.path()))?;
        assert_eq!(
            local.keys().collect::<Vec<_>>(),
            embedded.keys().collect::<Vec<_>>()
        );
        assert!(local.values().all(|local| *local));
        let prompt = configured_system_prompt(dir.path())?.context("missing exported prompt")?;
        assert_eq!(read_document(&prompt)?, SYSTEM);
        for &(name, content) in SKILLS {
            assert_eq!(read_document(&dir.path().join(skill_path(name)))?, content);
        }
        fs::write(&prompt, "# My prompt")?;
        let raw = "---\r\nname: reporting\r\ndescription: My reporting guidance\r\n---\r\n# My report\r\n";
        let reporting = dir.path().join(skill_path("reporting"));
        fs::write(&reporting, raw)?;
        let export = export_defaults(dir.path())?;
        assert_eq!(export.existing.len(), 6);
        assert!(export.created.is_empty());
        assert_eq!(read_document(&prompt)?, "# My prompt");
        assert_eq!(read_document(&reporting)?, raw);
        assert_eq!(
            selected_skills(Some(dir.path()))?.get("reporting"),
            Some(&true)
        );
        Ok(())
    }

    #[test]
    fn keeps_a_user_provided_evtxecmd_skill() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let relative = skill_path("evtxecmd");
        let path = dir.path().join(&relative);
        fs::create_dir_all(path.parent().unwrap())?;
        let raw = "---\nname: evtxecmd\ndescription: Review my exported records\n---\n# My source guidance\n";
        fs::write(&path, raw)?;
        let export = export_defaults(dir.path())?;
        assert!(!export.created.contains(&relative));
        assert!(!export.existing.contains(&relative));
        assert_eq!(fs::read_to_string(path)?, raw);
        assert_eq!(
            selected_skills(Some(dir.path()))?.get("evtxecmd"),
            Some(&true)
        );
        Ok(())
    }

    #[test]
    fn selection_reads_only_skill_frontmatter() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(skill_path("custom-review"));
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(
            &path,
            b"---\nname: custom-review\ndescription: Review a custom log source\n---\n\xFF",
        )?;
        assert_eq!(
            selected_skills(Some(dir.path()))?.get("custom-review"),
            Some(&true)
        );
        assert!(read_document(&path).is_err());
        Ok(())
    }

    #[test]
    fn selection_enforces_the_complete_document_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(skill_path("fixture"));
        fs::create_dir_all(path.parent().unwrap())?;
        let header = "\u{feff}---\nname: fixture\ndescription: A large skill fixture\n---\n";
        let mut content = header.as_bytes().to_vec();
        content.resize(MAX_DOCUMENT_BYTES, b'x');
        fs::write(&path, &content)?;
        assert_eq!(
            selected_skills(Some(dir.path()))?.get("fixture"),
            Some(&true)
        );
        assert_eq!(read_document(&path)?.as_bytes(), content);

        content.push(b'y');
        fs::write(&path, content)?;
        assert!(selected_skills(Some(dir.path())).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_skill_sources_and_export_subdirectories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let redirected = dir.path().join("skills");
        std::os::unix::fs::symlink(other.path(), &redirected)?;
        assert!(selected_skills(Some(dir.path())).is_err());
        assert!(export_defaults(dir.path()).is_err());
        assert_eq!(fs::read_dir(other.path())?.count(), 0);
        Ok(())
    }
}
