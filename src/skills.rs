use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SYSTEM_PATH: &str = "prompts/SYSTEM.md";
const SYSTEM: &str = include_str!("../prompts/SYSTEM.md");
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
    ("evtxecmd", include_str!("../skills/evtxecmd/SKILL.md")),
    ("reporting", include_str!("../skills/reporting/SKILL.md")),
];

#[derive(Clone, Serialize)]
pub struct SkillMetadata {
    pub name: String,
    pub description: String,
    pub source: String,
}

#[derive(Serialize)]
pub struct MarkdownDocument {
    pub content: String,
    /// SHA-256 of the complete UTF-8 document, including any skill frontmatter.
    pub sha256: String,
    pub source: String,
}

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

enum Document {
    BuiltIn(&'static str),
    Local,
}

struct Skill {
    metadata: SkillMetadata,
    document: Document,
}

/// An inventory of embedded skills and skills from an explicitly trusted directory.
pub struct SkillCatalog {
    config_dir: Option<PathBuf>,
    skills: BTreeMap<String, Skill>,
}

impl SkillCatalog {
    pub fn new(config_dir: Option<&Path>) -> Result<Self> {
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
            let (metadata, _) = metadata(name, content.as_bytes(), "embedded")?;
            skills.insert(
                name.to_owned(),
                Skill {
                    metadata,
                    document: Document::BuiltIn(content),
                },
            );
        }
        if let Some(root) = &config_dir {
            let directory = root.join("skills");
            if directory_exists(&directory)? {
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
                    let name = entry.file_name().into_string().map_err(|_| {
                        anyhow::anyhow!("skill name in {} must be UTF-8", file.display())
                    })?;
                    let reader =
                        File::open(&file).with_context(|| format!("open {}", file.display()))?;
                    let (metadata, _) = metadata(&name, reader, "local")
                        .with_context(|| format!("read skill metadata in {}", file.display()))?;
                    skills.insert(
                        name,
                        Skill {
                            metadata,
                            document: Document::Local,
                        },
                    );
                }
            }
        }
        Ok(Self { config_dir, skills })
    }

    pub fn list(&self) -> Vec<SkillMetadata> {
        self.skills
            .values()
            .map(|skill| skill.metadata.clone())
            .collect()
    }

    pub fn load(&self, name: &str) -> Result<MarkdownDocument> {
        let skill = self
            .skills
            .get(name)
            .with_context(|| format!("unknown skill {name:?}"))?;
        let (content, origin) = match skill.document {
            Document::BuiltIn(content) => (content.to_owned(), "embedded"),
            Document::Local => {
                let root = self
                    .config_dir
                    .as_ref()
                    .context("missing skill configuration directory")?;
                let directory = root.join("skills");
                ensure!(directory_exists(&directory)?, "skill directory was removed");
                let directory = directory.join(name);
                ensure!(
                    directory_exists(&directory)?,
                    "skill {name:?} directory was removed"
                );
                let file = directory.join("SKILL.md");
                ensure!(file_exists(&file)?, "skill {name:?} was removed");
                (read_document(&file)?, "local")
            }
        };
        let (current, body_offset) = metadata(name, content.as_bytes(), origin)?;
        ensure!(
            current.description == skill.metadata.description,
            "metadata for skill {name:?} changed; reopen the catalog"
        );
        Ok(MarkdownDocument {
            sha256: format!("{:x}", Sha256::digest(content.as_bytes())),
            content: content[body_offset..].to_owned(),
            source: skill.metadata.source.clone(),
        })
    }

    #[cfg(test)]
    pub fn system(&self) -> Result<MarkdownDocument> {
        let configured = self
            .config_dir
            .as_deref()
            .map(configured_system_prompt)
            .transpose()?
            .flatten();
        let (content, origin) = match configured {
            Some(file) => (read_document(&file)?, "local"),
            None => (SYSTEM.to_owned(), "embedded"),
        };
        ensure!(!content.trim().is_empty(), "system prompt is empty");
        Ok(MarkdownDocument {
            sha256: format!("{:x}", Sha256::digest(content.as_bytes())),
            content,
            source: format!("{origin}:{SYSTEM_PATH}"),
        })
    }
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

fn metadata(name: &str, reader: impl Read, origin: &str) -> Result<(SkillMetadata, usize)> {
    let (header, offset) = read_frontmatter(reader)?;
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
    Ok((
        SkillMetadata {
            name: header.name,
            description: description.to_owned(),
            source: format!("{origin}:{}", skill_path(name)),
        },
        offset,
    ))
}

fn read_frontmatter(reader: impl Read) -> Result<(Frontmatter, usize)> {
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
            return Ok((
                serde_yaml::from_str(&yaml).context("parse skill frontmatter")?,
                offset,
            ));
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
    fn exports_and_loads_defaults_without_overwriting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let embedded = SkillCatalog::new(None)?;
        let export = export_defaults(dir.path())?;
        assert_eq!(export.created.len(), 7);
        assert!(export.existing.is_empty());
        assert_eq!(embedded.list().len(), 6);

        let local = SkillCatalog::new(Some(dir.path()))?;
        assert_eq!(local.system()?.sha256, embedded.system()?.sha256);
        assert_eq!(
            local.load("reporting")?.sha256,
            embedded.load("reporting")?.sha256
        );
        assert_eq!(
            local.load("evtxecmd")?.sha256,
            embedded.load("evtxecmd")?.sha256
        );

        fs::write(dir.path().join(SYSTEM_PATH), "# My prompt")?;
        let export = export_defaults(dir.path())?;
        assert_eq!(export.existing.len(), 7);
        assert!(export.created.is_empty());
        assert_eq!(local.system()?.content, "# My prompt");
        assert_eq!(local.system()?.source, "local:prompts/SYSTEM.md");

        let raw = "---\r\nname: reporting\r\ndescription: My reporting guidance\r\n---\r\n# My report\r\n";
        fs::write(dir.path().join(skill_path("reporting")), raw)?;
        let local = SkillCatalog::new(Some(dir.path()))?;
        let reporting = local.load("reporting")?;
        assert_eq!(reporting.content, "# My report\r\n");
        assert_ne!(reporting.sha256, embedded.load("reporting")?.sha256);
        assert!(local.load("../reporting").is_err());
        Ok(())
    }

    #[test]
    fn catalog_loads_only_metadata_until_skill_is_requested() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(skill_path("custom-review"));
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(
            path,
            b"---\nname: custom-review\ndescription: Review a custom log source\n---\n\xFF",
        )?;
        let catalog = SkillCatalog::new(Some(dir.path()))?;
        assert!(
            catalog
                .list()
                .iter()
                .any(|skill| skill.name == "custom-review")
        );
        assert!(catalog.load("custom-review").is_err());
        Ok(())
    }

    #[test]
    fn catalog_accepts_the_complete_document_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(skill_path("fixture"));
        fs::create_dir_all(path.parent().unwrap())?;
        let header = "\u{feff}---\nname: fixture\ndescription: A large skill fixture\n---\n";
        let mut content = header.as_bytes().to_vec();
        content.resize(MAX_DOCUMENT_BYTES, b'x');
        fs::write(&path, &content)?;
        let catalog = SkillCatalog::new(Some(dir.path()))?;
        let skill = catalog.load("fixture")?;
        assert_eq!(skill.content.len(), content.len() - header.len());
        assert_eq!(skill.sha256, format!("{:x}", Sha256::digest(&content)));

        content.push(b'y');
        fs::write(&path, content)?;
        assert!(catalog.load("fixture").is_err());
        assert!(SkillCatalog::new(Some(dir.path())).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_skill_sources_and_export_subdirectories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let redirected = dir.path().join("skills");
        std::os::unix::fs::symlink(other.path(), &redirected)?;
        assert!(SkillCatalog::new(Some(dir.path())).is_err());
        assert!(export_defaults(dir.path()).is_err());
        assert_eq!(fs::read_dir(other.path())?.count(), 0);
        Ok(())
    }
}
