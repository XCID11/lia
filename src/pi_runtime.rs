use crate::skills::{MAX_DOCUMENT_BYTES, SkillCatalog, configured_system_prompt};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    env,
    ffi::OsString,
    fs::{self, DirBuilder, File, Metadata},
    io::{ErrorKind, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;

const PI_PACKAGE: &str = "@earendil-works/pi-coding-agent";
const PI_VERSION: &str = "1.9.0";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MODEL_KEY_PREFIX: &str = "LIA_PI_KEY_";

pub struct Launch {
    bundle: Bundle,
    profile: PathBuf,
    work: PathBuf,
    sessions: PathBuf,
    temporary: PathBuf,
    cloud_config: PathBuf,
    user_skills: PathBuf,
    skill_paths: Vec<PathBuf>,
    system_prompt: PathBuf,
    core_url: String,
    core_token: String,
}

impl Launch {
    pub fn new(
        case_root: &Path,
        core_url: &str,
        token: &str,
        skill_dir: Option<&Path>,
    ) -> Result<Self> {
        let (bundle, portable_profile) = Bundle::locate()?;
        let profile = profile_path(env::var_os("LIA_PI_PROFILE"), portable_profile)?;
        Self::prepare(bundle, case_root, &profile, core_url, token, skill_dir)
    }

    fn prepare(
        bundle: Bundle,
        case_root: &Path,
        profile: &Path,
        core_url: &str,
        token: &str,
        skill_dir: Option<&Path>,
    ) -> Result<Self> {
        ensure!(
            core_url
                .strip_prefix("http://")
                .and_then(|authority| authority.parse::<SocketAddr>().ok())
                .is_some_and(|address| address.ip().is_loopback() && address.port() != 0),
            "Pi requires a loopback Core URL"
        );
        ensure!(
            !token.is_empty() && token.len() <= 256,
            "Invalid Core credential"
        );
        let case_root = case_root
            .canonicalize()
            .context("Open case directory for Pi")?;
        let profile = prepare_profile(profile, &case_root)?;
        let work = private_directory(&case_root.join("work"))?;
        let sessions = private_directory(&case_root.join("pi-sessions"))?;
        ensure!(
            metadata_if_present(&work.join(".pi"))?.is_none(),
            "Remove the project-local .pi directory from the case work directory"
        );
        for entry in fs::read_dir(&sessions)? {
            let entry = entry?;
            let path = entry.path();
            ensure!(
                entry.file_type()?.is_file(),
                "Pi session storage must contain only regular files: {}",
                path.display()
            );
            ensure_regular_file(&path)?;
        }

        let temporary = private_directory(&profile.join("tmp"))?;
        let cloud_config = private_directory(&profile.join("cloud"))?;
        let skill_config = skill_dir
            .map(Path::canonicalize)
            .transpose()
            .context("Open the selected user skill configuration")?
            .unwrap_or_else(|| profile.clone());
        let user_skills = skill_config.join("skills");
        let skill_paths = skill_paths(&skill_config, &bundle.skills)?;
        let system_prompt = system_prompt_path(&skill_config, &profile, &bundle.prompt)?;
        ensure!(
            !system_prompt.starts_with(&work),
            "The system prompt must be outside the case work directory"
        );
        Ok(Self {
            bundle,
            profile,
            work,
            sessions,
            temporary,
            cloud_config,
            user_skills,
            skill_paths,
            system_prompt,
            core_url: core_url.to_owned(),
            core_token: token.to_owned(),
        })
    }

    pub fn work_dir(&self) -> &Path {
        &self.work
    }

    pub fn profile_dir(&self) -> &Path {
        &self.profile
    }

    pub fn sessions_dir(&self) -> &Path {
        &self.sessions
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.bundle.node);
        command
            .arg(&self.bundle.cli)
            .args([
                "--offline",
                "--continue",
                "--no-approve",
                "--no-builtin-tools",
                "--no-extensions",
                "--no-mcp",
                "--no-skills",
                "--no-prompt-templates",
                "--no-themes",
                "--no-context-files",
            ])
            .arg("--agent-dir")
            .arg(self.profile_dir())
            .arg("--session-dir")
            .arg(self.sessions_dir())
            .arg("--extension")
            .arg(&self.bundle.extension)
            .arg("--system-prompt")
            .arg(&self.system_prompt)
            .args([
                "--append-system-prompt",
                "Use the LIA investigation tools available in this case.",
            ])
            .current_dir(self.work_dir())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .env_clear();

        for (key, value) in env::vars_os() {
            if key.to_str().is_some_and(inherit_env) {
                command.env(key, value);
            }
        }
        // Pi also consults its agent directory during module import, before parsing flags.
        command
            .env("PI_CODING_AGENT_DIR", self.profile_dir())
            .env("PI_CODING_AGENT_SESSION_DIR", self.sessions_dir())
            .env("PI_OFFLINE", "1")
            .env("LIA_CORE_URL", &self.core_url)
            .env("LIA_CORE_TOKEN", &self.core_token)
            .env("LIA_USER_SKILLS_DIR", &self.user_skills)
            .env("LIA_BUILTIN_SKILLS_DIR", &self.bundle.skills)
            .env("LIA_SKILL_MAX_BYTES", MAX_DOCUMENT_BYTES.to_string())
            .env("TMPDIR", &self.temporary)
            .env("TMP", &self.temporary)
            .env("TEMP", &self.temporary)
            // Suppress SDK fallback to ordinary cloud files and ambient machine roles.
            .env(
                "GOOGLE_APPLICATION_CREDENTIALS",
                self.cloud_config.join("gcloud-adc.json"),
            )
            .env(
                "AWS_SHARED_CREDENTIALS_FILE",
                self.cloud_config.join("aws-credentials"),
            )
            .env("AWS_CONFIG_FILE", self.cloud_config.join("aws-config"))
            .env("AWS_EC2_METADATA_DISABLED", "true");
        for skill in &self.skill_paths {
            command.arg("--skill").arg(skill);
        }
        command
    }
}

struct Bundle {
    node: PathBuf,
    cli: PathBuf,
    extension: PathBuf,
    prompt: PathBuf,
    skills: PathBuf,
}

impl Bundle {
    fn locate() -> Result<(Self, Option<PathBuf>)> {
        let executable = env::current_exe().context("Locate LIA executable")?;
        let distribution = executable
            .parent()
            .context("LIA executable has no directory")?;
        let bundle = distribution.join("pi");
        if bundle.is_dir() {
            return Ok((
                Self::open(&bundle, &bundle)?,
                Some(distribution.join("config")),
            ));
        }
        let development = Path::new(env!("CARGO_MANIFEST_DIR"));
        let bundle = development.join("pi");
        if bundle.join("node").is_dir() {
            return Ok((Self::open(&bundle, development)?, None));
        }
        bail!(
            "Bundled Pi is missing. Use an extracted LIA release or run scripts/package-lia.sh --prepare for a source build"
        )
    }

    fn open(runtime: &Path, assets: &Path) -> Result<Self> {
        let package = runtime.join("node_modules").join(PI_PACKAGE);
        let metadata_file = package.join("package.json");
        let metadata = read_json(&metadata_file)
            .with_context(|| format!("Read bundled Pi metadata {}", metadata_file.display()))?;
        ensure!(
            metadata["name"].as_str() == Some(PI_PACKAGE)
                && metadata["version"].as_str() == Some(PI_VERSION),
            "The LIA package must contain Pi {PI_VERSION}"
        );
        let extension = runtime.join("extension/lia.ts");
        let prompt = assets.join("prompts/SYSTEM.md");
        let skills = assets.join("skills");
        let cli = package.join("dist/bundle/cli.js");
        let node = runtime
            .join("node/bin")
            .join(if cfg!(windows) { "node.exe" } else { "node" });
        for file in [&node, &cli, &extension, &prompt] {
            ensure_regular_file(file)?;
        }
        Ok(Self {
            node,
            cli,
            extension,
            prompt,
            skills: skills.canonicalize().context("Locate bundled Pi skills")?,
        })
    }
}

fn profile_path(explicit: Option<OsString>, portable: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(profile) = explicit {
        let profile = PathBuf::from(profile);
        ensure!(
            profile.is_absolute(),
            "LIA_PI_PROFILE must be an absolute path"
        );
        return Ok(profile);
    }
    if let Some(profile) = portable {
        return Ok(profile);
    }
    #[cfg(windows)]
    if let Some(base) = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(base.join("LIA/pi"));
    }
    if let Some(base) = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(base.join("lia/pi"));
    }
    Ok(home_directory()
        .context("Set LIA_PI_PROFILE to an absolute directory")?
        .join(".config/lia/pi"))
}

fn home_directory() -> Option<PathBuf> {
    env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn prepare_profile(profile: &Path, case_root: &Path) -> Result<PathBuf> {
    validate_profile_separation(&path_before_creation(profile)?, case_root)?;
    let profile = private_directory(profile)?;
    validate_profile_separation(&profile, case_root)?;
    for name in [
        "auth.json",
        "oauth.json",
        "settings.json",
        "models.json",
        "keybindings.json",
    ] {
        let file = profile.join(name);
        if metadata_if_present(&file)?.is_none() {
            continue;
        }
        ensure_regular_file(&file)?;
        let value = read_json(&file)?;
        if name == "settings.json" {
            ensure!(
                value
                    .get("packages")
                    .is_none_or(|packages| packages.as_array().is_some_and(Vec::is_empty)),
                "Pi packages are managed by LIA. Remove packages from the dedicated settings.json"
            );
        }
        if matches!(name, "auth.json" | "models.json" | "oauth.json") {
            ensure!(
                !unsafe_credential_config(&value),
                "Use an API key or LIA_PI_KEY_ reference for provider credentials in {name}"
            );
        }
    }
    Ok(profile)
}

fn validate_profile_separation(profile: &Path, case_root: &Path) -> Result<()> {
    ensure!(
        !profile.starts_with(case_root) && !case_root.starts_with(profile),
        "The Pi profile and case must be separate directories"
    );
    if let Some(home) = home_directory() {
        let home = home.canonicalize().unwrap_or(home);
        let ordinary = home.join(".pi");
        let ordinary = ordinary.canonicalize().unwrap_or(ordinary);
        ensure!(
            profile != home && !profile.starts_with(ordinary),
            "Select a dedicated LIA Pi profile"
        );
    }
    if let Some(ordinary) =
        env::var_os("PI_CODING_AGENT_DIR").and_then(|path| PathBuf::from(path).canonicalize().ok())
    {
        ensure!(
            !profile.starts_with(&ordinary) && !ordinary.starts_with(profile),
            "The LIA Pi profile must be separate from PI_CODING_AGENT_DIR"
        );
    }
    Ok(())
}

fn path_before_creation(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "The Pi profile must use an absolute path"
    );
    ensure!(
        !path
            .components()
            .any(|part| part == std::path::Component::ParentDir),
        "The Pi profile path cannot contain parent components"
    );
    for ancestor in path.ancestors() {
        if let Ok(base) = ancestor.canonicalize() {
            return Ok(base.join(path.strip_prefix(ancestor)?));
        }
    }
    bail!("Cannot resolve the Pi profile path {}", path.display())
}

fn unsafe_credential_config(value: &Value) -> bool {
    match value {
        Value::String(text) => {
            text.starts_with('!') || text.contains("$LIA_CORE_") || text.contains("${LIA_CORE_")
        }
        Value::Array(items) => items.iter().any(unsafe_credential_config),
        Value::Object(items) => items.values().any(unsafe_credential_config),
        _ => false,
    }
}

fn private_directory(path: &Path) -> Result<PathBuf> {
    if metadata_if_present(path)?.is_none() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .with_context(|| format!("Create {}", path.display()))?;
    }
    ensure!(
        fs::symlink_metadata(path)?.is_dir(),
        "{} must be a real directory",
        path.display()
    );
    path.canonicalize()
        .with_context(|| format!("Open {}", path.display()))
}

fn metadata_if_present(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Inspect {}", path.display())),
    }
}

fn ensure_regular_file(path: &Path) -> Result<Metadata> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("Inspect {}", path.display()))?;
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
    Ok(metadata)
}

fn read_json(path: &Path) -> Result<Value> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("Open {}", path.display()))?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_BYTES,
        "Pi configuration too large at {}",
        path.display()
    );
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    serde_json::from_slice(bytes)
        .with_context(|| format!("Parse Pi configuration in {}", path.display()))
}

fn skill_paths(profile: &Path, builtins: &Path) -> Result<Vec<PathBuf>> {
    let selected = SkillCatalog::new(Some(profile))?.list();
    selected
        .into_iter()
        .map(|skill| {
            let root = if skill.source.starts_with("local:") {
                profile.join("skills")
            } else {
                builtins.to_path_buf()
            };
            let directory = root.join(skill.name);
            ensure!(
                fs::symlink_metadata(&directory)?.is_dir(),
                "{} must be a real skill directory",
                directory.display()
            );
            let file = directory.join("SKILL.md");
            ensure!(
                ensure_regular_file(&file)?.len() <= MAX_DOCUMENT_BYTES as u64,
                "Skill exceeds {MAX_DOCUMENT_BYTES} bytes: {}",
                file.display()
            );
            Ok(file)
        })
        .collect()
}

fn system_prompt_path(config: &Path, profile: &Path, bundled: &Path) -> Result<PathBuf> {
    let mut custom = configured_system_prompt(config)?;
    if custom.is_none() && config != profile {
        custom = configured_system_prompt(profile)?;
    }
    let path = custom.unwrap_or_else(|| bundled.to_path_buf());
    ensure_regular_file(&path)?;
    Ok(path)
}

fn inherit_env(key: &str) -> bool {
    #[cfg(windows)]
    let uppercase = key.to_ascii_uppercase();
    #[cfg(windows)]
    let key = uppercase.as_str();
    matches!(
        key,
        "HOME"
            | "USERPROFILE"
            | "SYSTEMROOT"
            | "WINDIR"
            | "PATH"
            | "PATHEXT"
            | "LANG"
            | "LANGUAGE"
            | "TERM"
            | "COLORTERM"
            | "TERM_PROGRAM"
            | "TERM_PROGRAM_VERSION"
            | "COLORFGBG"
            | "TMUX"
            | "NO_COLOR"
            | "FORCE_COLOR"
            | "TZ"
            | "DISPLAY"
            | "WAYLAND_DISPLAY"
            | "XDG_RUNTIME_DIR"
            | "XAUTHORITY"
            | "DBUS_SESSION_BUS_ADDRESS"
            | "SSH_TTY"
    ) || key.starts_with("LC_")
        || key.starts_with(MODEL_KEY_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_profile_is_portable_unless_explicitly_overridden() -> Result<()> {
        let root = tempfile::tempdir()?;
        let portable = root.path().join("distribution/config");
        let explicit = root.path().join("existing-profile");
        assert_eq!(profile_path(None, Some(portable.clone()))?, portable);
        assert_eq!(
            profile_path(
                Some(explicit.clone().into_os_string()),
                Some(portable.clone())
            )?,
            explicit
        );
        assert!(profile_path(Some("relative-profile".into()), Some(portable.clone())).is_err());
        assert!(!explicit.exists() && !portable.exists());
        Ok(())
    }

    #[test]
    fn launch_selects_explicit_skills_and_separates_case_storage() -> Result<()> {
        let root = tempfile::tempdir()?;
        let bundle_root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let working = root.path().join("case");
        fs::create_dir(&working)?;
        let profile = root.path().join("profile");
        let selected = root.path().join("picked");
        let custom = selected.join("skills/reporting/SKILL.md");
        fs::create_dir_all(custom.parent().unwrap())?;
        fs::write(
            &custom,
            "---\nname: reporting\ndescription: A user override\n---\nReport clearly.\n",
        )?;
        let launch = Launch::prepare(
            Bundle {
                node: root.path().join("node"),
                cli: root.path().join("cli.js"),
                extension: root.path().join("extension.ts"),
                prompt: bundle_root.join("prompts/SYSTEM.md"),
                skills: bundle_root.join("skills"),
            },
            &working,
            &profile,
            "http://127.0.0.1:32123",
            "fixture-only",
            Some(&selected),
        )?;
        let command = launch.command();
        let command = command.as_std();
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(command.get_current_dir(), Some(launch.work_dir()));
        assert!(args.contains(&custom.canonicalize()?.as_os_str()));
        assert!(!args.contains(&bundle_root.join("skills/reporting/SKILL.md").as_os_str()));
        assert!(
            args.contains(
                &bundle_root
                    .join("skills/log-discovery/SKILL.md")
                    .as_os_str()
            )
        );
        assert!(launch.sessions_dir().starts_with(working.canonicalize()?));
        assert!(launch.profile_dir().starts_with(profile.canonicalize()?));
        assert!(args.contains(&bundle_root.join("prompts/SYSTEM.md").as_os_str()));
        assert!(inherit_env("HOME"));
        assert!(inherit_env("LIA_PI_KEY_POLYSTRATA"));
        #[cfg(windows)]
        assert!(inherit_env("SystemRoot") && inherit_env("systemroot"));
        for ambient in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "NODE_OPTIONS",
            "AWS_PROFILE",
            "PI_PACKAGE_DIR",
            "PI_CODING_AGENT_DIR",
            "LIA_CORE_TOKEN",
        ] {
            assert!(!inherit_env(ambient), "inherited {ambient}");
        }
        assert!(prepare_profile(&working.join("store"), &working.canonicalize()?).is_err());
        assert!(!working.join("store").exists());
        Ok(())
    }

    #[test]
    fn system_prompt_prefers_explicit_then_dedicated_configuration() -> Result<()> {
        let root = tempfile::tempdir()?;
        let bundled = root.path().join("bundle.md");
        fs::write(&bundled, "Bundled system prompt")?;
        let explicit = root.path().join("selected");
        let profile = root.path().join("profile");
        fs::create_dir_all(explicit.join("prompts"))?;
        fs::create_dir_all(profile.join("prompts"))?;
        assert_eq!(system_prompt_path(&explicit, &profile, &bundled)?, bundled);

        let profile_prompt = profile.join("prompts/SYSTEM.md");
        fs::write(&profile_prompt, "Dedicated system prompt")?;
        assert_eq!(
            system_prompt_path(&explicit, &profile, &bundled)?,
            profile_prompt
        );

        let selected = explicit.join("prompts/SYSTEM.md");
        fs::write(&selected, "Explicit system prompt")?;
        assert_eq!(system_prompt_path(&explicit, &profile, &bundled)?, selected);
        fs::write(&selected, "\n ")?;
        assert!(system_prompt_path(&explicit, &profile, &bundled).is_err());

        #[cfg(unix)]
        {
            fs::remove_file(&selected)?;
            std::os::unix::fs::symlink(&profile_prompt, &selected)?;
            assert!(system_prompt_path(&explicit, &profile, &bundled).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ordinary_credentials_links_and_unsafe_provider_options_are_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        let working = private_directory(&root.path().join("case"))?;
        let profile = private_directory(&root.path().join("profile"))?;
        let ordinary = root.path().join("ordinary-credentials.json");
        fs::write(&ordinary, "{}")?;
        let credential = profile.join("auth.json");
        std::os::unix::fs::symlink(&ordinary, &credential)?;
        assert!(prepare_profile(&profile, &working).is_err());
        fs::remove_file(&credential)?;
        fs::hard_link(&ordinary, &credential)?;
        assert!(prepare_profile(&profile, &working).is_err());
        fs::remove_file(&credential)?;
        assert_eq!(fs::read_to_string(ordinary)?, "{}");

        let settings = profile.join("settings.json");
        fs::write(&settings, r#"{"packages":["npm:unwanted-fixture"]}"#)?;
        assert!(prepare_profile(&profile, &working).is_err());
        fs::remove_file(settings)?;
        let config = profile.join("models.json");
        fs::write(
            &config,
            r#"{"providers":{"fixture":{"apiKey":"!local-credential-command"}}}"#,
        )?;
        assert!(prepare_profile(&profile, &working).is_err());
        fs::write(
            &config,
            r#"{"providers":{"fixture":{"apiKey":"${LIA_CORE_TOKEN}"}}}"#,
        )?;
        assert!(prepare_profile(&profile, &working).is_err());
        fs::write(
            &config,
            r#"{"providers":{"fixture":{"apiKey":"$LIA_PI_KEY_FIXTURE"}}}"#,
        )?;
        assert_eq!(prepare_profile(&profile, &working)?, profile);
        Ok(())
    }
}
