mod access_log;
mod architecture;
mod case_files;
mod core;
mod core_tools;
mod coverage;
mod ingest;
mod inventory;
mod materialize;
mod pi_runtime;
mod projection;
mod query;
mod reference;
mod report;
mod report_claims;
mod report_counts;
mod report_identifiers;
mod report_links;
mod report_measurement;
mod report_period;
mod report_receipt;
mod report_review;
mod report_timeline;
mod runtime;
mod skills;
mod state;
mod trace;
mod web;
mod web_assets;
mod web_files;
mod web_timeline;
#[cfg(test)]
mod workflow_tests;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use ingest::ImportOptions;
use runtime::{Workspace, audited};
use serde::Deserialize;
use serde_json::{Value, json};
use state::State;
use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{ExitCode, ExitStatus},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Directory containing investigation databases.
    #[arg(short, long, global = true, default_value = ".lia")]
    workspace: PathBuf,
    /// Directory containing trusted prompt and skill overrides.
    #[arg(long, global = true)]
    skill_dir: Option<PathBuf>,
    /// DuckDB memory limit, e.g. 512MB or 2GB.
    #[arg(long, global = true, default_value = "512MB")]
    memory: String,
    #[arg(long, global = true, default_value_t = 2)]
    threads: i64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Investigate interactively in the bundled Pi terminal interface.
    Chat(PiInput),
    /// Investigate with bundled Pi and save a reviewed report.
    Investigate {
        #[command(flatten)]
        input: PiInput,
        /// Investigation objective. Omit to follow the default investigation policy.
        #[arg(long)]
        prompt: Option<String>,
        /// Offer the dashboard during investigation and keep it open afterward.
        #[arg(long)]
        web: bool,
    },
    /// Serve the saved case dashboard on localhost.
    View {
        /// Workspace path. Defaults to the global --workspace option.
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// Export the built-in Markdown prompts and skills without overwriting files.
    Init { directory: PathBuf },
    /// List model runs and export diagnostic traces.
    #[command(hide = true)]
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
}

#[derive(Args)]
struct PiInput {
    /// Files or directories to inventory before opening the session.
    paths: Vec<PathBuf>,
    /// Existing directory for Markdown reports. Defaults to reports within the case.
    #[arg(long)]
    report_dir: Option<PathBuf>,
    /// Local dashboard port. Zero selects an available port.
    #[arg(long, default_value_t = 0)]
    port: u16,
}

#[derive(Subcommand)]
enum TraceCommand {
    /// List recorded model runs, including failed and incomplete runs.
    List,
    /// Write one run as versioned JSON Lines to stdout.
    Export { run_id: i64 },
}

const DEFAULT_OBJECTIVE: &str =
    "Investigate the supplied logs according to the system investigation policy.";

enum PiMode {
    Manual,
    Automatic { objective: Option<String> },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            match error.downcast_ref::<InvestigationExit>() {
                Some(
                    InvestigationExit::MissingOutcome
                    | InvestigationExit::Incomplete
                    | InvestigationExit::OutputLimit
                    | InvestigationExit::NoVisibleResponse,
                ) => ExitCode::from(2),
                Some(InvestigationExit::Cancelled) => ExitCode::from(130),
                None => ExitCode::FAILURE,
            }
        }
    }
}

#[derive(Debug)]
enum InvestigationExit {
    MissingOutcome,
    Incomplete,
    OutputLimit,
    NoVisibleResponse,
    Cancelled,
}

impl std::fmt::Display for InvestigationExit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MissingOutcome => "Pi exited without confirming the investigation outcome. Check the saved case before resuming.",
            Self::Incomplete => {
                "Pi finished without saving a new report. Committed investigation state is available in the case."
            }
            Self::OutputLimit => {
                "The model reached its output token limit. Committed investigation state is available in the case."
            }
            Self::NoVisibleResponse => {
                "The model stopped without a visible response or tool call. Committed state is available in the case. Resume with lia chat and the same case workspace."
            }
            Self::Cancelled => {
                "Investigation cancelled. Committed investigation state is available in the case."
            }
        })
    }
}

impl std::error::Error for InvestigationExit {}

async fn run() -> Result<()> {
    architecture::init()?;
    let Cli {
        workspace,
        skill_dir,
        memory,
        threads,
        command,
    } = Cli::parse();
    let (input, mode, keep_web) = match command {
        Command::Init { directory } => {
            return output(&serde_json::to_value(skills::export_defaults(&directory)?)?);
        }
        Command::Trace { command } => {
            let path = workspace.join(trace::FILE_NAME);
            return match command {
                TraceCommand::List => output(&trace::list(&path)?),
                TraceCommand::Export { run_id } => {
                    let mut out = io::BufWriter::new(io::stdout().lock());
                    trace::export(&path, run_id, &mut out)?;
                    out.flush()?;
                    Ok(())
                }
            };
        }
        Command::View { path, port } => {
            return view(
                path.as_deref().unwrap_or(&workspace),
                port,
                &memory,
                threads,
            )
            .await;
        }
        Command::Chat(input) => (input, PiMode::Manual, false),
        Command::Investigate { input, prompt, web } => {
            ensure!(
                prompt.as_ref().is_none_or(|value| !value.trim().is_empty()),
                "Investigation prompt is empty"
            );
            (input, PiMode::Automatic { objective: prompt }, web)
        }
    };
    let automatic = matches!(mode, PiMode::Automatic { .. });
    let workspace = Arc::new(
        Workspace::acquire(&workspace, true)?
            .context("The case is already open. Use lia view to inspect the active Core.")?,
    );
    let state_path = workspace.state_path();
    let resuming = state_path.try_exists()?;
    if resuming {
        State::open_read_only(&state_path)?;
    }
    trace::validate(&workspace.root.join(trace::FILE_NAME))?;
    let mut excluded_paths = pi_runtime::protected_paths(&workspace.root)?;
    excluded_paths.push(workspace.root.clone());
    if let Some(path) = skill_dir.as_ref() {
        excluded_paths.push(path.canonicalize().context("Resolve skill directory")?);
    }
    let conn = workspace.connect(false, &memory, threads)?;
    if let Some(path) = input.report_dir.as_ref() {
        let reports = path.canonicalize().context("Resolve report directory")?;
        ensure!(
            reports.is_dir(),
            "Report output must be an existing directory."
        );
        ensure!(
            !inventory::protected_path(&conn, &reports, true)?
                && !input
                    .paths
                    .iter()
                    .filter_map(|path| path.canonicalize().ok())
                    .any(|root| reports.starts_with(root)),
            "The report directory is inside the log inputs. Choose a separate output directory."
        );
        excluded_paths.push(reports);
    }
    check_input_separation(&conn, &excluded_paths)?;
    if automatic && resuming {
        eprintln!(
            "Resuming case {}. New inputs extend the existing investigation.",
            terminal_text(&workspace.root.display().to_string())
        );
    }
    let state = State::open(&state_path)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_signal = shutdown.clone();
    let interrupt = conn.interrupt_handle();
    let stopping = Arc::new(tokio::sync::Notify::new());
    let signal_event = stopping.clone();
    ctrlc::set_handler(move || {
        shutdown_signal.store(true, Ordering::Relaxed);
        reference::interrupt();
        interrupt.interrupt();
        signal_event.notify_waiters();
    })?;

    let previous_report = if automatic {
        state.report_page(1, None)?["items"][0]["id"].as_i64()
    } else {
        None
    };
    let start_checkpoint = if automatic && architecture::enabled("partial") {
        case_files::CaseFiles::new(&workspace.root, input.report_dir.as_deref())
            .and_then(|files| {
                files.start_checkpoint(previous_report, &|path, roots| {
                    inventory::protected_path(&conn, path, roots)
                })
            })
            .inspect_err(|error| eprintln!("Cannot save investigation start record: {error:?}"))
            .ok()
    } else {
        None
    };
    if !input.paths.is_empty() {
        let options = ImportOptions {
            excluded_paths,
            ..Default::default()
        };
        let discovered = audited(&state, "inventory", &json!({"paths": input.paths}), || {
            inventory::refresh(&conn, &input.paths, &options, &shutdown)
        });
        if automatic && shutdown.load(Ordering::Relaxed) {
            return Err(InvestigationExit::Cancelled.into());
        }
        eprintln!("{}", terminal_text(&discovered?.to_string()));
    }

    let api = case_api(
        workspace.clone(),
        conn.try_clone()?,
        input.report_dir.as_deref(),
    )?;
    if automatic {
        api.expect_report(state_path, previous_report)?;
    }
    let dashboard = Dashboard::start(
        workspace.clone(),
        input.port,
        conn,
        Some(api.clone()),
        false,
    )
    .await?;
    if !automatic || keep_web {
        dashboard.print_link();
    }
    if automatic {
        dashboard.set_status("investigating")?;
    }
    let result = launch_pi(
        &workspace,
        &dashboard,
        &api,
        skill_dir.as_deref(),
        &stopping,
        &shutdown,
        &mode,
    )
    .await;
    api.close().await;

    // A later terminal interrupt only stops viewing.
    let result = result.and_then(|exit| {
        if automatic {
            match exit {
                PiExit::Cancelled => return Err(InvestigationExit::Cancelled.into()),
                PiExit::OutputLimit => return Err(InvestigationExit::OutputLimit.into()),
                PiExit::NoVisibleResponse => {
                    return Err(InvestigationExit::NoVisibleResponse.into());
                }
                PiExit::Completed => {}
            }
            let saved = state.report_page(1, None)?["items"][0]["id"]
                .as_i64()
                .filter(|id| Some(*id) != previous_report)
                .ok_or(InvestigationExit::Incomplete)?;
            eprintln!("Saved report #{saved}");
            if let Some(record) = start_checkpoint
                && let Err(error) = record.published(saved)
            {
                eprintln!("Cannot update investigation start record: {error:?}");
            }
        }
        Ok(())
    });
    if keep_web && !shutdown.load(Ordering::Relaxed) {
        dashboard.set_status(if result.is_ok() { "ready" } else { "partial" })?;
        if let Err(error) = &result {
            eprintln!("{}", terminal_text(&format!("{error:#}")));
        }
        dashboard.wait(&stopping, &shutdown).await?;
    }
    result
}

// Recheck saved paths on resume. A newly selected profile or report directory
// must not expose files registered under an earlier configuration.
fn check_input_separation(conn: &duckdb::Connection, protected: &[PathBuf]) -> Result<()> {
    let mut check = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM (SELECT path FROM inventory_files UNION ALL SELECT path FROM sources)
         WHERE path = ? OR starts_with(path, ?))"
    )?;
    for path in protected {
        let name = path.to_str().context("Protected path is not UTF-8")?;
        let prefix = if name.ends_with(std::path::MAIN_SEPARATOR) {
            name.to_owned()
        } else {
            format!("{name}{}", std::path::MAIN_SEPARATOR)
        };
        let overlap: bool = check.query_row([name, &prefix], |row| row.get(0))?;
        ensure!(
            !overlap,
            "Saved inputs overlap a protected LIA location. Choose a different configuration or a new workspace."
        );
    }
    Ok(())
}

fn case_api(
    workspace: Arc<Workspace>,
    conn: duckdb::Connection,
    report_dir: Option<&Path>,
) -> Result<Arc<core::Api>> {
    let tools = core_tools::tools();
    let catalog = serde_json::to_value(&tools)?;
    let state_path = workspace.state_path();
    let receipt_path = state_path.clone();
    let state = State::open(&state_path)?;
    let files = case_files::CaseFiles::new(&workspace.root, report_dir)?;
    let case_id = workspace.case_id()?;
    let interrupt = conn.interrupt_handle();
    let worker = Mutex::new((
        conn,
        state,
        runtime::EvidencePager::default(),
        core_tools::GroupPager::default(),
        report_receipt::Reviews::default(),
        files,
    ));
    Ok(Arc::new(core::Api::new(
        case_id.clone(),
        workspace.root.join(trace::FILE_NAME),
        catalog,
        move |request, cancelled| {
            let _owner = &workspace;
            let mut worker = worker
                .lock()
                .map_err(|_| anyhow::anyhow!("Core database lock poisoned"))?;
            let (conn, state, evidence, groups, reviews, files) = &mut *worker;
            let mut context = core_tools::Context {
                conn,
                state,
                session: &request.session,
                cancelled,
                evidence,
                groups,
                reviews,
                files,
                case_id: &case_id,
            };
            let mut audit = request.arguments.clone();
            audit["_lia_session"] = json!(request.session);
            let operator_message_id = request.timestamp_offset_message_id.as_deref();
            if let Some(message_id) = operator_message_id {
                audit["_lia_timestamp_offset_message_id"] = json!(message_id);
            }
            let actor = match request.actor {
                core::ToolActor::Model => state::ActivityActor::Model,
                core::ToolActor::Runtime => state::ActivityActor::Runtime,
            };
            let execute = || {
                ensure!(
                    !cancelled.load(Ordering::Relaxed),
                    "Operation cancelled before execution"
                );
                let value = if operator_message_id.is_some() {
                    context.execute_with_clock(
                        &request.tool,
                        &request.arguments,
                        operator_message_id,
                    )?
                } else {
                    context.execute(&request.tool, &request.arguments)?
                };
                ensure!(
                    serde_json::to_vec(&value)?.len() <= 256 * 1024,
                    "Tool result exceeds the response budget. Narrow the scope or retrieve a shorter page."
                );
                Ok(value)
            };
            let tool = tools
                .iter()
                .find(|tool| tool.name == request.tool)
                .context("Unknown case tool")?;
            if tool.mutates(&request.arguments) {
                let kind = if core_tools::sqlite_mutation(&request.tool) {
                    state::OperationKind::Sqlite
                } else {
                    state::OperationKind::External
                };
                let receipt = state.run_operation_as(
                    &request.operation_id,
                    &request.tool,
                    &audit,
                    actor,
                    kind,
                    execute,
                )?;
                Ok(serde_json::to_value(receipt)?)
            } else {
                let result = runtime::audited_as(state, &request.tool, &audit, actor, execute)?;
                Ok(
                    json!({"status":"completed", "operation_id":request.operation_id, "result":result}),
                )
            }
        },
        move |id| {
            State::open_read_only(&receipt_path)?
                .operation(id)?
                .map(serde_json::to_value)
                .transpose()
                .map_err(Into::into)
        },
        move || {
            interrupt.interrupt();
            reference::interrupt();
        },
    )?))
}

async fn launch_pi(
    workspace: &Workspace,
    dashboard: &Dashboard,
    api: &core::Api,
    skill_dir: Option<&Path>,
    stopping: &tokio::sync::Notify,
    shutdown: &AtomicBool,
    mode: &PiMode,
) -> Result<PiExit> {
    let signaled = stopping.notified();
    tokio::pin!(signaled);
    signaled.as_mut().enable();
    if shutdown.load(Ordering::Relaxed) {
        return Ok(PiExit::Cancelled);
    }
    let launch = pi_runtime::Launch::new(
        &workspace.root,
        &dashboard.address.base(),
        api.token(),
        skill_dir,
    )?;
    if shutdown.load(Ordering::Relaxed) {
        return Ok(PiExit::Cancelled);
    }
    eprintln!("Pi profile {}", launch.profile_dir().display());
    let mut command = launch.command(matches!(mode, PiMode::Automatic { .. }))?;
    if let PiMode::Automatic { objective } = mode {
        let objective = objective.as_deref().unwrap_or(DEFAULT_OBJECTIVE);
        command.arg("--print").arg(format!(
            "<lia-investigation-objective>\n{objective}\n</lia-investigation-objective>\n\nDraft the supported findings once the main evidence is in hand. Check gaps that could change the answer during review. Identify what requires outside evidence. Publish a reviewed report."
        ));
        command.stdin(std::process::Stdio::null());
    }
    let mut child = command
        .kill_on_drop(true)
        .spawn()
        .context("Start bundled Pi")?;
    let status = tokio::select! {
        biased;
        _ = &mut signaled => {
            dashboard.interrupt.interrupt();
            match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                Ok(waited) => { waited.context("Wait for bundled Pi after interruption")?; }
                Err(_) => child.kill().await.context("Stop bundled Pi")?,
            }
            return Ok(PiExit::Cancelled);
        }
        status = child.wait() => status.context("Wait for bundled Pi")?,
    };
    if shutdown.load(Ordering::Relaxed) || interrupted_pi(status) {
        return Ok(PiExit::Cancelled);
    }
    if matches!(mode, PiMode::Automatic { .. }) {
        match api.pi_outcome() {
            None if status.success() => return Err(InvestigationExit::MissingOutcome.into()),
            Some(core::PiOutcome::Cancelled) => return Ok(PiExit::Cancelled),
            Some(core::PiOutcome::OutputLimit) => return Ok(PiExit::OutputLimit),
            Some(core::PiOutcome::NoVisibleResponse) => return Ok(PiExit::NoVisibleResponse),
            Some(core::PiOutcome::Failed) if status.success() => {
                anyhow::bail!("The model investigation failed. See the case trace for details.");
            }
            _ => {}
        }
    }
    ensure!(status.success(), "Bundled Pi exited with {status}");
    Ok(PiExit::Completed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PiExit {
    Completed,
    OutputLimit,
    NoVisibleResponse,
    Cancelled,
}

fn interrupted_pi(status: ExitStatus) -> bool {
    if status.code() == Some(130) {
        return true;
    }
    #[cfg(unix)]
    {
        // SIGINT can reach the Pi child before the parent's signal handler runs.
        std::os::unix::process::ExitStatusExt::signal(&status) == Some(2)
    }
    #[cfg(windows)]
    {
        // STATUS_CONTROL_C_EXIT if Windows interrupts the child directly.
        status.code() == Some(-1_073_741_510)
    }
}

struct Dashboard {
    active: PathBuf,
    address: DashboardAddress,
    task: tokio::task::JoinHandle<Result<()>>,
    status: PathBuf,
    cancelled: Arc<AtomicBool>,
    interrupt: Arc<duckdb::InterruptHandle>,
}

#[derive(Deserialize, serde::Serialize)]
struct DashboardAddress {
    port: u16,
    token: String,
}

impl DashboardAddress {
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn entry(&self) -> String {
        format!("{}/#access={}", self.base(), self.token)
    }
}

impl Dashboard {
    async fn start(
        workspace: Arc<Workspace>,
        port: u16,
        conn: duckdb::Connection,
        core: Option<Arc<core::Api>>,
        standalone: bool,
    ) -> Result<Self> {
        let evidence_conn = conn.try_clone()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("bind dashboard to 127.0.0.1:{port}"))?;
        let address = DashboardAddress {
            port: listener.local_addr()?.port(),
            token: core::secret()?,
        };
        let access = web::Access::new(address.port, address.token.clone());
        let active = workspace.root.join(".lia-web.json");
        match fs::remove_file(&active) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut descriptor = options.open(&active)?;
        serde_json::to_writer(&mut descriptor, &address)?;
        let root = workspace.root.clone();
        let state_path = workspace.state_path();
        let cancelled = Arc::new(AtomicBool::new(false));
        let interrupt = conn.interrupt_handle();
        let stop_view = standalone.then(|| {
            let cancelled = cancelled.clone();
            let interrupt = interrupt.clone();
            web::ViewStop::new(Arc::new(move || {
                cancelled.store(true, Ordering::Relaxed);
                reference::interrupt();
                interrupt.interrupt();
            }))
        });
        let reader = runtime::web_reader(
            conn,
            evidence_conn,
            Arc::new(Mutex::new(runtime::EvidencePager::default())),
            state_path,
            cancelled.clone(),
        );
        let status = workspace.root.join(".lia-web-status");
        let task = tokio::spawn(async move {
            let _owner = workspace;
            web::serve(root, listener, reader, core, access, stop_view).await
        });
        let dashboard = Self {
            active,
            address,
            task,
            status,
            cancelled,
            interrupt,
        };
        dashboard.set_status("ready")?;
        Ok(dashboard)
    }

    fn print_link(&self) {
        eprintln!("Dashboard {}", self.address.entry());
    }

    fn set_status(&self, status: &str) -> Result<()> {
        match fs::remove_file(&self.status) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.status)?;
        file.write_all(status.as_bytes())?;
        Ok(())
    }

    async fn wait(mut self, stopping: &tokio::sync::Notify, cancelled: &AtomicBool) -> Result<()> {
        let signaled = stopping.notified();
        tokio::pin!(signaled);
        signaled.as_mut().enable();
        if cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        tokio::select! {
            result = &mut self.task => result?,
            _ = &mut signaled => Ok(()),
        }
    }
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        reference::interrupt();
        self.interrupt.interrupt();
        self.task.abort();
        let _ = fs::remove_file(&self.active);
        let _ = fs::remove_file(&self.status);
    }
}

async fn view(path: &Path, port: u16, memory: &str, threads: i64) -> Result<()> {
    if let Some(workspace) = Workspace::acquire(path, false)? {
        let connection = workspace.connect(true, memory, threads)?;
        State::open_read_only(&workspace.state_path())?;
        let dashboard = Dashboard::start(Arc::new(workspace), port, connection, None, true).await?;
        dashboard.print_link();
        let stopping = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let notified = stopping.clone();
        let received = cancelled.clone();
        ctrlc::set_handler(move || {
            received.store(true, Ordering::Relaxed);
            notified.notify_waiters();
        })?;
        dashboard.wait(&stopping, &cancelled).await
    } else {
        let active = read_text(&path.join(".lia-web.json"), 256).context(
            "The case is busy and has no active dashboard. Try again when the case is available.",
        )?;
        let descriptor: DashboardAddress = serde_json::from_str(&active)?;
        ensure!(
            descriptor.port != 0
                && descriptor.token.len() == 64
                && descriptor
                    .token
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "Invalid case dashboard descriptor"
        );
        let response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?
            .get(format!("{}/api/dashboard/ready", descriptor.base()))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Lia {}", descriptor.token),
            )
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("The active case dashboard could not be reached"))?;
        ensure!(
            response.status() == reqwest::StatusCode::NO_CONTENT,
            "The active case dashboard refused the saved link"
        );
        println!("{}", descriptor.entry());
        Ok(())
    }
}

fn read_text(path: &Path, limit: usize) -> Result<String> {
    use std::io::Read;
    let file = fs::File::open(path).with_context(|| format!("Read {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds {limit} bytes");
    Ok(String::from_utf8(bytes)?)
}

fn output(value: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

fn terminal_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}
