mod agent;
mod conversation;
mod coverage;
mod ingest;
mod materialize;
mod query;
mod reference;
mod runtime;
mod skills;
mod state;
mod trace;
mod web;

use agent::{Agent, AgentConfig, Limits};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use conversation::{chat_loop, model_turn, terminal_text};
use ingest::{ImportOptions, LogFormat};
use query::{GroupMode, GroupScope, Search};
use runtime::{Workspace, audited};
use serde::Deserialize;
use serde_json::{Value, json};
use skills::SkillCatalog;
use state::State;
use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc,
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
    /// Sample explicit source files or directories before ingestion.
    Inspect(Input),
    /// Import a source revision with its original evidence coordinates.
    Import(Input),
    /// Persist log text for a selected time window without changing evidence IDs.
    Materialize(MaterializeArgs),
    /// Search imported records, optionally in known timestamp order.
    Query {
        #[command(flatten)]
        search: SearchArgs,
        #[command(flatten)]
        page: Page,
        #[arg(long)]
        timeline: bool,
    },
    /// Aggregate matching records by message, field, or regex match.
    Group {
        #[command(flatten)]
        search: SearchArgs,
        #[command(flatten)]
        page: Page,
    },
    /// List imported sources and parsing counters.
    Sources(Page),
    /// Resolve an evidence record and verify the original source hash.
    Read {
        id: i64,
        /// Include up to this many nearby imported records on each side.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=20))]
        context: u8,
    },
    /// Record, revise, or undo an evidence-backed classification.
    Classify {
        #[command(subcommand)]
        command: Classify,
    },
    /// Record an evidence-backed fact, hypothesis, finding, or evidence node.
    Finding(Node),
    /// Record an entity with supporting records.
    Entity(Node),
    /// Link two finding or entity nodes.
    Relate {
        from_id: i64,
        to_id: i64,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        basis: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long, value_delimiter = ',')]
        evidence: Vec<i64>,
    },
    /// Add or update an investigation task.
    Todo {
        #[command(subcommand)]
        command: Todo,
    },
    /// Compute effective classification counts for the current log snapshot.
    Coverage,
    /// Show persisted investigation state and recent activity.
    State,
    /// Save a Markdown report from an explicitly selected file.
    Report { title: String, file: PathBuf },
    /// Write a saved Markdown report to stdout.
    ExportReport { id: i64 },
    /// List model runs and export diagnostic traces.
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
    /// Inventory logs and save a triage report, optionally assisted by a model.
    Scan {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        model: Model,
        #[arg(long)]
        objective: Option<String>,
        #[arg(long)]
        web: bool,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// Investigate interactively, with commands available offline.
    Chat {
        /// Logs to import before opening the session.
        paths: Vec<PathBuf>,
        #[command(flatten)]
        model: Model,
    },
    /// Serve the workspace dashboard on localhost.
    View {
        /// Workspace path. Defaults to the global --workspace option.
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// List or read available Markdown skills.
    Skill { name: Option<String> },
    /// Export the built-in Markdown prompts and skills without overwriting files.
    Init { directory: PathBuf },
}

#[derive(Subcommand)]
enum TraceCommand {
    /// List recorded model runs, including failed and incomplete runs.
    List,
    /// Write one run as versioned JSON Lines to stdout.
    Export { run_id: i64 },
}

#[derive(Args)]
struct Input {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[arg(long)]
    format: Option<LogFormat>,
    #[arg(long)]
    filename_contains: Option<String>,
    #[arg(long)]
    contains: Option<String>,
    #[arg(long)]
    regex: Option<String>,
    /// Inclusive RFC3339 lower bound.
    #[arg(long)]
    since: Option<DateTime<Utc>>,
    /// Exclusive RFC3339 upper bound.
    #[arg(long)]
    until: Option<DateTime<Utc>>,
    /// Explicit JSON parser definition.
    #[arg(long)]
    parser: Option<PathBuf>,
    #[arg(long, default_value_t = 1_048_576)]
    max_record_bytes: usize,
}

impl Input {
    fn options(&self, excluded_directory: Option<PathBuf>) -> Result<ImportOptions> {
        Ok(ImportOptions {
            format: self.format,
            filename_contains: self.filename_contains.clone(),
            contains: self.contains.clone(),
            regex: self.regex.clone(),
            since: self.since,
            until: self.until,
            parser: self
                .parser
                .as_deref()
                .map(|path| {
                    serde_json::from_str(&read_text(path, 131_072)?)
                        .with_context(|| format!("Parse definition {}", path.display()))
                })
                .transpose()?,
            max_record_bytes: self.max_record_bytes,
            excluded_directory,
        })
    }
}

#[derive(Args)]
struct MaterializeArgs {
    source_id: i64,
    /// Calendar day in UTC, formatted as YYYY-MM-DD.
    #[arg(long, conflicts_with_all = ["from", "to"], required_unless_present = "from")]
    day: Option<NaiveDate>,
    /// Inclusive RFC3339 start of the selected window.
    #[arg(long, requires = "to")]
    from: Option<DateTime<Utc>>,
    /// Exclusive RFC3339 end of the selected window.
    #[arg(long, requires = "from")]
    to: Option<DateTime<Utc>>,
}

impl MaterializeArgs {
    fn window(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        if let Some(day) = self.day {
            return runtime::utc_day_window(day);
        }
        let (from, to) = self
            .from
            .zip(self.to)
            .context("select --day or use --from and --to")?;
        ensure!(from < to, "--from must precede --to");
        Ok((from, to))
    }
}

#[derive(Args, Default)]
struct SearchArgs {
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    source: Option<i64>,
    #[arg(long)]
    id: Option<i64>,
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    to: Option<String>,
    /// SHA-256 group key from the group command.
    #[arg(long)]
    group: Option<String>,
    #[arg(long, conflicts_with_all = ["field", "pattern"])]
    exact: bool,
    #[arg(long, conflicts_with = "pattern")]
    field: Option<String>,
    #[arg(long)]
    pattern: Option<String>,
}

impl SearchArgs {
    fn mode(&self) -> GroupMode {
        if let Some(field) = &self.field {
            GroupMode::Field {
                field: field.clone(),
            }
        } else if let Some(pattern) = &self.pattern {
            GroupMode::Pattern {
                pattern: pattern.clone(),
            }
        } else if self.exact {
            GroupMode::Exact
        } else {
            GroupMode::Normalized
        }
    }

    fn filter(&self) -> Search {
        Search {
            text: self.text.clone(),
            source: self.source,
            id: self.id,
            from: self.from.clone(),
            to: self.to.clone(),
            group: self.group.as_ref().map(|digest| GroupScope {
                mode: self.mode(),
                key_sha256: digest.clone(),
            }),
        }
    }

    fn selector(&self) -> Result<Search> {
        ensure!(
            self.group.is_some() || matches!(self.mode(), GroupMode::Normalized),
            "--exact, --field and --pattern select the grouping mode; provide --group to filter records"
        );
        Ok(self.filter())
    }
}

#[derive(Args)]
struct Page {
    #[arg(long, default_value_t = 25)]
    limit: usize,
    #[arg(long, default_value_t = 0)]
    offset: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum Judgment {
    Benign,
    Suspicious,
    Undetermined,
}

impl Judgment {
    fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Suspicious => "suspicious",
            Self::Undetermined => "undetermined",
        }
    }
}

#[derive(Args)]
struct Decision {
    #[arg(value_enum)]
    status: Judgment,
    #[arg(long)]
    reason: String,
    #[arg(long, value_delimiter = ',', required = true)]
    evidence: Vec<i64>,
    #[arg(long, default_value = "analyst")]
    actor: String,
}

#[derive(Subcommand)]
enum Classify {
    Set {
        #[command(flatten)]
        decision: Decision,
        #[command(flatten)]
        search: SearchArgs,
        /// Intentionally classify every record in the current import snapshot.
        #[arg(long)]
        all: bool,
    },
    Revise {
        classification_id: i64,
        #[command(flatten)]
        decision: Decision,
    },
    Undo {
        classification_id: i64,
        #[arg(long, default_value = "analyst")]
        actor: String,
    },
    List,
}

#[derive(Args)]
struct Node {
    kind: String,
    title: String,
    #[arg(long, default_value = "")]
    body: String,
    #[arg(long, value_delimiter = ',', required = true)]
    evidence: Vec<i64>,
}

#[derive(Subcommand)]
enum Todo {
    Add {
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        finding: Option<i64>,
    },
    Set {
        id: i64,
        status: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Args)]
struct Model {
    /// OpenAI-compatible API base URL or chat completions URL.
    #[arg(long, env = "LIA_MODEL_ENDPOINT", requires = "model")]
    endpoint: Option<String>,
    /// Model ID exposed by the serving runtime.
    #[arg(long, env = "LIA_MODEL_ID", requires = "endpoint")]
    model: Option<String>,
    /// Name of the environment variable containing an optional API key.
    #[arg(long, env = "LIA_MODEL_KEY_ENV")]
    key_env: Option<String>,
    /// Consent to sending selected local log excerpts to the configured HTTPS server.
    #[arg(long)]
    allow_external: bool,
    #[arg(long)]
    temperature: Option<f64>,
    #[arg(long, default_value = "default")]
    session: String,
    #[arg(long, default_value_t = 180)]
    deadline: u64,
    #[arg(long, default_value_t = 12)]
    max_tool_calls: usize,
    #[arg(long, default_value_t = 8)]
    max_rounds: usize,
    /// Upper bound on serialized API request bytes, including session context.
    #[arg(long, default_value_t = 131_072)]
    max_context_bytes: usize,
    #[arg(long, default_value_t = 16_384)]
    max_output_tokens: usize,
}

impl Model {
    fn connect(&self) -> Result<Option<Agent>> {
        let Some((endpoint, model)) = self.endpoint.as_ref().zip(self.model.as_ref()) else {
            return Ok(None);
        };
        Ok(Some(Agent::new(AgentConfig {
            endpoint: endpoint.clone(),
            model: model.clone(),
            api_key_env: self.key_env.clone(),
            allow_external: self.allow_external,
            temperature: self.temperature,
            limits: Limits {
                deadline: Duration::from_secs(self.deadline),
                max_tool_calls: self.max_tool_calls,
                max_rounds: self.max_rounds,
                max_request_bytes: self.max_context_bytes,
                max_output_tokens: self.max_output_tokens,
                ..Limits::default()
            },
        })?))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli {
        workspace,
        skill_dir,
        memory,
        threads,
        command,
    } = Cli::parse();
    match &command {
        Command::Init { directory } => {
            return output(&serde_json::to_value(skills::export_defaults(directory)?)?);
        }
        Command::Skill { name } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            return output(&match name {
                Some(name) => serde_json::to_value(catalog.load(name)?)?,
                None => serde_json::to_value(catalog.list())?,
            });
        }
        Command::Trace { command } => {
            let path = workspace.join(trace::FILE_NAME);
            return match command {
                TraceCommand::List => output(&trace::list(&path)?),
                TraceCommand::Export { run_id } => {
                    let mut out = io::BufWriter::new(io::stdout().lock());
                    trace::export(&path, *run_id, &mut out)?;
                    out.flush()?;
                    Ok(())
                }
            };
        }
        Command::Inspect(input) => {
            let options = input.options(workspace.canonicalize().ok())?;
            return output(&serde_json::to_value(ingest::inspect(
                &input.paths,
                &options,
            )?)?);
        }
        Command::View { path, port } => {
            return view(
                path.as_deref().unwrap_or(&workspace),
                *port,
                &memory,
                threads,
            )
            .await;
        }
        _ => {}
    }
    let create = matches!(
        command,
        Command::Import(_) | Command::Scan { .. } | Command::Chat { .. }
    );
    let workspace = Workspace::require(&workspace, create)?;
    let mut conn = workspace.connect(false, &memory, threads)?;
    let state_path = workspace.state_path();
    let state = State::open(&state_path)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = cancelled.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_signal = shutdown.clone();
    let interrupt = conn.interrupt_handle();
    let stopping = Arc::new(tokio::sync::Notify::new());
    let signal_event = stopping.clone();
    ctrlc::set_handler(move || {
        shutdown_signal.store(true, Ordering::Relaxed);
        signal.store(true, Ordering::Relaxed);
        reference::interrupt();
        interrupt.interrupt();
        signal_event.notify_waiters();
    })?;
    let result = match command {
        Command::Import(input) => import_logs(&mut conn, &state, &input, &workspace, &cancelled)?,
        Command::Materialize(input) => {
            let (from, to) = input.window()?;
            audited(
                &state,
                "materialize",
                &json!({"source_id": input.source_id, "from": from, "to": to}),
                || materialize::materialize(&mut conn, input.source_id, from, to, &cancelled),
            )?
        }
        Command::Query {
            search,
            page,
            timeline,
        } => {
            let search = search.selector()?;
            audited(
                &state,
                "query",
                &json!({"scope": search, "limit": page.limit, "offset": page.offset, "timeline": timeline}),
                || query::records(&conn, &search, page.limit, page.offset, timeline),
            )?
        }
        Command::Group { search, page } => {
            let mode = search.mode();
            let mut search = search.filter();
            if let Some(scope) = &mut search.group {
                scope.mode = GroupMode::Normalized;
            }
            audited(
                &state,
                "group",
                &json!({"scope": search, "grouping": mode, "limit": page.limit, "offset": page.offset}),
                || query::groups(&conn, &search, &mode, page.limit, page.offset),
            )?
        }
        Command::Sources(page) => query::sources(&conn, page.limit, page.offset)?,
        Command::Read { id, context } => audited(
            &state,
            "read",
            &json!({"id": id, "context": context}),
            || {
                let evidence = ingest::read_evidence_with_cancel(&conn, id, &cancelled)?;
                let source_id = evidence.source_id;
                let mut result = serde_json::to_value(evidence)?;
                if context > 0 {
                    result["neighbors"] = serde_json::to_value(query::neighbors(
                        &conn,
                        id,
                        source_id,
                        i64::from(context),
                    )?)?;
                }
                Ok(result)
            },
        )?,
        Command::Classify { command } => classify(&conn, &state, command)?,
        Command::Finding(node) => record_node(&conn, &state, node, true)?,
        Command::Entity(node) => record_node(&conn, &state, node, false)?,
        Command::Relate {
            from_id,
            to_id,
            kind,
            basis,
            note,
            evidence,
        } => {
            query::validate_evidence(&conn, &evidence)?;
            json!({"id": state.record_relation(from_id, to_id, &kind, &basis, &note, &evidence)?})
        }
        Command::Todo { command } => match command {
            Todo::Add {
                title,
                description,
                finding,
            } => json!({"id": state.record_todo(&title, &description, finding)?}),
            Todo::Set { id, status, reason } => {
                state.set_todo_status(id, &status, reason.as_deref())?;
                json!({"id": id, "status": status})
            }
        },
        Command::State => state.snapshot()?,
        Command::Coverage => coverage::summary(&conn, &state)?,
        Command::ExportReport { id } => {
            io::stdout().write_all(state.report_markdown(id)?.as_bytes())?;
            return Ok(());
        }
        Command::Report { title, file } => {
            json!({"id": state.record_report(&title, &read_text(&file, 262_144)?)?})
        }
        Command::Scan {
            input,
            model,
            objective,
            web,
            port,
        } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            let agent = model.connect()?;
            let dashboard = if web {
                let cancelled = cancelled.clone();
                let interrupt = conn.interrupt_handle();
                let cancel: web::CancelScan = Arc::new(move || {
                    cancelled.store(true, Ordering::Relaxed);
                    reference::interrupt();
                    interrupt.interrupt();
                });
                Some(Dashboard::start(&workspace, port, conn.try_clone()?, Some(cancel)).await?)
            } else {
                None
            };
            let triage = async {
                let import = import_logs(&mut conn, &state, &input, &workspace, &cancelled)?;
                ensure!(!cancelled.load(Ordering::Relaxed), "scan cancelled");
                let overview = query::overview(&conn)?;
                let groups = audited(&state, "group", &json!({"grouping": "normalized", "limit": 10}),
                    || query::groups(&conn, &Search::default(), &GroupMode::Normalized, 10, 0))?;
                let mut report = triage_report(&overview, &groups);
                if let Some(agent) = &agent {
                    let question = objective.as_deref().unwrap_or(
                        "Inventory and triage imported logs. Review the evidence behind observations, state sampling limits, and identify what to investigate next."
                    );
                    let response = model_turn(agent, &state_path, &model.session, &catalog, question, &conn, &state, &cancelled).await;
                    let response = match response {
                        Ok(response) => response,
                        Err(error) => {
                            state.record_report("Log triage", &report)?;
                            return Err(error.context("Model step failed; offline triage was saved"));
                        }
                    };
                    report.push_str("\n## Model-assisted investigation\n\n");
                    report.push_str(&response);
                } else if objective.is_some() {
                    eprintln!("Saved the objective for manual follow-up. Offline scan ran database triage.");
                    state.record_todo("Investigation objective", objective.as_deref().unwrap_or_default(), None)?;
                }
                let report_id = state.record_report("Log triage", &report)?;
                Ok::<Value, anyhow::Error>(json!({"import": import, "overview": overview, "report_id": report_id, "groups": groups}))
            }.await;
            if let Some(dashboard) = dashboard {
                match triage {
                    Ok(result) => {
                        dashboard.set_status("ready")?;
                        output(&result)?;
                    }
                    Err(error) => {
                        let status = if cancelled.load(Ordering::Relaxed) {
                            "cancelled"
                        } else {
                            "failed"
                        };
                        dashboard.set_status(status)?;
                        eprintln!("Scan stopped: {}", terminal_text(&format!("{error:#}")));
                        dashboard.wait(&stopping, &shutdown).await?;
                        return Err(error);
                    }
                }
                return dashboard.wait(&stopping, &shutdown).await;
            }
            triage?
        }
        Command::Chat { paths, model } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            let agent = model.connect()?;
            if !paths.is_empty() {
                let options = ImportOptions {
                    excluded_directory: Some(workspace.root.clone()),
                    ..Default::default()
                };
                let imported = audited(
                    &state,
                    "import",
                    &json!({"paths": paths, "options": options}),
                    || {
                        Ok(serde_json::to_value(ingest::import_with_cancel(
                            &mut conn, &paths, &options, &cancelled,
                        )?)?)
                    },
                )?;
                output(&imported)?;
            }
            return chat_loop(
                &conn,
                &state,
                &state_path,
                &catalog,
                agent.as_ref(),
                &model.session,
                &cancelled,
                &stopping,
            )
            .await;
        }
        _ => unreachable!("workspace-independent commands were handled above"),
    };
    output(&result)
}

fn import_logs(
    conn: &mut duckdb::Connection,
    state: &State,
    input: &Input,
    workspace: &Workspace,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let options = input.options(Some(workspace.root.clone()))?;
    audited(
        state,
        "import",
        &json!({"paths": input.paths, "options": options}),
        || {
            Ok(serde_json::to_value(ingest::import_with_cancel(
                conn,
                &input.paths,
                &options,
                cancelled,
            )?)?)
        },
    )
}

fn classify(conn: &duckdb::Connection, state: &State, command: Classify) -> Result<Value> {
    match command {
        Classify::Set {
            decision,
            search,
            all,
        } => {
            query::validate_evidence(conn, &decision.evidence)?;
            let search = search.selector()?;
            let scope = serde_json::to_value(&search)?;
            audited(
                state,
                "classify",
                &json!({"scope": scope, "status": decision.status.as_str(), "allow_all": all}),
                || {
                    let (batch, count) = query::classification_scope(conn, &search, all)?;
                    let id = state.record_classification(
                        &scope,
                        batch,
                        count,
                        decision.status.as_str(),
                        &decision.reason,
                        &decision.evidence,
                        &decision.actor,
                    )?;
                    Ok(json!({"id": id, "max_batch_id": batch, "records": count}))
                },
            )
        }
        Classify::Revise {
            classification_id,
            decision,
        } => {
            query::validate_evidence(conn, &decision.evidence)?;
            audited(
                state,
                "revise_classification",
                &json!({"id": classification_id, "status": decision.status.as_str()}),
                || {
                    Ok(
                        json!({"id": state.revise_classification(classification_id, decision.status.as_str(), &decision.reason, &decision.evidence, &decision.actor)?}),
                    )
                },
            )
        }
        Classify::Undo {
            classification_id,
            actor,
        } => audited(
            state,
            "undo_classification",
            &json!({"id": classification_id}),
            || {
                state.undo_classification(classification_id, &actor)?;
                Ok(json!({"id": classification_id, "revoked": true}))
            },
        ),
        Classify::List => Ok(serde_json::to_value(state.classifications()?)?),
    }
}

fn record_node(
    conn: &duckdb::Connection,
    state: &State,
    node: Node,
    finding: bool,
) -> Result<Value> {
    query::validate_evidence(conn, &node.evidence)?;
    let id = if finding {
        state.record_finding(&node.kind, &node.title, &node.body, &node.evidence)?
    } else {
        state.record_entity(&node.kind, &node.title, &node.body, &node.evidence)?
    };
    Ok(json!({"id": id}))
}

fn triage_report(overview: &Value, groups: &Value) -> String {
    let mut report = format!(
        "# Log triage\n\nImported {} records from {} source revisions in {} batches.\n\n- Filtered records: {}\n- Parse failures: {}\n- Unknown timestamps: {}\n- Oversized records: {}\n\n## Most frequent message groups\n\n",
        overview["records"],
        overview["sources"],
        overview["batches"],
        overview["filtered"],
        overview["parse_failures"],
        overview["unknown_timestamps"],
        overview["oversized_records"],
    );
    for item in groups["items"].as_array().into_iter().flatten() {
        report.push_str(&format!(
            "- {} records. Representative evidence record #{}.\n",
            item["count"], item["representative_id"]
        ));
    }
    report.push_str("\nGrouped messages cover recurring patterns. Review record excerpts, timing, and parsed fields before classifying a scope.\n");
    report
}

struct Dashboard {
    active: PathBuf,
    task: tokio::task::JoinHandle<Result<()>>,
    status: PathBuf,
    cancelled: Arc<AtomicBool>,
    interrupt: Arc<duckdb::InterruptHandle>,
}

impl Dashboard {
    async fn start(
        workspace: &Workspace,
        port: u16,
        conn: duckdb::Connection,
        cancel: Option<web::CancelScan>,
    ) -> Result<Self> {
        let initial_status = if cancel.is_some() {
            "scanning"
        } else {
            "ready"
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("bind dashboard to 127.0.0.1:{port}"))?;
        let addr = listener.local_addr()?;
        let active = workspace.root.join(".lia-web.json");
        match fs::remove_file(&active) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut descriptor = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&active)?;
        write!(descriptor, "{}", json!({"port": addr.port()}))?;
        let root = workspace.root.clone();
        let state_path = workspace.state_path();
        let cancelled = Arc::new(AtomicBool::new(false));
        let interrupt = conn.interrupt_handle();
        let reader = runtime::web_reader(conn, state_path, cancelled.clone());
        let task = tokio::spawn(async move { web::serve(root, listener, reader, cancel).await });
        eprintln!("Dashboard: http://{addr}");
        let dashboard = Self {
            active,
            task,
            status: workspace.root.join(".lia-web-status"),
            cancelled,
            interrupt,
        };
        dashboard.set_status(initial_status)?;
        Ok(dashboard)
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
        let dashboard = Dashboard::start(&workspace, port, connection, None).await?;
        let stopping = tokio::sync::Notify::new();
        let cancelled = AtomicBool::new(false);
        tokio::select! {
            result = dashboard.wait(&stopping, &cancelled) => result,
            result = tokio::signal::ctrl_c() => Ok(result?),
        }
    } else {
        let active = read_text(&path.join(".lia-web.json"), 256)
            .context("workspace is busy and has no running dashboard; start the scan with --web")?;
        #[derive(Deserialize)]
        struct Descriptor {
            port: u16,
        }
        let descriptor: Descriptor = serde_json::from_str(&active)?;
        let url = format!("http://127.0.0.1:{}", descriptor.port);
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?
            .get(format!("{url}/api/state"))
            .send()
            .await?
            .error_for_status()?;
        println!("{url}");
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
