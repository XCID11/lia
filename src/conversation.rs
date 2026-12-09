use crate::{
    agent::{Agent, Tool},
    ingest, output,
    query::{self, GroupMode, Search},
    runtime::audited,
    skills::SkillCatalog,
    state::State,
};
use anyhow::{Context, Result, bail};
use duckdb::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub fn terminal_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub async fn chat_loop(
    conn: &Connection,
    state: &State,
    db: &Path,
    catalog: &SkillCatalog,
    agent: Option<&Agent>,
    session: &str,
    cancelled: &AtomicBool,
    stopping: &tokio::sync::Notify,
) -> Result<()> {
    println!("LIA investigation session. Type /help for commands.");
    let (send, mut lines) = tokio::sync::mpsc::channel(4);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if send.blocking_send(line).is_err() {
                break;
            }
        }
    });
    loop {
        let signaled = stopping.notified();
        tokio::pin!(signaled);
        signaled.as_mut().enable();
        if cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        print!("lia> ");
        io::stdout().flush()?;
        let Some(line) = (tokio::select! {
            line = lines.recv() => line,
            _ = &mut signaled => None,
        }) else {
            return Ok(());
        };
        let line = line?;
        let line = line.trim();
        if line == "/quit" || cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        let (command, arg) = line.split_once(' ').unwrap_or((line, ""));
        let result = match command {
            "" => continue,
            "/help" => {
                println!("/sources, /search <text>, /groups, /read <id>, /state, /quit");
                if agent.is_some() {
                    println!("Enter an investigation question to ask your configured model.");
                }
                continue;
            }
            "/sources" => query::sources(conn, 20, 0),
            "/state" => state.snapshot(),
            "/search" if !arg.is_empty() => {
                let search = Search {
                    text: Some(arg.to_owned()),
                    ..Default::default()
                };
                audited(
                    state,
                    "query",
                    &json!({"scope": search, "limit": 10}),
                    || query::records(conn, &search, 10, 0, false),
                )
            }
            "/groups" => audited(
                state,
                "group",
                &json!({"grouping": "normalized", "limit": 20}),
                || query::groups(conn, &Search::default(), &GroupMode::Normalized, 20, 0),
            ),
            "/read" => arg.parse::<i64>().context("use /read <id>").and_then(|id| {
                audited(state, "read", &json!({"id": id}), || {
                    Ok(serde_json::to_value(ingest::read_evidence_with_cancel(
                        conn, id, cancelled,
                    )?)?)
                })
            }),
            command if command.starts_with('/') => {
                Err(anyhow::anyhow!("unknown or incomplete command; type /help"))
            }
            _ => {
                if let Some(agent) = agent {
                    if let Err(error) =
                        model_turn(agent, db, session, catalog, line, conn, state, cancelled).await
                    {
                        eprintln!("{}", terminal_text(&format!("{error:#}")));
                    }
                } else {
                    eprintln!("Offline session. Use /help to run local investigation commands.");
                }
                continue;
            }
        };
        match result {
            Ok(value) => output(&value)?,
            Err(error) => eprintln!("{}", terminal_text(&format!("{error:#}"))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn model_turn(
    agent: &Agent,
    db: &Path,
    session: &str,
    catalog: &SkillCatalog,
    prompt: &str,
    conn: &Connection,
    state: &State,
    cancelled: &AtomicBool,
) -> Result<String> {
    let document = catalog.system()?;
    let skills = catalog.list();
    let system = format!(
        "{}\n\nAvailable local skills (load with skill):\n{}",
        document.content,
        serde_json::to_string(&skills)?
    );
    let trace_context = json!({
        "system_document": document,
        "skill_catalog": skills,
        "log_index": query::overview(conn)?,
    });
    let tools = tools();
    let result = agent
        .run(
            db,
            session,
            &system,
            &trace_context,
            prompt,
            &tools,
            cancelled,
            |tool, args| {
                audited(state, tool, &args, || {
                    model_tool(conn, state, catalog, tool, &args, cancelled)
                })
            },
            |chunk| {
                eprint!("{}", terminal_text(chunk));
                let _ = io::stderr().flush();
            },
        )
        .await;
    eprintln!();
    result
}

fn tools() -> Vec<Tool> {
    [
        ("overview", "Get imported record counts and parsing counters.", json!({}), json!([])),
        ("sources", "List the first 20 imported sources and their parser counters.", json!({}), json!([])),
        ("query", "Search imported records with literal text and optional source, record ID or RFC3339 bounds. Returns at most 10 excerpts.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"}, "id":{"type":"integer"},
            "from":{"type":"string"}, "to":{"type":"string"},
            "offset":{"type":"integer","minimum":0},
        }), json!([])),
        ("group", "Group imported records by normalized message. Optionally filter by source or literal text.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"},
            "offset":{"type":"integer","minimum":0},
        }), json!([])),
        ("read", "Read an excerpt and source provenance for one evidence record ID.", json!({"id":{"type":"integer"}}), json!(["id"])),
        ("skill", "Read a trusted skill by its advertised name.", json!({"name":{"type":"string"}}), json!(["name"])),
        ("finding", "Record a supported observation or hypothesis locally. Supply existing record IDs.", json!({
            "kind":{"type":"string","enum":["fact","hypothesis","finding","evidence"]},
            "title":{"type":"string"}, "body":{"type":"string"},
            "evidence":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":20},
        }), json!(["kind","title","body","evidence"])),
    ].into_iter().map(|(name, description, properties, required)| Tool {
        name: name.into(), description: description.into(),
        parameters: json!({"type":"object","additionalProperties":false,"properties":properties,"required":required}),
    }).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordArgs {
    id: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillArgs {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingArgs {
    kind: String,
    title: String,
    body: String,
    evidence: Vec<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryArgs {
    text: Option<String>,
    source: Option<i64>,
    id: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupArgs {
    text: Option<String>,
    source: Option<i64>,
    offset: Option<usize>,
}

fn model_tool(
    conn: &Connection,
    state: &State,
    catalog: &SkillCatalog,
    tool: &str,
    args: &Value,
    cancelled: &AtomicBool,
) -> Result<Value> {
    match tool {
        "overview" => query::overview(conn),
        "sources" => query::sources(conn, 20, 0),
        "query" => {
            let query: QueryArgs = serde_json::from_value(args.clone())?;
            let search = Search {
                text: query.text,
                source: query.source,
                id: query.id,
                from: query.from,
                to: query.to,
                group: None,
            };
            let mut result =
                query::records(conn, &search, 10, query.offset.unwrap_or_default(), false)?;
            if let Some(items) = result["items"].as_array_mut() {
                for item in items {
                    shorten(item, "raw", "raw_truncated", 256);
                    if item
                        .get("parsed_fields")
                        .is_some_and(|fields| fields.to_string().len() > 256)
                    {
                        item["parsed_fields"] = Value::Null;
                        item["parsed_fields_truncated"] = json!(true);
                    }
                }
            }
            Ok(result)
        }
        "group" => {
            let group: GroupArgs = serde_json::from_value(args.clone())?;
            let search = Search {
                text: group.text,
                source: group.source,
                ..Default::default()
            };
            query::groups(
                conn,
                &search,
                &GroupMode::Normalized,
                10,
                group.offset.unwrap_or_default(),
            )
        }
        "read" => {
            let input: RecordArgs = serde_json::from_value(args.clone())?;
            let mut evidence = serde_json::to_value(ingest::read_evidence_with_cancel(
                conn, input.id, cancelled,
            )?)?;
            shorten(&mut evidence, "raw_message", "truncated", 1024);
            Ok(evidence)
        }
        "skill" => {
            let input: SkillArgs = serde_json::from_value(args.clone())?;
            Ok(serde_json::to_value(catalog.load(&input.name)?)?)
        }
        "finding" => {
            let input: FindingArgs = serde_json::from_value(args.clone())?;
            anyhow::ensure!(
                input.evidence.len() <= 20,
                "at most 20 evidence IDs per model finding"
            );
            query::validate_evidence(conn, &input.evidence)?;
            let body = format!("Recorded by model-assisted analysis.\n\n{}", input.body);
            let id = state.record_finding(&input.kind, &input.title, &body, &input.evidence)?;
            Ok(json!({"id": id}))
        }
        _ => bail!("tool is unavailable"),
    }
}

fn shorten(value: &mut Value, field: &str, flag: &str, max_chars: usize) {
    if let Some(text) = value[field].as_str()
        && let Some((end, _)) = text.char_indices().nth(max_chars)
    {
        value[field] = json!(&text[..end]);
        value[flag] = json!(true);
    }
}
