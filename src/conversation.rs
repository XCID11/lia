use crate::{
    agent::{self, Agent, Tool},
    ingest, inventory, output,
    query::{self, GroupMode, GroupScope, Search},
    runtime::{audited, finding_scope, with_inventory_coverage},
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
                println!(
                    "/inventory, /sources, /search <text>, /groups, /read <id>, /state, /resume, /quit"
                );
                if agent.is_some() {
                    println!("Enter an investigation question to ask your configured model.");
                }
                continue;
            }
            "/inventory" => inventory::list(conn, 20, 0),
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
            command if command.starts_with('/') && command != "/resume" => {
                Err(anyhow::anyhow!("unknown or incomplete command; type /help"))
            }
            _ => {
                if let Some(agent) = agent {
                    let pending;
                    let prompt = if command == "/resume" {
                        pending = agent::pending_prompt(db, session)?;
                        match pending.as_deref() {
                            Some(prompt) => prompt,
                            None => {
                                println!("This session has no unfinished model turn.");
                                continue;
                            }
                        }
                    } else {
                        line
                    };
                    if let Err(error) =
                        model_turn(agent, db, session, catalog, prompt, conn, state, cancelled)
                            .await
                    {
                        eprintln!("{}", terminal_text(&format!("{error:#}")));
                        output(
                            &json!({"status": if cancelled.load(Ordering::Relaxed) {"cancelled"} else {"partial"},
                            "progress":state.shortlist(None)?}),
                        )?;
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
    let scope = inventory::ReviewScope {
        session,
        objective: prompt,
    };
    let trace_context = json!({
        "system_document": document,
        "skill_catalog": skills,
        "log_index": query::overview(conn)?,
        "inventory": inventory::scoped_stats(conn, &scope)?,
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
                    model_tool(conn, state, catalog, &scope, tool, &args, cancelled)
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
        ("overview", "Get indexed record counts, parsing counters and source inventory coverage.", json!({}), json!([])),
        ("inventory", "List discovered files, including files without a record index. Use inventory_id to inspect or index a file.", json!({
            "offset":{"type":"integer","minimum":0}
        }), json!([])),
        ("inspect_source", "Read all text in a registered tiny source (up to 2 KiB), with its SHA-256. Larger files return metadata.", json!({
            "id":{"type":"integer"}
        }), json!(["id"])),
        ("index_source", "Index or refresh one selected registered file, addressed by inventory ID. Use only where needed.", json!({
            "id":{"type":"integer"}
        }), json!(["id"])),
        ("source_no_finding", "Record no relevant finding for this objective. Supply the exact SHA-256 returned by this investigation's complete inspect_source call and a reason.", json!({
            "id":{"type":"integer"},"sha256":{"type":"string"},"note":{"type":"string"}
        }), json!(["id","sha256","note"])),
        ("sources", "List indexed source revisions and parser counters, paginated.", json!({
            "offset":{"type":"integer","minimum":0}
        }), json!([])),
        ("case_state", "Read saved findings, open tasks and active classification counts. An optional indexed source ID filters findings.", json!({
            "source":{"type":"integer"}
        }), json!([])),
        ("query", "Search imported records with literal text and optional source, record ID or RFC3339 bounds. Returns at most 10 excerpts.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"}, "id":{"type":"integer"},
            "from":{"type":"string"}, "to":{"type":"string"}, "group":{"type":"string"},
            "offset":{"type":"integer","minimum":0},
        }), json!([])),
        ("group", "Group imported records by normalized message. Optionally filter by source or literal text.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"},
            "offset":{"type":"integer","minimum":0},
        }), json!([])),
        ("read", "Verify one or several evidence records. Records from the same original share one file verification.", json!({
            "id":{"type":"integer"},"ids":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"integer"}}
        }), json!([])),
        ("skill", "Read a trusted skill by its advertised name.", json!({"name":{"type":"string"}}), json!(["name"])),
        ("finding", "Record a supported observation or hypothesis locally. Supply existing record IDs.", json!({
            "kind":{"type":"string","enum":["fact","hypothesis","finding","evidence"]},
            "title":{"type":"string"}, "body":{"type":"string"},
            "evidence":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":20},
        }), json!(["kind","title","body","evidence"])),
    ].into_iter().map(|(name, description, properties, required)| Tool {
        name: name.into(), description: description.into(),
        mutating: matches!(name, "index_source" | "finding" | "source_no_finding"),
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
struct ReadArgs {
    id: Option<i64>,
    ids: Option<Vec<i64>>,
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
    group: Option<String>,
    offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupArgs {
    text: Option<String>,
    source: Option<i64>,
    offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OffsetArgs {
    offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeArgs {
    source: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReviewArgs {
    id: i64,
    sha256: String,
    note: String,
}

fn model_tool(
    conn: &Connection,
    state: &State,
    catalog: &SkillCatalog,
    scope: &inventory::ReviewScope<'_>,
    tool: &str,
    args: &Value,
    cancelled: &AtomicBool,
) -> Result<Value> {
    match tool {
        "overview" => {
            let mut data = query::overview(conn)?;
            data["inventory"] = inventory::scoped_stats(conn, scope)?;
            Ok(data)
        }
        "inventory" | "sources" => {
            let input: OffsetArgs = serde_json::from_value(args.clone())?;
            let offset = input.offset.unwrap_or_default();
            if tool == "inventory" {
                inventory::scoped_list(conn, 20, offset, scope)
            } else {
                query::sources(conn, 20, offset)
            }
        }
        "inspect_source" | "index_source" => {
            let input: RecordArgs = serde_json::from_value(args.clone())?;
            if tool == "inspect_source" {
                inventory::inspect_scoped(conn, input.id, scope)
            } else {
                inventory::index(conn, input.id, cancelled)
            }
        }
        "source_no_finding" => {
            let input: SourceReviewArgs = serde_json::from_value(args.clone())?;
            inventory::no_finding(conn, input.id, scope, &input.sha256, &input.note)
        }
        "case_state" => {
            let input: ScopeArgs = serde_json::from_value(args.clone())?;
            let evidence = finding_scope(conn, state, input.source)?;
            state.shortlist(evidence.as_deref())
        }
        "query" => {
            let query: QueryArgs = serde_json::from_value(args.clone())?;
            let search = Search {
                text: query.text,
                source: query.source,
                id: query.id,
                from: query.from,
                to: query.to,
                group: query.group.map(|key_sha256| GroupScope {
                    mode: GroupMode::Normalized,
                    key_sha256,
                }),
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
            with_inventory_coverage(conn, &search, result)
        }
        "group" => {
            let group: GroupArgs = serde_json::from_value(args.clone())?;
            let search = Search {
                text: group.text,
                source: group.source,
                ..Default::default()
            };
            with_inventory_coverage(
                conn,
                &search,
                query::groups(
                    conn,
                    &search,
                    &GroupMode::Normalized,
                    10,
                    group.offset.unwrap_or_default(),
                )?,
            )
        }
        "read" => {
            use anyhow::ensure;
            let input: ReadArgs = serde_json::from_value(args.clone())?;
            match (input.id, input.ids) {
                (Some(id), None) => {
                    let mut evidence = serde_json::to_value(ingest::read_evidence_with_cancel(
                        conn, id, cancelled,
                    )?)?;
                    shorten(&mut evidence, "raw_message", "truncated", 1024);
                    Ok(evidence)
                }
                (None, Some(ids)) => {
                    ensure!((1..=8).contains(&ids.len()), "Use 1–8 evidence IDs");
                    let mut result = Vec::new();
                    for item in ingest::read_evidence_many(conn, &ids, cancelled)? {
                        let mut item = serde_json::to_value(item)?;
                        shorten(&mut item, "raw_message", "truncated", 256);
                        result.push(item);
                    }
                    Ok(json!({"items":result}))
                }
                _ => bail!("Use id or ids for evidence reads"),
            }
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
            let id = state.record_model_finding(
                &input.kind,
                &input.title,
                &input.body,
                &input.evidence,
                scope.session,
            )?;
            Ok(json!({"id": id, "review_status": "unreviewed"}))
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
