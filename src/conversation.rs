use crate::{
    agent::{self, Agent, Tool},
    ingest, inventory, output,
    query::{self, GroupMode, GroupScope, Search},
    runtime::{audited, evidence_excerpt, finding_scope, with_inventory_coverage},
    skills::SkillCatalog,
    state::{CaseStateQuery, State},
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
                    "/inventory [path], /sources, /search <text>, /groups, /read <id>, /state, /resume, /quit"
                );
                if agent.is_some() {
                    println!("Enter an investigation question to ask your configured model.");
                }
                continue;
            }
            "/inventory" => inventory::search(conn, 20, 0, Some(arg), None),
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
                    || {
                        with_inventory_coverage(
                            conn,
                            &search,
                            query::records(conn, &search, 10, 0, false)?,
                        )
                    },
                )
            }
            "/groups" => audited(
                state,
                "group",
                &json!({"grouping": "normalized", "limit": 20}),
                || {
                    let search = Search::default();
                    with_inventory_coverage(
                        conn,
                        &search,
                        query::groups(conn, &search, &GroupMode::Normalized, 20, 0)?,
                    )
                },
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
                    let pending = if command == "/resume" {
                        let Some(pending) = agent::pending_prompt(db, session)? else {
                            println!("This session has no unfinished model turn.");
                            continue;
                        };
                        Some(pending)
                    } else {
                        None
                    };
                    let prompt = pending.as_ref().map_or(line, |objective| &objective.prompt);
                    let resume_sha256 = pending
                        .as_ref()
                        .map(|objective| objective.objective_sha256.as_str());
                    if let Err(error) = model_turn(
                        agent,
                        db,
                        session,
                        catalog,
                        prompt,
                        resume_sha256,
                        conn,
                        state,
                        cancelled,
                    )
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
    resume_objective_sha256: Option<&str>,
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
    let objective_sha256;
    let scope = inventory::ReviewScope {
        session,
        objective_sha256: match resume_objective_sha256 {
            Some(sha256) => sha256,
            None => {
                objective_sha256 = agent::objective_sha256(prompt);
                &objective_sha256
            }
        },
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
            resume_objective_sha256,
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
            "path":{"type":"string","description":"Case-insensitive literal fragment of the file path. Use this to locate relevant files before paging."},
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
        ("case_state", "Read saved findings and open tasks. Use text to find earlier findings, or finding_id for a finding's body and citations.", json!({
            "source":{"type":"integer","description":"Optional indexed source ID filtering findings."},
            "finding_id":{"type":"integer","minimum":1},
            "text":{"type":"string","description":"Literal search for findings by title and body."},
            "offset":{"type":"integer","minimum":0,"description":"Finding list offset."},
            "todo_offset":{"type":"integer","minimum":0,"description":"Open task list offset."},
            "body_offset":{"type":"integer","minimum":0,"description":"For one finding, pass its body_next_offset to continue."},
            "limit":{"type":"integer","minimum":1,"maximum":10}
        }), json!([])),
        ("query", "Search imported records with literal text and optional source, record ID or RFC3339 bounds. Returns at most 10 excerpts.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"}, "id":{"type":"integer"},
            "from":{"type":"string"}, "to":{"type":"string"}, "group":{"type":"string"},
            "offset":{"type":"integer","minimum":0},
            "after_id":{"type":"integer","minimum":1,"description":"Use the previous result's next_after_id to continue with the same filters."}
        }), json!([])),
        ("group", "Group imported records by normalized message. Optionally filter by source or literal text.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"},
            "offset":{"type":"integer","minimum":0},
        }), json!([])),
        ("read", "Verify one or several evidence records. For one record, pass the returned next_offset to read its next page.", json!({
            "id":{"type":"integer"},"ids":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"integer"}},
            "offset":{"type":"integer","minimum":0,"description":"Character offset for a single record; starts at zero."}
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
struct InventoryArgs {
    path: Option<String>,
    offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    id: Option<i64>,
    ids: Option<Vec<i64>>,
    offset: Option<usize>,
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
    after_id: Option<i64>,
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
    finding_id: Option<i64>,
    text: Option<String>,
    offset: Option<usize>,
    todo_offset: Option<usize>,
    body_offset: Option<usize>,
    limit: Option<usize>,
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
        "inventory" => {
            let input: InventoryArgs = serde_json::from_value(args.clone())?;
            inventory::search(
                conn,
                20,
                input.offset.unwrap_or_default(),
                input.path.as_deref(),
                Some(scope),
            )
        }
        "sources" => {
            let input: OffsetArgs = serde_json::from_value(args.clone())?;
            query::sources(conn, 20, input.offset.unwrap_or_default())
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
            state.case_state(
                evidence.as_deref(),
                CaseStateQuery {
                    finding_id: input.finding_id,
                    text: input.text.as_deref(),
                    offset: input.offset.unwrap_or_default(),
                    todo_offset: input.todo_offset.unwrap_or_default(),
                    body_offset: input.body_offset.unwrap_or_default(),
                    limit: input.limit.unwrap_or(CaseStateQuery::default().limit),
                },
            )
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
            let mut result = query::records_page(
                conn,
                &search,
                10,
                query.offset.unwrap_or_default(),
                false,
                query.after_id,
            )?;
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
            let input: ReadArgs = serde_json::from_value(args.clone())?;
            match (input.id, input.ids, input.offset) {
                (Some(id), None, offset) => evidence_page(
                    ingest::read_evidence_with_cancel(conn, id, cancelled)?,
                    offset.unwrap_or_default(),
                    1024,
                ),
                (None, Some(ids), None) => {
                    anyhow::ensure!((1..=8).contains(&ids.len()), "Use 1–8 evidence IDs");
                    let mut result = Vec::new();
                    for item in ingest::read_evidence_many(conn, &ids, cancelled)? {
                        result.push(evidence_page(item, 0, 256)?);
                    }
                    Ok(json!({"items":result}))
                }
                _ => bail!("Use id or ids for evidence reads; offset applies to one id"),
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

fn evidence_page(mut evidence: ingest::Evidence, offset: usize, limit: usize) -> Result<Value> {
    let original_record_truncated = evidence.truncated;
    let mut next_offset = None;
    if evidence.payload_available {
        let (page, next) = evidence_excerpt(&evidence.raw_message, offset, limit)?;
        next_offset = next;
        evidence.truncated |= next.is_some();
        if page.len() != evidence.raw_message.len() {
            evidence.raw_message = page.to_owned();
        }
    }
    let mut value = serde_json::to_value(evidence)?;
    value["original_record_truncated"] = json!(original_record_truncated);
    value["offset"] = json!(offset);
    value["next_offset"] = json!(next_offset);
    Ok(value)
}

fn shorten(value: &mut Value, field: &str, flag: &str, max_chars: usize) {
    if let Some(text) = value[field].as_str()
        && let Some((end, _)) = text.char_indices().nth(max_chars)
    {
        value[field] = json!(&text[..end]);
        value[flag] = json!(true);
    }
}
