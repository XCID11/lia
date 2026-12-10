use crate::{
    agent::{self, Agent, ScanAnswer, Tool},
    ingest, inventory, output,
    query::{self, GroupMode, GroupScope, Search},
    runtime::{
        EvidencePageError, EvidencePager, audited, evidence_page, finding_scope,
        with_inventory_coverage,
    },
    skills::SkillCatalog,
    state::{CaseStateQuery, State},
};
use anyhow::{Context, Result, bail, ensure};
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
                        false,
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
    save_scan_report: bool,
) -> Result<Option<ScanAnswer>> {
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
    let mut evidence = EvidencePager::default();
    let redact_activity = agent.audit_redactor();
    let execute = |tool: &str, mut args: Value| {
        let safe_args = redact_activity(&args);
        let saved_text: &[&str] = match tool {
            "finding" => &["title", "body"],
            "source_no_finding" => &["note"],
            _ => &[],
        };
        for field in saved_text {
            if let Some(value) = args.get_mut(*field) {
                *value = redact_activity(value);
            }
        }
        audited(state, tool, &safe_args, || {
            model_tool(
                conn,
                state,
                catalog,
                &scope,
                tool,
                &args,
                cancelled,
                &mut evidence,
            )
            .map_err(|error| {
                let safe_error = redact_activity(&json!(format!("{error:#}")));
                anyhow::anyhow!("{}", safe_error.as_str().unwrap_or("Model tool failed"))
            })
        })
    };
    let display = |chunk: &str| {
        eprint!("{}", terminal_text(chunk));
        let _ = io::stderr().flush();
    };
    let result = if save_scan_report {
        agent
            .run_for_scan(
                db,
                session,
                &system,
                &trace_context,
                prompt,
                resume_objective_sha256,
                &tools,
                cancelled,
                execute,
                display,
            )
            .await
            .map(Some)
    } else {
        agent
            .run(
                db,
                session,
                &system,
                &trace_context,
                prompt,
                resume_objective_sha256,
                &tools,
                cancelled,
                execute,
                display,
            )
            .await
            .map(|_| None)
    };
    eprintln!();
    result
}

fn tools() -> Vec<Tool> {
    let group_filters = json!({
        "text":{"type":"string","description":"Case-insensitive literal text filter."},
        "source":{"type":"integer","minimum":1,"description":"Indexed source ID."},
        "from":{"type":"string","description":"Inclusive RFC3339 lower bound."},
        "to":{"type":"string","description":"Exclusive RFC3339 upper bound."},
        "field":{"type":"string","description":"Group by one top-level JSON field, preserving its type."},
        "pattern":{"type":"string","description":"Group by the first non-empty match of a Rust regular expression."},
        "exact":{"type":"boolean","description":"Set true to group by exact message text."}
    });
    let mut group_properties = group_filters.clone();
    group_properties["offset"] = json!({"type":"integer","minimum":0});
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
        ("case_state", "Read saved findings and open tasks. Use text to find earlier findings, finding_id for a finding's body and citations, or todo_id alone for a task's details.", json!({
            "source":{"type":"integer","description":"Optional indexed source ID filtering findings."},
            "finding_id":{"type":"integer","minimum":1},
            "todo_id":{"type":"integer","minimum":1,"description":"Read one task's description, status, and resolution without other filters."},
            "text":{"type":"string","description":"Literal search for findings by title and body."},
            "offset":{"type":"integer","minimum":0,"description":"Finding list offset."},
            "before":{"type":"integer","minimum":1,"description":"Use the finding list's next_before to continue with the same filters."},
            "todo_offset":{"type":"integer","minimum":0,"description":"Open task list offset."},
            "body_offset":{"type":"integer","minimum":0,"description":"For one finding, pass its body_next_offset to continue."},
            "limit":{"type":"integer","minimum":1,"maximum":10}
        }), json!([])),
        ("query", "Search imported records with literal text and optional source, record ID or RFC3339 bounds. To inspect a group, pass its key_sha256 as group and copy the group_scope from the group result. Returns at most 10 excerpts.", json!({
            "text":{"type":"string"}, "source":{"type":"integer"}, "id":{"type":"integer"},
            "from":{"type":"string"}, "to":{"type":"string"},
            "group":{"type":"string","description":"Bucket key_sha256. A digest without group_scope uses normalized grouping."},
            "group_scope":{"type":"object","additionalProperties":false,"properties":group_filters,
                "description":"Copy this object from the group result with the selected key_sha256. It supplies the grouping mode and all original filters."},
            "offset":{"type":"integer","minimum":0},
            "after_id":{"type":"integer","minimum":1,"description":"Use the previous result's next_after_id to continue with the same filters."}
        }), json!([])),
        ("group", "Group imported records. Use one of field, pattern or exact to change the default normalized grouping. Filter by source, literal text or RFC3339 bounds.", group_properties, json!([])),
        ("read", "Verify one or several evidence records. For one record, copy the returned snapshot and next_offset to continue the same verified capture. If it expires, restart without a snapshot.", json!({
            "id":{"type":"integer"},"ids":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"integer"}},
            "offset":{"type":"integer","minimum":0,"description":"Character offset for a single record; starts at zero."},
            "snapshot":{"type":"string","description":"Opaque token from this run's last single-record page. Omit for a fresh verification."}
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
    snapshot: Option<String>,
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
    group_scope: Option<GroupArgs>,
    offset: Option<usize>,
    after_id: Option<i64>,
}

impl QueryArgs {
    fn selector(self) -> Result<Search> {
        let (mut search, mode) = if let Some(scope) = self.group_scope {
            ensure!(
                self.group.is_some(),
                "group_scope requires a group key_sha256"
            );
            ensure!(
                self.text.is_none()
                    && self.source.is_none()
                    && self.id.is_none()
                    && self.from.is_none()
                    && self.to.is_none()
                    && scope.offset.is_none(),
                "Use group_scope for the original mode and filters. Set only the group key and pagination alongside it."
            );
            scope.selector()?
        } else {
            (
                Search {
                    text: self.text,
                    source: self.source,
                    id: self.id,
                    from: self.from,
                    to: self.to,
                    group: None,
                },
                GroupMode::Normalized,
            )
        };
        search.group = self.group.map(|key_sha256| GroupScope { mode, key_sha256 });
        Ok(search)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupArgs {
    text: Option<String>,
    source: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    field: Option<String>,
    pattern: Option<String>,
    exact: Option<bool>,
    offset: Option<usize>,
}

impl GroupArgs {
    fn selector(self) -> Result<(Search, GroupMode)> {
        let mode = match (self.field, self.pattern, self.exact.unwrap_or_default()) {
            (Some(field), None, false) => GroupMode::Field { field },
            (None, Some(pattern), false) => GroupMode::Pattern { pattern },
            (None, None, true) => GroupMode::Exact,
            (None, None, false) => GroupMode::Normalized,
            _ => bail!("Use one of field, pattern or exact"),
        };
        Ok((
            Search {
                text: self.text,
                source: self.source,
                from: self.from,
                to: self.to,
                ..Default::default()
            },
            mode,
        ))
    }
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
    todo_id: Option<i64>,
    text: Option<String>,
    offset: Option<usize>,
    before: Option<i64>,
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

#[allow(clippy::too_many_arguments)]
fn model_tool(
    conn: &Connection,
    state: &State,
    catalog: &SkillCatalog,
    scope: &inventory::ReviewScope<'_>,
    tool: &str,
    args: &Value,
    cancelled: &AtomicBool,
    evidence: &mut EvidencePager,
) -> Result<Value> {
    evidence.expire();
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
                    todo_id: input.todo_id,
                    text: input.text.as_deref(),
                    offset: input.offset.unwrap_or_default(),
                    before: input.before,
                    todo_offset: input.todo_offset.unwrap_or_default(),
                    body_offset: input.body_offset.unwrap_or_default(),
                    limit: input.limit.unwrap_or(CaseStateQuery::default().limit),
                },
            )
        }
        "query" => {
            let query: QueryArgs = serde_json::from_value(args.clone())?;
            let offset = query.offset.unwrap_or_default();
            let after_id = query.after_id;
            let search = query.selector()?;
            let mut result = query::records_page(conn, &search, 10, offset, false, after_id)?;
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
            let offset = group.offset.unwrap_or_default();
            let (search, mode) = group.selector()?;
            let mut result = query::groups(conn, &search, &mode, 10, offset)?;
            if let Some(items) = result["items"].as_array_mut() {
                for item in items {
                    shorten(item, "key", "key_truncated", 128);
                }
            }
            // All buckets share one replay scope, independent of the group page.
            let mut replay = args.clone();
            replay
                .as_object_mut()
                .context("Group arguments must be an object")?
                .retain(|name, value| name != "offset" && !value.is_null());
            let data = result
                .as_object_mut()
                .context("Group result must be an object")?;
            data.remove("scope");
            data.insert("group_scope".into(), replay);
            with_inventory_coverage(conn, &search, result)
        }
        "read" => {
            let input: ReadArgs = serde_json::from_value(args.clone())?;
            match (input.id, input.ids, input.offset, input.snapshot) {
                (Some(id), None, offset, token) => {
                    let page = evidence.page(
                        conn,
                        id,
                        offset.unwrap_or_default(),
                        1024,
                        token.as_deref(),
                        cancelled,
                    );
                    page.or_else(|error| match error.downcast_ref::<EvidencePageError>() {
                        Some(page_error) => Ok(page_error.response()),
                        None => Err(error),
                    })
                }
                (None, Some(ids), None, None) => {
                    anyhow::ensure!((1..=8).contains(&ids.len()), "Use 1–8 evidence IDs");
                    let mut result = Vec::new();
                    for item in ingest::read_evidence_many(conn, &ids, cancelled)? {
                        result.push(evidence_page(&item, 0, 256)?);
                    }
                    Ok(json!({"items":result}))
                }
                _ => bail!("Use id or ids for evidence reads; offset and snapshot apply to one id"),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_replay_preserves_filters_and_rejects_ambiguous_modes() -> Result<()> {
        let scope = json!({
            "text": "sample", "source": 3,
            "from": "2026-10-01T00:00:00Z", "to": "2026-10-02T00:00:00Z",
            "field": "user"
        });
        let digest = "b".repeat(64);
        let request: QueryArgs = serde_json::from_value(json!({
            "group": digest, "group_scope": scope, "after_id": 7,
        }))?;
        assert_eq!(request.after_id, Some(7));
        let search = request.selector()?;
        assert_eq!(search.text.as_deref(), Some("sample"));
        assert_eq!(search.source, Some(3));
        assert_eq!(search.from.as_deref(), Some("2026-10-01T00:00:00Z"));
        assert_eq!(search.to.as_deref(), Some("2026-10-02T00:00:00Z"));
        let group = search.group.context("Group key was not preserved")?;
        assert_eq!(group.key_sha256, digest);
        assert!(matches!(group.mode, GroupMode::Field { field } if field == "user"));

        for args in [
            json!({"group_scope": scope}),
            json!({"group": digest, "group_scope": scope, "source": 4}),
            json!({"group": digest, "group_scope": {"field":"user", "exact":true}}),
        ] {
            let request: QueryArgs = serde_json::from_value(args)?;
            assert!(request.selector().is_err());
        }

        let legacy: QueryArgs = serde_json::from_value(json!({"group": digest}))?;
        assert!(matches!(
            legacy.selector()?.group.unwrap().mode,
            GroupMode::Normalized
        ));
        Ok(())
    }
}
