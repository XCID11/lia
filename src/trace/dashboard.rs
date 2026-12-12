//! A read-only projection of Pi history. Never serve a trace export to the browser.
use super::{VERSION, export_body, open_reader, schema_version};
use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::{io::ErrorKind, path::Path};

pub(crate) fn page(
    path: &Path,
    run: Option<i64>,
    before: Option<i64>,
    after: Option<i64>,
    limit: usize,
) -> Result<Value> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(json!({"items": [], "truncated": false}));
        }
        Ok(meta) if meta.is_file() => {}
        _ => bail!("Trace store unavailable"),
    }
    let db = open_reader(path)?;
    let tx = db.unchecked_transaction()?;
    let response = match run {
        None => runs(&tx, before, limit)?,
        Some(id) => events(&tx, id, after.unwrap_or_default(), limit)?,
    };
    tx.commit()?;
    Ok(response)
}

const RUN_COLUMNS: &str = "id,started_at,status,duration_ms,
    CASE WHEN length(CAST(metadata AS BLOB))<=32768 THEN metadata END";

fn summary(row: &Row<'_>) -> rusqlite::Result<Value> {
    let metadata = metadata(row, 4)?;
    Ok(json!({
        "id": row.get::<_,i64>(0)?, "started_at": row.get::<_,String>(1)?,
        "status": row.get::<_,String>(2)?, "duration_ms": row.get::<_,Option<i64>>(3)?,
        "model": metadata["model"].as_str(), "provider": metadata["provider"].as_str(),
    }))
}

fn runs(db: &Connection, before: Option<i64>, limit: usize) -> Result<Value> {
    let mut query = db.prepare(&format!(
        "SELECT {RUN_COLUMNS} FROM trace_runs WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
    ))?;
    let mut items = query
        .query_map(params![before.unwrap_or(i64::MAX), limit + 1], summary)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = items.len() > limit;
    items.truncate(limit);
    Ok(json!({"items":items, "truncated":more, "next_before":more.then(|| &items[limit-1]["id"])}))
}

fn metadata(row: &Row<'_>, index: usize) -> rusqlite::Result<Value> {
    Ok(row
        .get::<_, Option<String>>(index)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

fn events(db: &Connection, run: i64, after: i64, limit: usize) -> Result<Value> {
    let column = if schema_version(db)? == 1 {
        "1"
    } else {
        "format_version"
    };
    let Some((info, version)) = db
        .query_row(
            &format!("SELECT {RUN_COLUMNS},{column} FROM trace_runs WHERE id=?1"),
            [run],
            |row| Ok((summary(row)?, row.get::<_, i64>(5)?)),
        )
        .optional()?
    else {
        return Ok(json!({"items": [], "truncated": false}));
    };
    // Read only bounded completion bodies, never input messages or prompt history.
    let (join, format, digest) = match version {
        1 => (
            "trace_blobs b ON b.sha256=e.body_sha256",
            "e.body_format",
            "e.body_sha256",
        ),
        VERSION => (
            "trace_event_bodies b ON b.run_id=e.run_id AND b.sequence=e.sequence",
            "b.format",
            "NULL",
        ),
        _ => bail!("Unsupported trace run format"),
    };
    let mut query = db.prepare(&format!(
        "SELECT e.sequence,e.recorded_at,e.kind,e.round,
                CASE WHEN length(CAST(e.data AS BLOB))<=32768 THEN e.data END,
                b.byte_count,b.encoding,b.bytes,{digest}
         FROM trace_events e LEFT JOIN {join}
           AND e.kind='provider.completion' AND {format}='application/json'
           AND b.byte_count BETWEEN 0 AND 131072 AND length(b.bytes)<=131072
         WHERE e.run_id=?1 AND e.sequence>?2
           AND e.kind IN ('provider.completion','tool.status','skill.read','session.compacted','run.finished')
         ORDER BY e.sequence LIMIT ?3"
    ))?;
    let mut rows = query.query(params![run, after, limit + 1])?;
    let mut items: Vec<Value> = Vec::new();
    while let Some(row) = rows.next()? {
        if items.len() == limit {
            let next = &items[limit - 1]["sequence"];
            return Ok(json!({"run":info,"items":items,"truncated":true,"next_after":next}));
        }
        let kind: String = row.get(2)?;
        let data = metadata(row, 4)?;
        let mut item = json!({
            "sequence":row.get::<_,i64>(0)?, "at":row.get::<_,String>(1)?,
            "kind":kind, "request":row.get::<_,Option<i64>>(3)?,
        });
        match kind.as_str() {
            "provider.completion" => {
                item["stop"] = json!(data["stop_reason"].as_str());
                item["duration_ms"] = json!(data["request_elapsed_ms"].as_u64());
                item["calls"] = json!(data["structured_tool_calls"].as_u64());
                if let Ok(body) = completion(row) {
                    item["thinking"] = json!(excerpt(&body, "thinking"));
                    item["text"] = json!(excerpt(&body, "text"));
                } else {
                    item["unavailable"] = json!(true);
                }
                item["redacted"] = json!(data["body_redacted"] == true);
                item["truncated"] =
                    json!(data["body_truncated"] == true || !data["body_omitted_reason"].is_null());
            }
            "tool.status" => {
                item["tool"] = json!(data["tool"].as_str());
                item["status"] = json!(data["status"].as_str());
                item["code"] = json!(data["code"].as_str());
            }
            "skill.read" => item["name"] = json!(data["name"].as_str()),
            "run.finished" => {
                item["status"] = json!(data["status"].as_str());
                item["report_status"] = json!(data["details"]["report_status"].as_str());
                item["report_id"] = json!(data["details"]["report_id"].as_u64());
                item["delivery_errors"] = json!(data["details"]["delivery_errors"].as_u64());
            }
            _ => {}
        }
        items.push(item);
    }
    Ok(json!({"run":info,"items":items, "truncated":false}))
}

fn completion(row: &Row<'_>) -> Result<Vec<Value>> {
    let body = export_body(
        "application/json".into(),
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    )?;
    let mut value: Value = serde_json::from_str(&body.content)?;
    match value.pointer_mut("/completion/content").map(Value::take) {
        Some(Value::Array(parts)) => Ok(parts),
        _ => bail!("Completion unavailable"),
    }
}

fn excerpt(parts: &[Value], kind: &str) -> Option<String> {
    let text = parts
        .iter()
        .filter(|part| part["type"] == kind && part["redacted"] != true)
        .filter_map(|part| part[kind].as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if text.is_empty() {
        return None;
    }
    let mut chars = text.chars();
    let mut preview: String = chars.by_ref().take(480).collect();
    if chars.next().is_some() {
        preview.push('…');
    }
    Some(preview)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{FILE_NAME, TraceRun};

    #[test]
    fn dashboard_excerpts_are_paged_read_only_and_exclude_requests_and_signatures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(FILE_NAME);
        assert_eq!(page(&path, None, None, None, 1)?["items"], json!([]));
        assert!(!path.exists());
        let first = TraceRun::start(
            &path,
            "private-session",
            &json!({"provider":"local","model":"test","extra":"private"}),
        )?;
        first.record_with_body(
            "provider.request",
            Some(1),
            None,
            &json!({}),
            br#"{"system_prompt":"private"}"#,
            "application/json",
        )?;
        let body = json!({"completion":{"content":[
            {"type":"thinking","thinking":"private","redacted":true},
            {"type":"thinking","thinking":"Inspect the range.","thinkingSignature":"private"},
            {"type":"text","text":"é".repeat(1500)},
            {"type":"toolCall","arguments":{"content":"private"}}
        ]}});
        first.record_with_body(
            "provider.completion",
            Some(1),
            None,
            &json!({"stop_reason":"toolUse","request_elapsed_ms":20}),
            &serde_json::to_vec(&body)?,
            "application/json",
        )?;
        first.record(
            "tool.status",
            Some(1),
            None,
            &json!({"status":"completed","tool":"count","input":"private"}),
        )?;
        first.record(
            "session.compacted",
            None,
            None,
            &json!({"summary":"private"}),
        )?;
        let model = page(&path, Some(first.id()), None, None, 1)?;
        assert_eq!(model["run"]["status"], "running");
        assert_eq!(model["items"][0]["thinking"], "Inspect the range.");
        assert_eq!(model["items"][0]["text"], format!("{}…", "é".repeat(480)));
        assert_eq!(model["next_after"], 2);
        assert!(!model.to_string().contains("private"));
        first.finish_with_data(
            "completed",
            &json!({"report_status":"finalized","report_id":25}),
        )?;
        let next = page(
            &path,
            Some(first.id()),
            None,
            model["next_after"].as_i64(),
            3,
        )?;
        assert_eq!(next["items"][0]["tool"], "count");
        assert_eq!(next["items"][1]["kind"], "session.compacted");
        assert_eq!(next["items"][2]["report_id"], 25);
        assert!(!next.to_string().contains("private"));
        assert_eq!(next["truncated"], false);
        let other = TraceRun::start(&path, "another", &json!({}))?;
        let latest = page(&path, None, None, None, 1)?;
        assert_eq!(latest["items"][0]["id"], other.id());
        let past = page(&path, None, latest["next_before"].as_i64(), None, 1)?;
        assert_eq!(past["items"][0]["model"], "test");
        assert!(!past.to_string().contains("private"));
        Ok(())
    }

    #[test]
    fn missing_or_unreadable_text_does_not_hide_subsequent_steps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(FILE_NAME);
        let run = TraceRun::start(&path, "case", &json!({}))?;
        run.record(
            "provider.completion",
            Some(1),
            None,
            &json!({"body_omitted_reason":"run_byte_limit","has_thinking":true}),
        )?;
        for bytes in [b"broken".as_slice(),br#"{"completion_preview":"opaque"}"#,
                      br#"{"completion":{"content":[{"type":"thinking","thinking":"","thinkingSignature":"opaque"}]}}"#] {
            run.record_with_body("provider.completion",None,None,&json!({}),bytes,"application/json")?;
        }
        run.record("skill.read", None, None, &json!({"name":"reporting"}))?;
        run.finish("incomplete")?;
        let data = page(&path, Some(run.id()), None, None, 10)?;
        let items = &data["items"];
        assert_eq!(items[0]["truncated"], true);
        assert_eq!(items[0]["unavailable"], true);
        assert_eq!(items[1]["unavailable"], true);
        assert_eq!(items[2]["unavailable"], true);
        assert!(items[3]["thinking"].is_null());
        assert_eq!(items[4]["name"], "reporting");
        assert_eq!(items[5]["status"], "incomplete");
        assert!(!data.to_string().contains("opaque"));
        Ok(())
    }
}
