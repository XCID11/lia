use super::{SOURCE_SCHEMA_PAGE_SIZE, preserve_model_integers, shorten};
use crate::{
    core::tool_arguments,
    ingest::{self, ImportOptions, LogFormat, OperatorClock, ParserDefinition, ParserRule},
    inventory,
};
use anyhow::{Context as _, Result, bail, ensure};
use chrono::{DateTime, Utc};
use duckdb::{Connection, OptionalExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{LazyLock, atomic::AtomicBool},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArgs {
    id: i64,
    options: Option<ImportConfig>,
    #[serde(default)]
    replace_scope: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportConfig {
    format: Option<LogFormat>,
    contains: Option<String>,
    regex: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    parser: Option<ImportParserConfig>,
    max_record_bytes: Option<usize>,
    group_index: Option<bool>,
}

impl ImportConfig {
    pub(super) fn into_options(
        self,
        session: &str,
        message_id: Option<&str>,
    ) -> Result<ImportOptions> {
        Ok(ImportOptions {
            format: self.format,
            contains: self.contains,
            regex: self.regex,
            since: self.since,
            until: self.until,
            parser: self
                .parser
                .map(|parser| parser.into_parser(session, message_id))
                .transpose()?,
            max_record_bytes: self
                .max_record_bytes
                .unwrap_or(ImportOptions::default().max_record_bytes),
            group_index: self.group_index.unwrap_or_default(),
            ..ImportOptions::default()
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportParserConfig {
    #[serde(rename = "type")]
    kind: ImportParserKind,
    pattern: Option<String>,
    delimiter: Option<char>,
    fields: Option<Vec<String>>,
    timestamp_field: Option<String>,
    timestamp_format: Option<String>,
    timestamp_offset: Option<String>,
    timestamp_offset_quote: Option<String>,
    record_start: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ImportParserKind {
    Native,
    WebAccess,
    Regex,
    Delimited,
    KeyValue,
}

impl ImportParserConfig {
    fn into_parser(self, session: &str, message_id: Option<&str>) -> Result<ParserDefinition> {
        let input = self;
        let clock = operator_clock(
            input.timestamp_offset.as_deref(),
            input.timestamp_offset_quote,
            session,
            message_id,
        )?;
        let rule = match (input.kind, input.pattern, input.delimiter, input.fields) {
            (ImportParserKind::WebAccess, None, None, None) => {
                ensure!(
                    input.timestamp_field.is_none()
                        && input.timestamp_format.is_none()
                        && clock.is_none()
                        && input.record_start.is_none(),
                    "web_access reads the record's embedded offset. Omit custom clock and boundary options."
                );
                return Ok(crate::access_log::parser());
            }
            (ImportParserKind::Native, None, None, None) => ParserRule::Native,
            (ImportParserKind::KeyValue, None, None, None) => ParserRule::KeyValue,
            (ImportParserKind::Regex, Some(pattern), None, None) => ParserRule::Regex { pattern },
            (ImportParserKind::Delimited, None, Some(delimiter), Some(fields)) => {
                ParserRule::Delimited { delimiter, fields }
            }
            _ => bail!(
                "Supply only the selected parser's required options: pattern for regex, or delimiter and fields for delimited"
            ),
        };
        Ok(ParserDefinition {
            rule,
            timestamp_field: input.timestamp_field,
            timestamp_format: input.timestamp_format,
            timestamp_offset: clock.as_ref().map(|(offset, _)| offset.clone()),
            timestamp_offset_provenance: clock.map(|(_, provenance)| provenance),
            record_start: input.record_start,
        })
    }
}

fn operator_offset(value: &str) -> Result<chrono::FixedOffset> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("Z") {
        return ingest::timestamp_offset("Z");
    }
    if let Some((zone, suffix)) = value.split_at_checked(3)
        && (zone.eq_ignore_ascii_case("UTC") || zone.eq_ignore_ascii_case("GMT"))
    {
        return ingest::timestamp_offset(if suffix.is_empty() {
            "Z"
        } else {
            suffix.trim()
        });
    }
    ingest::timestamp_offset(value)
}

pub(super) fn operator_clock(
    offset: Option<&str>,
    quote: Option<String>,
    session: &str,
    message_id: Option<&str>,
) -> Result<Option<(String, OperatorClock)>> {
    let Some(offset) = offset else {
        ensure!(
            quote.is_none(),
            "Use timestamp_offset_quote together with timestamp_offset."
        );
        return Ok(None);
    };
    let quote = quote.filter(|quote| !quote.trim().is_empty() && quote.len() <= 512)
        .context("A model cannot set timestamp_offset without an exact operator quote of at most 512 UTF-8 bytes. Keep UTC unknown until an offset is established.")?;
    let message_id = message_id.context(
        "A model cannot set timestamp_offset without a matching quote from an operator message in this conversation branch.",
    )?;
    let requested = operator_offset(offset)?;
    static AMBIGUOUS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
        r"(?i)\b(?:not|never|unknown|unavailable|unconfirmed|uncertain|undetermined|unspecified|assume|assumed|guess|maybe|perhaps)\b|[?\x{ff1f}]|\x{4e0d}\x{660e}|\x{672a}\x{78ba}\x{8a8d}|\x{3067}\x{306f}\x{306a}\x{3044}"
    ).expect("valid ambiguous clock pattern")
    });
    static CONFIG: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i-u:\btimestamp_offset\b)["']?\s*[:=]\s*["']?(?P<offset>[^"'\r\n,;}\]]*)"#,
        )
        .expect("explicit parser clock setting")
    });
    static CLOCKS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i-u:\b(?:UTC|GMT|Z)\b)(?:[ \t]*[+-][0-9:]+)?|[+-][0-9]{2}:[0-9]{2}")
            .expect("valid explicit clock pattern")
    });
    static TIME_BEFORE_ZONE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:[.,][0-9]+)?)?\s*$")
            .expect("valid time-of-day pattern")
    });
    // A parser supplied as JSON may contain regular expression operators
    // or literal field names that would be ambiguous in ordinary prose.
    let mut declarations = CONFIG.captures_iter(&quote).peekable();
    let matches = if let Ok(config) = serde_json::from_str::<Value>(&quote)
        && config.is_object()
    {
        let mut offsets = [
            "/timestamp_offset",
            "/parser/timestamp_offset",
            "/options/parser/timestamp_offset",
        ]
        .into_iter()
        .filter_map(|path| config.pointer(path))
        .peekable();
        offsets.peek().is_some()
            && offsets.all(|value| {
                value.as_str().and_then(|s| operator_offset(s).ok()) == Some(requested)
            })
    } else if AMBIGUOUS.is_match(&quote) {
        bail!(
            "The operator quote does not establish an offset. Keep UTC unknown until the operator supplies it."
        );
    } else if declarations.peek().is_some() {
        declarations.all(|capture| operator_offset(&capture["offset"]).ok() == Some(requested))
    } else {
        let mut previous_end = 0;
        let mut quoted = CLOCKS
            .find_iter(&quote)
            .filter(|token| {
                // A timestamp in a search window or a strftime directive does
                // not establish the source clock. Leave separators available
                // for a second offset so conflicting declarations are rejected.
                let prefix = &quote[previous_end..token.start()];
                if prefix.trim_end_matches(':').ends_with('%') || TIME_BEFORE_ZONE.is_match(prefix)
                {
                    return false;
                }
                previous_end = token.end();
                true
            })
            .map(|token| operator_offset(token.as_str()).ok());
        quoted.next() == Some(Some(requested)) && quoted.all(|value| value == Some(requested))
    };
    ensure!(
        matches,
        "Use an operator quote with one explicit clock setting matching timestamp_offset."
    );
    Ok(Some((
        requested.to_string(),
        OperatorClock {
            session: session.to_owned(),
            message_id: message_id.to_owned(),
            quote,
        },
    )))
}

fn model_import_options(
    conn: &Connection,
    id: i64,
    options: Option<ImportConfig>,
    session: &str,
    operator_message_id: Option<&str>,
) -> Result<Option<ImportOptions>> {
    if let Some(options) = options {
        let mut requested = options.into_options(session, operator_message_id)?;
        if let Some(parser) = requested.parser.as_mut()
            && parser.timestamp_offset_provenance.is_some()
        {
            let (_, stored) = inventory::file_entry(conn, id)?;
            let stored: ImportOptions = serde_json::from_str(&stored)?;
            if let Some(previous) = stored.parser
                && previous.timestamp_offset_provenance.is_some()
                && previous
                    .timestamp_offset
                    .as_deref()
                    .map(ingest::timestamp_offset)
                    .transpose()?
                    == parser
                        .timestamp_offset
                        .as_deref()
                        .map(ingest::timestamp_offset)
                        .transpose()?
            {
                // Keep the original proof for existing indexed records. The new quote
                // and journal entry still appear in the current operation's audit.
                parser.timestamp_offset = previous.timestamp_offset;
                parser.timestamp_offset_provenance = previous.timestamp_offset_provenance;
            }
        }
        return Ok(Some(requested));
    }
    let previously_assumed: bool = conn
        .query_row(
            "SELECT coalesce(options_overridden,FALSE)
            AND json_extract_string(options,'$.parser.timestamp_offset') IS NOT NULL
            AND json_extract_string(options,'$.parser.timestamp_offset_provenance.message_id') IS NULL
         FROM inventory_files WHERE id=?",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    ensure!(
        !previously_assumed,
        "The registered parser has a fixed timezone from earlier agent settings. Preview explicit parser options that omit timestamp_offset and review the clock interpretation before reindexing."
    );
    Ok(None)
}

// Restrict automatic recovery to a model-supplied parser with a missing
// layout or a different format dialect. Respect stored settings and explicit
// strftime directives, including a requirement for an embedded offset.
fn recoverable_layout(options: &ImportOptions) -> bool {
    options.parser.as_ref().is_some_and(|parser| {
        !matches!(parser.rule, ParserRule::WebAccess)
            && parser
                .timestamp_format
                .as_deref()
                .is_none_or(|s| !s.contains('%'))
    })
}

fn preview_clock(
    path: &Path,
    options: &mut ImportOptions,
    supplied: bool,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let mut preview = ingest::preview_import(path, options, cancelled)?;
    if supplied
        && recoverable_layout(options)
        && let Some(layout) = preview["timestamp_validation"]["round_trip_layout"].as_str()
        && let Some(parser) = options.parser.as_mut()
    {
        let previous = parser.timestamp_format.replace(layout.to_owned());
        let mut corrected = ingest::preview_import(path, options, cancelled)?;
        ensure!(
            corrected["sampled_records"] == preview["sampled_records"]
                && corrected["sampled_local_timestamps"] == preview["sampled_records"]
                && corrected["timestamp_validation"]["blocking"] == false,
            "The inferred timestamp layout could not be verified. Preview the current file again."
        );
        corrected["clock_recovery"] = json!({
            "previous_layout":previous,
            "previous_status_counts":preview["timestamp_status_counts"],
            "timestamp_format":layout,
            "round_trip_records":preview["sampled_records"],
            "guidance":"One layout reproduced every sampled clock. Check local and UTC coverage after indexing."
        });
        preview = corrected;
    }
    if preview["sampled_records"].as_u64().is_some_and(|n| n > 0)
        && preview["sampled_local_timestamps"] == 0
        && preview["timestamp_status_counts"]["normalized"] == 0
    {
        let native = &preview["timestamp_validation"];
        if native["native_recommended"] == true
            && native["native_local_timestamps"] == preview["sampled_records"]
            && preview["parser_rule"] == "native"
        {
            // A slash-prefixed key is always literal. Recommend removing
            // the override explicitly, never reinterpret it as a pointer.
            preview["suggested_parser"] = json!({"type":"native"});
            preview["clock_guidance"] = json!(
                "The selected clock is unavailable. Native extraction recovered the sample. Preview suggested_parser without timestamp_field."
            );
        } else {
            preview["clock_guidance"] = json!(
                "No sampled clock was resolved. Raw indexing is possible. Temporal conclusions require a verified clock field and layout."
            );
        }
    }
    Ok(preview)
}

pub(super) fn import_tool(
    conn: &Connection,
    tool: &str,
    args: &Value,
    session: &str,
    operator_message_id: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let input: ImportArgs = tool_arguments(args.clone())?;
    let mut options =
        model_import_options(conn, input.id, input.options, session, operator_message_id)?;
    match tool {
        "preview_import" => {
            ensure!(
                !input.replace_scope,
                "replace_scope applies only to index_source"
            );
            let (path, stored) = inventory::file_entry(conn, input.id)?;
            let supplied = options.is_some();
            let mut options = options.map_or_else(|| serde_json::from_str(&stored), Ok)?;
            let mut preview = preview_clock(&path, &mut options, supplied, cancelled)?;
            if let Some(samples) = preview["samples"].as_array_mut() {
                for sample in samples {
                    preserve_model_integers(sample, "fields", "fields_json");
                }
            }
            preview["inventory_id"] = json!(input.id);
            // Echo only the validated, public options. Never propose a scope
            // replacement or copy stored clock provenance into a new request.
            if preview["sampled_records"].as_u64().is_some_and(|n| n > 0)
                && preview["sampled_parse_failures"] == 0
                && preview["sampled_oversized_records"] == 0
                && preview["timestamp_validation"]["blocking"] == false
                && preview.get("suggested_parser").is_none()
                && serde_json::to_vec(args)?.len() <= 2048
            {
                let mut index_args = json!({"id":input.id});
                if let Some(options) = args.get("options") {
                    index_args["options"] = options.clone();
                }
                if let Some(recovery) = preview.get("clock_recovery") {
                    index_args["options"]["parser"]["timestamp_format"] =
                        recovery["timestamp_format"].clone();
                }
                preview["index_args"] = index_args;
            }
            Ok(preview)
        }
        "index_source" => {
            let mut recovery = None;
            if let Some(options) = options.as_mut().filter(|opts| recoverable_layout(opts)) {
                let (path, _) = inventory::file_entry(conn, input.id)?;
                let preview = preview_clock(&path, options, true, cancelled)?;
                recovery = preview.get("clock_recovery").cloned();
            }
            let mut result = inventory::index_with_options(
                conn,
                input.id,
                options,
                input.replace_scope,
                cancelled,
            )?;
            if let Some(recovery) = recovery {
                result["clock_recovery"] = recovery;
            }
            let utc = result["timestamp_status_counts"]["normalized"]
                .as_u64()
                .unwrap_or_default();
            let local = result["local_timestamps"].as_u64().unwrap_or_default();
            let scanned = utc + result["unknown_timestamps"].as_u64().unwrap_or_default();
            if scanned > 0 {
                result["clock_coverage"] = json!({
                    "scope":"records_scanned_before_filters", "records":scanned,
                    "local":local, "utc":utc,
                    "local_complete":local == scanned, "utc_complete":utc == scanned
                });
                if utc == 0 {
                    result["clock_guidance"] = json!(if local == 0 {
                        "No clocks resolved. Temporal conclusions are unavailable. Preview a corrected parser before relying on time filters."
                    } else {
                        "Only source-local time is available. Use local bounds on this source. UTC needs a verified offset."
                    });
                }
            }
            Ok(result)
        }
        _ => bail!("Operator clock provenance applies only to import tools."),
    }
}

pub(super) fn source_schema(
    conn: &Connection,
    source: i64,
    offset: usize,
    cancelled: &AtomicBool,
) -> Result<Value> {
    ensure!(source > 0, "source must be positive");
    let (path, format, options, batch, records): (String, String, String, i64, i64) = conn
        .query_row(
            "SELECT path, format, options, batch_id, records FROM sources WHERE id = ?",
            [source],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?
        .with_context(|| format!("Unknown source {source}"))?;
    let mut options: ImportOptions =
        serde_json::from_str(&options).context("Reading stored import options")?;
    options.format = Some(format.parse().context("Reading indexed source format")?);
    let mut sample = ingest::sample_field_schema(Path::new(&path), &options, cancelled)
        .with_context(|| format!("Sampling the live original for source {source}"))?;
    // Each page observes the live original; the indexed revision's hash is not verified.
    sample["source_id"] = json!(source);
    sample["sample_origin"] = json!("live_original");
    sample["indexed_revision_verified"] = json!(false);
    sample["indexed_revision_batch"] = json!(batch);
    sample["indexed_records"] = json!(records);
    shorten(&mut sample, "path", "path_truncated", 256);

    let contents = sample.as_object_mut().context("Invalid field schema")?;
    // CSV headers are already carried by their declared field entries.
    contents.remove("headers");
    let fields = std::mem::take(
        contents
            .get_mut("fields")
            .and_then(Value::as_array_mut)
            .context("Field schema has no fields array")?,
    );
    let total = fields.len();
    let mut page: Vec<_> = fields
        .into_iter()
        .skip(offset)
        .take(SOURCE_SCHEMA_PAGE_SIZE)
        .collect();
    for field in &mut page {
        let selector = field["selector"].clone();
        if let Some(values) = field.get_mut("sample_values").and_then(Value::as_array_mut) {
            for value in values {
                preserve_model_integers(value, "value", "value_json");
                if value["truncated"] == false {
                    let mut example = selector.clone();
                    example["op"] = json!("field");
                    let key = if value.get("value_json").is_some() {
                        "value_json"
                    } else {
                        "value"
                    };
                    example[key] = value[key].clone();
                    value["where_example"] = example;
                }
            }
        }
    }
    let next = offset.min(total) + page.len();
    sample["fields"] = Value::Array(page);
    sample["next_offset"] = json!((next < total).then_some(next));
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_layout_persists_and_only_an_operator_clock_produces_utc() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let path = fixture.path().join("meter.log");
        let records = (0..45)
            .map(|second| format!("28*03*2025@17.35.{second:02}.0000007 reading=2\n"))
            .collect::<String>();
        std::fs::write(&path, records)?;
        for offset in [false, true] {
            let conn = Connection::open_in_memory()?;
            ingest::init(&conn)?;
            let cancelled = AtomicBool::new(false);
            inventory::refresh(
                &conn,
                std::slice::from_ref(&path),
                &ImportOptions::default(),
                &cancelled,
            )?;
            let mut args = json!({"id":1,"options":{"parser":{
                "type":"regex","pattern":"^(?P<observed>[^ ]+) reading=(?P<value>[0-9]+)$",
                "timestamp_field":"observed"
            }}});
            if offset {
                let parser = &mut args["options"]["parser"];
                parser["timestamp_format"] = json!("dd*MM*yyyy@HH.mm.ss.SSSSSSS");
                parser["timestamp_offset"] = json!("Z");
                parser["timestamp_offset_quote"] = json!("The meter clock is UTC.");
            }
            let run = |tool, input: &Value| {
                import_tool(&conn, tool, input, "session", Some("operator"), &cancelled)
            };
            let preview = run("preview_import", &args)?;
            let layout = "%d*%m*%Y@%H.%M.%S%.f";
            assert_eq!(preview["clock_recovery"]["round_trip_records"], 20);
            assert_eq!(
                preview["index_args"]["options"]["parser"]["timestamp_format"],
                layout
            );
            assert_eq!(preview["sampled_local_timestamps"], 20);
            assert_eq!(
                preview["sampled_unknown_timestamps"],
                if offset { 0 } else { 20 }
            );
            // Both the original request and an explicit corrected layout
            // must select the same persisted interpretation.
            let indexed = run("index_source", &args)?;
            assert_eq!(indexed["clock_coverage"]["local"], 45);
            assert_eq!(
                indexed["clock_coverage"]["utc"],
                if offset { 45 } else { 0 }
            );
            assert_eq!(indexed["options"]["parser"]["timestamp_format"], layout);
            let exact: i64 = conn.query_row(
                "SELECT count(*) FROM records WHERE local_submicro_ns=700",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(exact, 45);
            assert_eq!(
                run("index_source", &preview["index_args"])?["skipped_sources"],
                1
            );
        }
        Ok(())
    }

    #[test]
    fn missing_literal_clock_suggests_native_without_rewriting_slash_keys() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let path = fixture.path().canonicalize()?.join("clock.jsonl");
        let cancelled = AtomicBool::new(false);
        let mut options: ImportOptions = serde_json::from_value(json!({"parser":{
            "type":"native", "timestamp_field":"/time"
        }}))?;
        let mut record = json!({"time":"2025-01-01T00:00:00.1234567Z"});
        std::fs::write(&path, format!("{record}\n"))?;
        let missing = preview_clock(&path, &mut options, true, &cancelled)?;
        assert_eq!(missing["timestamp_validation"]["native_utc_timestamps"], 1);
        assert_eq!(missing["sampled_local_timestamps"], 0);
        assert_eq!(missing["suggested_parser"]["type"], "native");
        record["/time"] = json!("2025-01-01T00:00:01Z");
        std::fs::write(&path, format!("{record}\n"))?;
        let both = preview_clock(&path, &mut options, true, &cancelled)?;
        assert!(both.get("suggested_parser").is_none());
        assert_eq!(both["samples"][0]["original_timestamp"], record["/time"]);
        assert_eq!(both["timestamp_validation"]["native_utc_disagreements"], 1);
        Ok(())
    }

    #[test]
    fn ambiguous_sample_and_unparsed_tail_keep_temporal_coverage_honest() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let path = fixture.path().canonicalize()?.join("clock.csv");
        let cancelled = AtomicBool::new(false);
        let mut options: ImportOptions =
            serde_json::from_value(json!({"parser":{"type":"native"}}))?;
        std::fs::write(&path, "ts,label\n03/04/2025 12:01:02,start\n")?;
        let ambiguous = preview_clock(&path, &mut options, true, &cancelled)?;
        assert!(ambiguous.get("clock_recovery").is_none());
        assert!(ambiguous.get("clock_guidance").is_some());
        let rows = "25/04/2025 12:01:02,row\n".repeat(20);
        std::fs::write(&path, format!("ts,label\n{rows}unknown,missing\n"))?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        inventory::refresh(&conn, &[path], &ImportOptions::default(), &cancelled)?;
        let indexed = import_tool(
            &conn,
            "index_source",
            &json!({
                "id":1,"options":{"parser":{"type":"native"}}
            }),
            "session",
            None,
            &cancelled,
        )?;
        assert_eq!(indexed["clock_coverage"]["records"], 21);
        assert_eq!(indexed["clock_coverage"]["local"], 20);
        assert_eq!(indexed["clock_coverage"]["local_complete"], false);
        assert_eq!(indexed["timestamp_status_counts"]["parse_failed"], 1);
        Ok(())
    }
}
