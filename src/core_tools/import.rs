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

pub(super) fn import_tool(
    conn: &Connection,
    tool: &str,
    args: &Value,
    session: &str,
    operator_message_id: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let input: ImportArgs = tool_arguments(args.clone())?;
    let options =
        model_import_options(conn, input.id, input.options, session, operator_message_id)?;
    match tool {
        "preview_import" => {
            ensure!(
                !input.replace_scope,
                "replace_scope applies only to index_source"
            );
            let (path, stored) = inventory::file_entry(conn, input.id)?;
            let options = options.map_or_else(|| serde_json::from_str(&stored), Ok)?;
            let mut preview = ingest::preview_import(&path, &options, cancelled)?;
            if let Some(samples) = preview["samples"].as_array_mut() {
                for sample in samples {
                    preserve_model_integers(sample, "fields", "fields_json");
                }
            }
            preview["inventory_id"] = json!(input.id);
            let guarded = crate::architecture::enabled("timestamps")
                && preview["timestamp_validation"]["blocking"] == true;
            // Echo only the validated, public options. Never propose a scope
            // replacement or copy stored clock provenance into a new request.
            if !guarded
                && preview["sampled_records"].as_u64().is_some_and(|n| n > 0)
                && preview["sampled_parse_failures"] == 0
                && preview["sampled_oversized_records"] == 0
                && preview.get("suggested_parser").is_none()
                && serde_json::to_vec(args)?.len() <= 2048
            {
                let mut index_args = json!({"id":input.id});
                if let Some(options) = args.get("options") {
                    index_args["options"] = options.clone();
                }
                preview["index_args"] = index_args;
            }
            Ok(preview)
        }
        "index_source" => {
            inventory::index_with_options(conn, input.id, options, input.replace_scope, cancelled)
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
        if let Some(values) = field.get_mut("sample_values").and_then(Value::as_array_mut) {
            for value in values {
                preserve_model_integers(value, "value", "value_json");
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
    use crate::architecture::with_features;

    #[test]
    fn timestamp_guard_suppresses_unsafe_index_args_and_allows_native_recovery() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("service.jsonl");
        std::fs::write(
            &source,
            concat!(
                "{\"timestamp\":\"2025-08-15T10:12:01.1911938Z UTC\"}\n",
                "{\"timestamp\":\"2025-08-15T10:12:01.191193799Z UTC\"}\n",
            ),
        )?;
        let conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        let cancelled = AtomicBool::new(false);
        inventory::refresh(&conn, &[source], &Default::default(), &cancelled)?;
        let tool = |name, args: &Value| import_tool(&conn, name, args, "test", None, &cancelled);
        let bad =
            json!({"id":1,"options":{"parser":{"type":"native","timestamp_field":"/timestamp"}}});
        let preview = with_features("timestamps", || tool("preview_import", &bad))?;
        assert_eq!(preview["timestamp_validation"]["blocking"], true);
        assert_eq!(
            preview["timestamp_validation"]["coverage_loss"]["clock"],
            "UTC"
        );
        assert!(preview.get("index_args").is_none());
        let disabled = with_features("none", || tool("preview_import", &bad))?;
        assert_eq!(disabled["timestamp_validation"]["blocking"], false);
        assert_eq!(disabled["index_args"], bad);
        assert!(
            tool("index_source", &bad)
                .unwrap_err()
                .to_string()
                .contains("literal key")
        );
        assert!(tool("index_source", &json!({"id":1,"allow_timestamp_loss":true})).is_err());
        let indexed = tool("index_source", &json!({"id":1,"options":{}}))?;
        assert_eq!(
            indexed["timestamp_coverage"],
            json!({"records":2,"utc":2,"local":2})
        );
        let timeline = crate::query::source_clock_stats(&conn, 1)?;
        assert_eq!(timeline["utc"]["adjacent_inversions"], 1);
        assert_eq!(timeline["local"]["adjacent_inversions"], 1);
        Ok(())
    }
}
