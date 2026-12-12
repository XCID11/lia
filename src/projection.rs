use crate::{
    ingest::{self, Evidence, ReferenceParser},
    reference::parse_pointer,
    runtime::evidence_metadata,
};
use anyhow::{Context as _, Result, ensure};
use duckdb::Connection;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, io, sync::atomic::AtomicBool};

pub(crate) const MAX_FIELDS: usize = 16;
pub(crate) const MAX_DECODE_JSON_PATHS: usize = 4;
const MAX_FIELD_BYTES: usize = 256;
const MAX_SELECTION_BYTES: usize = 2048;
const MAX_VALUE_BYTES: usize = 512;
const MAX_VALUES_BYTES: usize = 1536;
const MAX_DECODE_STRING_BYTES: usize = 16 * 1024;
const MAX_DECODE_RECORD_BYTES: usize = 32 * 1024;

pub(crate) struct Selection {
    fields: Vec<FieldSelection>,
    decoders: Vec<DecodeBoundary>,
}

struct FieldSelection {
    name: String,
    path: Option<Vec<String>>,
    decoder: Option<usize>,
}

impl FieldSelection {
    fn segments(&self) -> &[String] {
        self.path
            .as_deref()
            .unwrap_or_else(|| std::slice::from_ref(&self.name))
    }
}

struct DecodeBoundary {
    name: String,
    path: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodingSpec {
    fields: Vec<String>,
    decode_json: Vec<String>,
}

pub(crate) enum SelectedValue<'a> {
    Parsed(&'a Value),
    Cached(&'a str),
}

impl Selection {
    pub(crate) fn new(names: Vec<String>) -> Result<Self> {
        Self::with_decode_json(names, Vec::new())
    }

    pub(crate) fn with_decode_json(names: Vec<String>, decode_json: Vec<String>) -> Result<Self> {
        ensure!(
            (1..=MAX_FIELDS).contains(&names.len()),
            "Select 1–{MAX_FIELDS} fields"
        );
        ensure!(
            decode_json.len() <= MAX_DECODE_JSON_PATHS,
            "Select at most {MAX_DECODE_JSON_PATHS} JSON-string decode paths"
        );
        let mut decoders: Vec<DecodeBoundary> = Vec::with_capacity(decode_json.len());
        for name in decode_json {
            check_field_size(&name)?;
            let path = parse_pointer(&name)?;
            ensure!(
                !decoders
                    .iter()
                    .any(|prior| prior.path.starts_with(&path) || path.starts_with(&prior.path)),
                "JSON-string decode paths must be distinct and must not overlap"
            );
            decoders.push(DecodeBoundary { name, path });
        }

        let mut fields: Vec<FieldSelection> = Vec::with_capacity(names.len());
        for name in names {
            check_field_size(&name)?;
            ensure!(
                !fields.iter().any(|field| field.name == name),
                "Selected field names must be distinct"
            );
            let path = name
                .starts_with('/')
                .then(|| parse_pointer(&name))
                .transpose()?;
            let mut field = FieldSelection {
                name,
                path,
                decoder: None,
            };
            field.decoder = decoders
                .iter()
                .position(|boundary| field.segments().starts_with(&boundary.path));
            fields.push(field);
        }
        ensure!(
            decoders
                .iter()
                .enumerate()
                .all(|(index, _)| fields.iter().any(|field| field.decoder == Some(index))),
            "Every JSON-string decode path must be a selected field or its ancestor"
        );
        let selection = Self { fields, decoders };
        ensure!(
            selection.spec()?.len() <= MAX_SELECTION_BYTES,
            "Selected field and decode paths exceed {MAX_SELECTION_BYTES} bytes combined"
        );
        Ok(selection)
    }

    pub(crate) fn spec(&self) -> Result<String> {
        let fields: Vec<_> = self.fields.iter().map(|field| &field.name).collect();
        if self.decoders.is_empty() {
            return Ok(serde_json::to_string(&fields)?);
        }
        let paths: Vec<_> = self
            .decoders
            .iter()
            .map(|boundary| &boundary.name)
            .collect();
        Ok(serde_json::to_string(
            &json!({"fields":fields,"decode_json":paths}),
        )?)
    }

    pub(crate) fn from_spec(spec: &str) -> Result<Self> {
        if spec.starts_with('[') {
            return Self::new(serde_json::from_str(spec)?);
        }
        let decoding: DecodingSpec = serde_json::from_str(spec)?;
        Self::with_decode_json(decoding.fields, decoding.decode_json)
    }

    pub(crate) fn project_record(&self, parser: &ReferenceParser, record: &str) -> Result<Value> {
        let Some(fields) = parser.projectable_fields(record) else {
            return Ok(unavailable("parse_failed"));
        };
        self.project_fields(&fields)
    }

    pub(crate) fn project_fields(&self, fields: &Value) -> Result<Value> {
        self.select(|name, pointer| {
            let value = match pointer {
                Some(path) => value_at(fields, path),
                None => fields.get(name),
            };
            Ok(value.map(SelectedValue::Parsed))
        })
    }

    pub(crate) fn select<'a>(
        &self,
        mut resolve: impl FnMut(&str, Option<&[String]>) -> Result<Option<SelectedValue<'a>>>,
    ) -> Result<Value> {
        let mut fields = Map::new();
        let mut missing = Vec::new();
        let mut omitted = Vec::new();
        let mut wide = Vec::new();
        let mut decodes = Vec::new();
        decodes.resize_with(self.decoders.len(), || None);
        let mut decode_budget = MAX_DECODE_RECORD_BYTES;
        let mut remaining = MAX_VALUES_BYTES;
        for field in &self.fields {
            let name = &field.name;
            let value = if let Some(index) = field.decoder {
                let boundary = &self.decoders[index];
                if decodes[index].is_none() {
                    let encoded = resolve(&boundary.name, Some(&boundary.path))?;
                    decodes[index] = Some(decode_json(encoded, &mut decode_budget)?);
                }
                match decodes[index].as_ref().expect("decode boundary resolved") {
                    JsonDecode::Parsed(value) => {
                        value_at(value, &field.segments()[boundary.path.len()..])
                            .map(SelectedValue::Parsed)
                    }
                    JsonDecode::Native => resolve(name, field.path.as_deref())?,
                    JsonDecode::Missing => None,
                    JsonDecode::Invalid | JsonDecode::Limit => continue,
                }
            } else {
                resolve(name, field.path.as_deref())?
            };
            let Some(value) = value else {
                missing.push(name);
                continue;
            };
            // A structured value can contain many small fields. Allow the whole
            // object or array to use spare space without displacing small values.
            let structured = match &value {
                SelectedValue::Parsed(v) => v.is_array() || v.is_object(),
                SelectedValue::Cached(text) => text.starts_with(['{', '[']),
            };
            let limit = if structured {
                remaining
            } else {
                remaining.min(MAX_VALUE_BYTES)
            };
            let captured = match value {
                SelectedValue::Cached(text) if text.len() <= limit => {
                    Some((serde_json::from_str(text)?, text.len()))
                }
                SelectedValue::Parsed(value) => {
                    let mut budget = JsonBudget(limit);
                    serde_json::to_writer(&mut budget, value)
                        .is_ok()
                        .then(|| (value.clone(), limit - budget.0))
                }
                _ => None,
            };
            if let Some((value, size)) = captured {
                if size > MAX_VALUE_BYTES {
                    wide.push((name, value, size));
                    omitted.push(name);
                } else {
                    fields.insert(name.clone(), value);
                    remaining -= size;
                }
            } else {
                omitted.push(name);
            }
        }
        // At most MAX_FIELDS candidates, each bounded by MAX_VALUES_BYTES.
        for (name, value, size) in wide {
            if size <= remaining {
                fields.insert(name.clone(), value);
                remaining -= size;
            }
        }
        omitted.retain(|name| !fields.contains_key(name.as_str()));
        let mut result = json!({"parsed_fields": fields});
        if !missing.is_empty() {
            result["missing_fields"] = json!(missing);
        }
        if !omitted.is_empty() {
            result["omitted_fields"] = json!(omitted);
        }
        let statuses: Map<_, _> = self
            .decoders
            .iter()
            .zip(decodes)
            .filter_map(|(boundary, result)| {
                let status = match result? {
                    JsonDecode::Parsed(_) => "decoded",
                    JsonDecode::Invalid => "invalid_json",
                    JsonDecode::Limit => "byte_limit",
                    JsonDecode::Native | JsonDecode::Missing => return None,
                };
                Some((boundary.name.clone(), json!(status)))
            })
            .collect();
        if !statuses.is_empty() {
            result["decode_json_status"] = Value::Object(statuses);
        }
        Ok(result)
    }
}

fn check_field_size(path: &str) -> Result<()> {
    ensure!(
        (1..=MAX_FIELD_BYTES).contains(&path.len()),
        "Selected field names must be 1–{MAX_FIELD_BYTES} bytes"
    );
    Ok(())
}

enum JsonDecode {
    Parsed(Value),
    Native,
    Missing,
    Invalid,
    Limit,
}

fn decode_json(value: Option<SelectedValue<'_>>, remaining: &mut usize) -> Result<JsonDecode> {
    let limit = (*remaining).min(MAX_DECODE_STRING_BYTES);
    let stored;
    let text = match value {
        Some(SelectedValue::Parsed(Value::String(text))) => text,
        Some(SelectedValue::Cached(raw)) if raw.starts_with('"') => {
            // One decoded UTF-8 byte takes at most six bytes in a JSON
            // string escape. Bound this intermediate before allocating it.
            if raw.len() > 6 * limit + 2 {
                return Ok(JsonDecode::Limit);
            }
            stored = serde_json::from_str::<String>(raw)?;
            &stored
        }
        Some(_) => return Ok(JsonDecode::Native),
        None => return Ok(JsonDecode::Missing),
    };
    if text.len() > limit {
        return Ok(JsonDecode::Limit);
    }
    *remaining -= text.len();
    Ok(serde_json::from_str(text).map_or(JsonDecode::Invalid, JsonDecode::Parsed))
}

pub(crate) fn value_at<'a>(mut value: &'a Value, path: &[String]) -> Option<&'a Value> {
    for segment in path {
        value = match value {
            Value::Object(fields) => fields.get(segment)?,
            Value::Array(items) => items.get(crate::reference::array_index(segment)?)?,
            _ => return None,
        };
    }
    Some(value)
}

pub(crate) fn unavailable(status: &str) -> Value {
    json!({"parsed_fields": null, "projection_status": status})
}

pub(crate) fn attach_projection(item: &mut Value, projection: Value) {
    let Value::Object(fields) = projection else {
        unreachable!("field projection returns an object")
    };
    item.as_object_mut().expect("record object").extend(fields);
}

// Bound the serialized value before cloning it. A selected object or array is
// either returned whole with its JSON type intact, or identified as omitted.
struct JsonBudget(usize);

impl io::Write for JsonBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::WriteZero)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct EvidenceProjection {
    parsers: BTreeMap<i64, ReferenceParser>,
}

impl EvidenceProjection {
    pub(crate) fn parser_for(
        &mut self,
        conn: &Connection,
        source_id: i64,
    ) -> Result<&ReferenceParser> {
        Ok(match self.parsers.entry(source_id) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let (format, options, headers) = conn.query_row(
                    "SELECT format, options, coalesce(headers, '') FROM sources WHERE id = ?",
                    [source_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?;
                entry.insert(ReferenceParser::new(&options, &format, &headers)?)
            }
        })
    }

    pub(crate) fn fields(
        &mut self,
        conn: &Connection,
        evidence: &Evidence,
    ) -> Result<std::result::Result<Value, &'static str>> {
        if !evidence.payload_available {
            return Ok(Err("unavailable"));
        }
        if evidence.truncated {
            return Ok(Err("record_truncated"));
        }
        let malformed: bool = conn
            .query_row(
                "SELECT malformed OR parse_failed IS TRUE FROM records WHERE id = ?",
                [evidence.record_id],
                |row| row.get(0),
            )
            .context("Read indexed record parse status")?;
        if malformed {
            return Ok(Err("parse_failed"));
        }
        Ok(self
            .parser_for(conn, evidence.source_id)?
            .projectable_fields(&evidence.raw_message)
            .ok_or("parse_failed"))
    }

    pub(crate) fn apply(
        &mut self,
        conn: &Connection,
        evidence: &Evidence,
        selection: &Selection,
    ) -> Result<Value> {
        let mut result = evidence_metadata(evidence);
        let projected = match self.fields(conn, evidence)? {
            Ok(fields) => selection.project_fields(&fields)?,
            Err(reason) => unavailable(reason),
        };
        attach_projection(&mut result, projected);
        Ok(result)
    }
}

pub(crate) fn read(
    conn: &Connection,
    ids: &[i64],
    selection: &Selection,
    cancelled: &AtomicBool,
) -> Result<Vec<Value>> {
    let mut projection = EvidenceProjection::default();
    ingest::read_evidence_many(conn, ids, cancelled)?
        .iter()
        .map(|evidence| projection.apply(conn, evidence, selection))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ingest::ImportOptions,
        query::{self, RecordOrder, Search},
    };
    use std::fs;

    fn selection(fields: &[&str], decode_paths: &[&str]) -> Result<Selection> {
        Selection::with_decode_json(
            fields.iter().map(|name| (*name).to_owned()).collect(),
            decode_paths.iter().map(|path| (*path).to_owned()).collect(),
        )
    }

    fn project(selection: &Selection, fields: &Value) -> Result<Value> {
        selection.select(|name, path| {
            Ok(path
                .map_or_else(|| fields.get(name), |path| value_at(fields, path))
                .map(SelectedValue::Parsed))
        })
    }

    #[test]
    fn explicit_json_decoding_preserves_null_missing_invalid_and_limits() -> Result<()> {
        let fields = json!({
            "valid":"{\"a/b\":[null,9007199254740993]}", "invalid":"{",
            "oversized":serde_json::to_string(&"x".repeat(MAX_DECODE_STRING_BYTES))?, "typed":null,
        });
        let projection = selection(
            &[
                "/valid/a~1b/0",
                "/valid/a~1b/1",
                "/valid/absent",
                "/invalid/status",
                "/oversized",
                "typed",
            ],
            &["/valid", "/invalid", "/oversized", "/typed"],
        )?;
        let result = project(&Selection::from_spec(&projection.spec()?)?, &fields)?;
        assert_eq!(
            result["parsed_fields"],
            json!({
                "/valid/a~1b/0":null, "/valid/a~1b/1":9007199254740993_u64, "typed":null,
            })
        );
        assert_eq!(
            result["decode_json_status"],
            json!({"/valid":"decoded", "/invalid":"invalid_json", "/oversized":"byte_limit"})
        );
        assert_eq!(result["missing_fields"], json!(["/valid/absent"]));
        assert!(result.get("omitted_fields").is_none());
        let plain = project(&selection(&["valid", "/valid/a~1b/0"], &[])?, &fields)?;
        assert_eq!(plain["parsed_fields"]["valid"], fields["valid"]);
        assert_eq!(plain["missing_fields"], json!(["/valid/a~1b/0"]));
        assert!(plain.get("decode_json_status").is_none());
        assert!(selection(&["/a/b"], &["/a", "/a/b"]).is_err());
        assert!(selection(&["/a"], &["/b"]).is_err());
        assert!(selection(&["/a"], &["a"]).is_err());
        Ok(())
    }

    #[test]
    fn wide_objects_share_spare_space_without_displacing_scalar_fields() -> Result<()> {
        let fields = json!({"entry":{"details":"d".repeat(900)},"items":["x".repeat(800)],
            "id":"v".repeat(450),"text":"w".repeat(600),"empty":null});
        let selected = selection(&["entry", "items", "id", "text", "empty", "absent"], &[])?;
        let projected = selected.project_fields(&fields)?;
        assert_eq!(
            projected["parsed_fields"],
            json!({"entry":fields["entry"],"id":fields["id"],"empty":null})
        );
        assert_eq!(projected["omitted_fields"], json!(["items", "text"]));
        assert_eq!(projected["missing_fields"], json!(["absent"]));
        let encoded: BTreeMap<_, _> = fields
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_string()))
            .collect();
        let cached =
            selected.select(|name, _| Ok(encoded.get(name).map(|v| SelectedValue::Cached(v))))?;
        assert_eq!(cached, projected);
        let decoded = selection(&["items"], &["/items"])?
            .project_fields(&json!({"items":encoded["items"]}))?;
        assert_eq!(decoded["parsed_fields"]["items"], fields["items"]);
        let crowded = selection(&["entry", "id", "last"], &[])?.project_fields(&json!({
            "entry":fields["entry"],"id":fields["id"],"last":"z".repeat(300)}))?;
        assert_eq!(crowded["omitted_fields"], json!(["entry"]));
        assert_eq!(crowded["parsed_fields"]["last"], "z".repeat(300));
        Ok(())
    }

    #[test]
    fn decoding_shares_input_budget_across_fields_for_one_record() -> Result<()> {
        let payload =
            serde_json::to_string(&json!({"flag":true, "padding":"x".repeat(12 * 1024)}))?;
        let fields = json!({"first":payload,"second":payload,"third":payload});
        let projection = selection(
            &["/first/flag", "first", "/second/flag", "/third/flag"],
            &["/first", "/second", "/third"],
        )?;
        let result = project(&projection, &fields)?;
        assert_eq!(
            result["parsed_fields"],
            json!({"/first/flag":true,"/second/flag":true})
        );
        assert_eq!(result["omitted_fields"], json!(["first"]));
        assert_eq!(
            result["decode_json_status"],
            json!({"/first":"decoded", "/second":"decoded", "/third":"byte_limit"})
        );
        Ok(())
    }

    #[test]
    fn decoded_query_and_evidence_projection_agree_across_formats_and_cache() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let at = "2026-12-11T03:21:00Z";
        let payload = r#"{"status":503,"tags":[null,true]}"#;
        let csv = fixture.path().join("quoted.csv");
        let mut writer = csv::Writer::from_path(&csv)?;
        writer.write_record(["timestamp", "payload"])?;
        writer.write_record([at, payload])?;
        writer.flush()?;
        drop(writer);
        let jsonl = fixture.path().join("records.jsonl");
        fs::write(
            &jsonl,
            format!("{}\n", json!({"timestamp":at,"payload":payload})),
        )?;
        let text = fixture.path().join("service.log");
        fs::write(&text, format!("{at} frame {payload}\n"))?;
        let text_options = serde_json::from_value(json!({"parser":{
            "type":"regex", "pattern":"^(?P<timestamp>\\S+) frame (?P<payload>.+)$"
        }}))?;
        let cancelled = AtomicBool::new(false);
        let selected = selection(
            &["/payload/status", "/payload/tags/0", "/payload/tags/1"],
            &["/payload"],
        )?;
        let expect_result = |row: &Value| {
            assert_eq!(
                row["parsed_fields"],
                json!({"/payload/status":503, "/payload/tags/0":null, "/payload/tags/1":true})
            );
            assert_eq!(row["decode_json_status"], json!({"/payload":"decoded"}));
        };
        for (path, options) in [
            (csv, ImportOptions::default()),
            (jsonl, ImportOptions::default()),
            (text, text_options),
        ] {
            let mut conn = Connection::open_in_memory()?;
            ingest::init(&conn)?;
            crate::reference::register(&conn)?;
            ingest::import_with_cancel(
                &mut conn,
                std::slice::from_ref(&path),
                &options,
                &cancelled,
            )?;
            let query = || {
                query::records_page_projected(
                    &conn,
                    &Search::default(),
                    5,
                    0,
                    RecordOrder::Id,
                    None,
                    Some(&selected),
                )
            };
            expect_result(&query()?["items"][0]);
            expect_result(&read(&conn, &[1], &selected, &cancelled)?[0]);

            let evidence = ingest::read_evidence_with_cancel(&conn, 1, &cancelled)?;
            conn.execute(
                "UPDATE records SET raw_message=? WHERE id=1",
                [&evidence.raw_message],
            )?;
            fs::remove_file(path)?;
            expect_result(&query()?["items"][0]);
            expect_result(&read(&conn, &[1], &selected, &cancelled)?[0]);

            // Older cases can have materialized parsed fields alongside raw data.
            conn.execute(
                "UPDATE records SET parsed_fields=? WHERE id=1",
                [json!({"timestamp":at,"payload":payload}).to_string()],
            )?;
            expect_result(&query()?["items"][0]);
        }
        Ok(())
    }
}
