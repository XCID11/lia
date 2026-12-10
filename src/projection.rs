use crate::{
    ingest::{self, Evidence, ReferenceParser},
    reference::parse_pointer,
    runtime::evidence_metadata,
};
use anyhow::{Context as _, Result, ensure};
use duckdb::Connection;
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, io, sync::atomic::AtomicBool};

pub(crate) const MAX_FIELDS: usize = 16;
const MAX_FIELD_BYTES: usize = 256;
const MAX_SELECTION_BYTES: usize = 2048;
const MAX_VALUE_BYTES: usize = 512;
const MAX_VALUES_BYTES: usize = 1536;

pub(crate) struct Selection {
    names: Vec<String>,
    paths: Vec<Option<Vec<String>>>,
}

pub(crate) enum SelectedValue<'a> {
    Parsed(&'a Value),
    Cached(&'a str),
}

impl Selection {
    pub(crate) fn new(names: Vec<String>) -> Result<Self> {
        ensure!(
            (1..=MAX_FIELDS).contains(&names.len()),
            "Select 1–{MAX_FIELDS} fields"
        );
        let mut paths = Vec::with_capacity(names.len());
        for (index, name) in names.iter().enumerate() {
            ensure!(
                (1..=MAX_FIELD_BYTES).contains(&name.len()),
                "Selected field names must be 1–{MAX_FIELD_BYTES} bytes"
            );
            let path = if name.starts_with('/') {
                Some(parse_pointer(name)?)
            } else {
                None
            };
            ensure!(
                !names[..index].contains(name),
                "Selected field names must be distinct"
            );
            paths.push(path);
        }
        let selection = Self { names, paths };
        ensure!(
            selection.spec()?.len() <= MAX_SELECTION_BYTES,
            "Selected field names exceed {MAX_SELECTION_BYTES} bytes combined"
        );
        Ok(selection)
    }

    pub(crate) fn spec(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.names)?)
    }

    pub(crate) fn project_record(&self, parser: &ReferenceParser, record: &str) -> Result<Value> {
        let Some(fields) = parser.projectable_fields(record) else {
            return Ok(unavailable("parse_failed"));
        };
        self.select(|name, pointer| {
            let value = match pointer {
                Some(path) => value_at(&fields, path),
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
        let mut remaining = MAX_VALUES_BYTES;
        for (name, path) in self.names.iter().zip(&self.paths) {
            let Some(value) = resolve(name, path.as_deref())? else {
                missing.push(name);
                continue;
            };
            let limit = remaining.min(MAX_VALUE_BYTES);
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
                fields.insert(name.clone(), value);
                remaining -= size;
            } else {
                omitted.push(name);
            }
        }
        let mut result = json!({"parsed_fields": fields});
        if !missing.is_empty() {
            result["missing_fields"] = json!(missing);
        }
        if !omitted.is_empty() {
            result["omitted_fields"] = json!(omitted);
        }
        Ok(result)
    }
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
    pub(crate) fn apply(
        &mut self,
        conn: &Connection,
        evidence: &Evidence,
        selection: &Selection,
    ) -> Result<Value> {
        let mut result = evidence_metadata(evidence);
        let projected = if !evidence.payload_available {
            unavailable("unavailable")
        } else if evidence.truncated {
            unavailable("record_truncated")
        } else {
            let malformed: bool = conn
                .query_row(
                    "SELECT malformed OR parse_failed IS TRUE FROM records WHERE id = ?",
                    [evidence.record_id],
                    |row| row.get(0),
                )
                .context("Read indexed record parse status")?;
            if malformed {
                unavailable("parse_failed")
            } else {
                let parser = match self.parsers.entry(evidence.source_id) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let (format, options, headers) = conn.query_row(
                            "SELECT format, options, coalesce(headers, '') FROM sources WHERE id = ?",
                            [evidence.source_id],
                            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
                        )?;
                        entry.insert(ReferenceParser::new(&options, &format, &headers)?)
                    }
                };
                selection.project_record(parser, &evidence.raw_message)?
            }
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
