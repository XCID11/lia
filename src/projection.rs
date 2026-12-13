use crate::{
    ingest::{self, Evidence, ReferenceParser},
    reference::parse_pointer,
    runtime::evidence_metadata,
};
use anyhow::{Context as _, Result, ensure};
use duckdb::Connection;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{cell::OnceCell, collections::BTreeMap, io, sync::atomic::AtomicBool};

pub(crate) const MAX_FIELDS: usize = 16;
pub(crate) const MAX_DECODE_JSON_PATHS: usize = 4;
const MAX_FIELD_BYTES: usize = 256;
const HINT_PATH_BYTES: usize = 440;
pub(crate) const MAX_SELECTION_BYTES: usize = 2048;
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
    decoders: Vec<usize>,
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
                !decoders.iter().any(|prior| prior.path == path),
                "JSON-string decode paths must be distinct"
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
                decoders: Vec::new(),
            };
            field.decoders = decoders
                .iter()
                .enumerate()
                .filter(|(_, boundary)| field.segments().starts_with(&boundary.path))
                .map(|(index, _)| index)
                .collect();
            field
                .decoders
                .sort_unstable_by_key(|&i| decoders[i].path.len());
            fields.push(field);
        }
        ensure!(
            (0..decoders.len())
                .all(|index| fields.iter().any(|field| field.decoders.contains(&index))),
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

    pub(crate) fn project_fields(&self, record: &Value) -> Result<Value> {
        Ok(self.project_with_paths(record)?.0)
    }

    // Retain physical paths privately so review can reject two aliases for
    // the same original value, including selectors above decoded strings.
    pub(crate) fn project_with_paths(
        &self,
        record: &Value,
    ) -> Result<(Value, BTreeMap<String, String>)> {
        let mut indices = BTreeMap::new();
        let mut fields = Map::new();
        let mut missing = Vec::new();
        let mut ambiguous = Vec::new();
        let mut hint = None;
        let mut omitted = Vec::new();
        let mut wide = Vec::new();
        let mut decodes = Vec::new();
        decodes.resize_with(self.decoders.len(), OnceCell::new);
        let mut decode_budget = MAX_DECODE_RECORD_BYTES;
        let mut remaining = MAX_VALUES_BYTES;
        'fields: for field in &self.fields {
            let name = &field.name;
            // Decode only explicit boundaries, once per record. Keep the parent
            // intact when another selection requests it alongside its child.
            let mut root = record;
            let mut depth = 0;
            for &index in &field.decoders {
                let path = &self.decoders[index].path;
                let decoded = decodes[index].get_or_init(|| {
                    match selected_at(root, path, depth, &mut indices) {
                        Ok(value) => decode_json(value, &mut decode_budget),
                        Err(Ambiguous) => JsonDecode::Ambiguous,
                    }
                });
                match decoded {
                    JsonDecode::Parsed(value) => {
                        root = value;
                        depth = path.len();
                    }
                    JsonDecode::Native => {}
                    JsonDecode::Missing => break,
                    JsonDecode::Ambiguous => {
                        ambiguous.push(name);
                        continue 'fields;
                    }
                    JsonDecode::Invalid | JsonDecode::Limit => continue 'fields,
                }
            }
            let value = if field.path.is_none() && depth == 0 {
                record.get(name)
            } else {
                match selected_at(root, field.segments(), depth, &mut indices) {
                    Ok(value) => value,
                    Err(Ambiguous) => {
                        ambiguous.push(name);
                        continue;
                    }
                }
            };
            let Some(value) = value else {
                missing.push(name);
                if hint.is_none() && field.segments().len() > 1 {
                    hint = field_hint(root, field.segments(), depth);
                }
                continue;
            };
            // A structured value can contain many small fields. Allow the whole
            // object or array to use spare space without displacing small values.
            let structured = value.is_array() || value.is_object();
            let limit = if structured {
                remaining
            } else {
                remaining.min(MAX_VALUE_BYTES)
            };
            let mut budget = JsonBudget(limit);
            if serde_json::to_writer(&mut budget, value).is_ok() {
                let size = limit - budget.0;
                let value = value.clone();
                if size > MAX_VALUE_BYTES {
                    wide.push((name, value, size));
                    omitted.push(name);
                } else {
                    fields.insert(name.clone(), value);
                    remaining -= size;
                }
            } else {
                omitted.push(name);
                if hint.is_none() && structured {
                    hint = omitted_array_hint(name, value);
                }
            }
        }
        // At most MAX_FIELDS candidates, each bounded by MAX_VALUES_BYTES.
        for (name, value, size) in wide {
            if size <= remaining {
                fields.insert(name.clone(), value);
                remaining -= size;
            } else if hint.is_none() {
                hint = omitted_array_hint(name, &value);
            }
        }
        omitted.retain(|name| !fields.contains_key(name.as_str()));
        let mut result = json!({"parsed_fields": fields});
        if !missing.is_empty() {
            result["missing_fields"] = json!(missing);
        }
        if !ambiguous.is_empty() {
            result["ambiguous_fields"] = json!(ambiguous);
        }
        if let Some(hint) = hint {
            result["field_hint"] = hint;
        }
        if !omitted.is_empty() {
            result["omitted_fields"] = json!(omitted);
        }
        let statuses: Map<_, _> = self
            .decoders
            .iter()
            .zip(decodes)
            .filter_map(|(boundary, result)| {
                let status = match result.into_inner()? {
                    JsonDecode::Parsed(_) => "decoded",
                    JsonDecode::Invalid => "invalid_json",
                    JsonDecode::Limit => "byte_limit",
                    JsonDecode::Ambiguous => "ambiguous_field",
                    JsonDecode::Native | JsonDecode::Missing => return None,
                };
                Some((boundary.name.clone(), json!(status)))
            })
            .collect();
        if !statuses.is_empty() {
            result["decode_json_status"] = Value::Object(statuses);
        }
        let mut resolved = BTreeMap::new();
        if !indices.is_empty() {
            for field in &self.fields {
                let Some(path) = &field.path else { continue };
                if !field.name.contains('=') || !fields.contains_key(&field.name) {
                    continue;
                }
                let numeric: String = path
                    .iter()
                    .enumerate()
                    .map(|(i, key)| {
                        indices
                            .get(&path[..=i])
                            .map_or_else(|| pointer(key), |index| format!("/{index}"))
                    })
                    .collect();
                if numeric != field.name {
                    resolved.insert(field.name.clone(), numeric);
                }
            }
        }
        Ok((result, resolved))
    }
}

// An opening delimiter suggests a possible boundary. It does not establish
// that the string is valid JSON or authorize projecting its contents.
pub(crate) fn looks_encoded(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        matches!(
            s.bytes().take(64).find(|b| !b.is_ascii_whitespace()),
            Some(b'{' | b'[')
        )
    })
}

fn pointer(key: &str) -> String {
    format!("/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn field_hint(mut root: &Value, path: &[String], depth: usize) -> Option<Value> {
    let mut prefix: String = path[..depth].iter().map(|key| pointer(key)).collect();
    for key in &path[depth..] {
        if let Ok(Some(child)) =
            selected_at(root, std::slice::from_ref(key), 0, &mut BTreeMap::new())
        {
            prefix.push_str(&pointer(key));
            root = child;
            continue;
        }
        if looks_encoded(root)
            && !prefix.is_empty()
            && json!(prefix).to_string().len() <= HINT_PATH_BYTES
        {
            return Some(json!({"possible_json_strings":[prefix]}));
        }
        if let Some(items) = root.as_array() {
            return array_hint(&prefix, items, false);
        }
        return object_hint(root.as_object()?, &prefix);
    }
    None
}

pub(crate) fn object_hint(object: &Map<String, Value>, prefix: &str) -> Option<Value> {
    let mut candidates = object
        .iter()
        .take(32)
        .filter(|(key, _)| key.len() <= MAX_FIELD_BYTES)
        .map(|(key, value)| (looks_encoded(value), format!("{prefix}{}", pointer(key))))
        .collect::<Vec<_>>();
    candidates.sort_by_key(|(encoded, _)| !encoded);
    let mut available = Vec::new();
    let mut strings = Vec::new();
    // Count escapes and separators, leaving space for labels and the E ref.
    let mut remaining = HINT_PATH_BYTES;
    for (encoded, name) in candidates {
        let size = json!(name).to_string().len() + 1;
        if size <= remaining && name.len() <= MAX_FIELD_BYTES {
            remaining -= size;
            if encoded {
                strings.push(name);
            } else {
                available.push(name);
            }
        }
    }
    let shown = available.len() + strings.len();
    (shown > 0).then(|| {
        json!({
            "available_paths":available, "possible_json_strings":strings,
            "omitted_keys":object.len()-shown
        })
    })
}

// A selected JSON string may decode to a large array under a few wrappers.
// Follow only an unambiguous chain, without parsing any additional strings.
fn omitted_array_hint(name: &str, value: &Value) -> Option<Value> {
    let path = if name.starts_with('/') {
        name.to_owned()
    } else {
        pointer(name)
    };
    let (path, items) = wrapped_array(path, value)?;
    array_hint(&path, items, true)
}

fn wrapped_array(mut path: String, mut value: &Value) -> Option<(String, &[Value])> {
    while let Some(object) = value.as_object() {
        if object.len() > 16 || path.len() > MAX_FIELD_BYTES || path.matches('/').count() >= 14 {
            return None;
        }
        let mut children = object.iter().filter(|(_, v)| v.is_object() || v.is_array());
        let (key, child) = children.next()?;
        if children.next().is_some() || key.len() > MAX_FIELD_BYTES {
            return None;
        }
        path.push_str(&pointer(key));
        value = child;
    }
    Some((path, value.as_array()?))
}

fn array_hint(path: &str, items: &[Value], show_examples: bool) -> Option<Value> {
    let template = format!("{path}/<key>=<string>/<field>");
    if template.len() > MAX_FIELD_BYTES || path.matches('/').count() > 14 {
        return None;
    }
    let keys: Vec<_> = items
        .iter()
        .take(8)
        .find_map(Value::as_object)?
        .keys()
        .take(6)
        .filter(|key| key.len() <= 48)
        .collect();
    if keys.is_empty() {
        return None;
    }
    let mut hint = json!({
        "array_path": path, "item_keys": keys, "array_selector_template": template
    });
    let remaining = HINT_PATH_BYTES.checked_sub(hint.to_string().len())?;
    if show_examples {
        // Show a few possible labels only for explicitly requested content.
        // Missing field hints describe the structure without disclosing values.
        let mut remaining = remaining.saturating_sub(r#","string_examples":{}"#.len());
        for key in keys.into_iter().filter(|key| !key.contains('=')) {
            let mut examples = Vec::new();
            for label in items
                .iter()
                .take(32)
                .filter_map(|item| item.get(key)?.as_str())
            {
                if label.len() <= 40
                    && label.starts_with(char::is_alphabetic)
                    && label
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
                    && !examples.contains(&label)
                {
                    examples.push(label);
                    if examples.len() == 6 {
                        break;
                    }
                }
            }
            let cost = json!({key:examples}).to_string().len();
            if !examples.is_empty() && cost <= remaining {
                remaining -= cost;
                hint["string_examples"][key] = json!(examples);
            }
        }
    }
    Some(hint)
}

// Read and report hints may inspect bounded structure in a verified original.
// Never project an unrequested value, alter a check, or run this per search hit.
// A decoder still has to be explicitly selected for the suggested read.
pub(crate) fn encoded_retries(
    record: &Value,
    selected: &Value,
    id: i64,
) -> BTreeMap<String, Value> {
    let mut retries = BTreeMap::new();
    let (Some(missing), Some(fields)) = (selected["missing_fields"].as_array(), record.as_object())
    else {
        return retries;
    };
    if fields.len() > 64 {
        return retries;
    }
    let mut budget = MAX_DECODE_RECORD_BYTES;
    let mut containers = Vec::new();
    for (key, value) in fields.iter().filter(|(_, v)| looks_encoded(v)) {
        if containers.len() >= MAX_DECODE_JSON_PATHS || key.len() > MAX_FIELD_BYTES {
            return retries;
        }
        // Decline to pick a path if we cannot inspect all possible wrappers.
        let JsonDecode::Parsed(value) = decode_json(Some(value), &mut budget) else {
            return retries;
        };
        containers.push((pointer(key), value));
    }
    for name in missing.iter().filter_map(Value::as_str) {
        let suffix = if name.starts_with('/') {
            name.to_owned()
        } else {
            format!("/{name}")
        };
        let Ok(parts) = parse_pointer(&suffix) else {
            continue;
        };
        let anchored = fields.contains_key(&parts[0]);
        let mut candidate = None;
        for (boundary, container) in &containers {
            let path = if anchored {
                if pointer(&parts[0]) != *boundary || parts.len() < 2 {
                    continue;
                }
                suffix.clone()
            } else if parts.len() == 1 && container.get(&parts[0]).is_none() {
                let Some(relative) = named_member(container, &parts[0]) else {
                    continue;
                };
                format!("{boundary}{relative}")
            } else {
                format!("{boundary}{suffix}")
            };
            if path.len() > MAX_FIELD_BYTES {
                continue;
            }
            let Ok(path_parts) = parse_pointer(&path) else {
                continue;
            };
            let Ok(Some(actual)) = selected_at(container, &path_parts, 1, &mut BTreeMap::new())
            else {
                continue;
            };
            if candidate.is_some()
                || actual.is_object()
                || actual.is_array()
                || serde_json::to_writer(&mut JsonBudget(MAX_VALUE_BYTES), actual).is_err()
            {
                candidate = None;
                break;
            }
            candidate =
                Some(json!({"id":format!("E{id}"),"fields":[path],"decode_json":[boundary]}));
        }
        if let Some(args) = candidate
            && args.to_string().len() <= HINT_PATH_BYTES
        {
            retries.insert(name.to_owned(), args);
        }
    }
    retries
}

fn encoded_read_args(record: &Value, selected: &Value, id: i64) -> Option<Value> {
    let mut hints = encoded_retries(record, selected, id).into_values();
    let mut args = hints.next()?;
    for hint in hints {
        if hint["decode_json"] != args["decode_json"]
            || args["fields"].as_array()?.contains(&hint["fields"][0])
        {
            continue;
        }
        let mut batch = args.clone();
        batch["fields"]
            .as_array_mut()?
            .push(hint["fields"][0].clone());
        if batch.to_string().len() <= HINT_PATH_BYTES {
            args = batch;
        }
    }
    Some(args)
}

// A bare label can refer to a two-column array of named values. Follow
// only a single chain of wrappers. Never infer a positional array index.
fn named_member(value: &Value, label: &str) -> Option<String> {
    if label.is_empty() {
        return None;
    }
    let (path, items) = wrapped_array(String::new(), value)?;
    let mut found = None;
    for item in items {
        let pair = item.as_object()?;
        if pair.len() != 2 {
            return None;
        }
        for (key, entry) in pair {
            if entry.as_str() != Some(label) {
                continue;
            }
            if found.is_some() || key.contains('=') || key.len() > MAX_FIELD_BYTES {
                return None;
            }
            let other = pair.keys().find(|name| *name != key)?;
            if other.len() > MAX_FIELD_BYTES {
                return None;
            }
            found = Some(format!(
                "{path}{}{}",
                pointer(&format!("{key}={label}")),
                pointer(other)
            ));
        }
    }
    found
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
    Ambiguous,
    Invalid,
    Limit,
}

fn decode_json(value: Option<&Value>, remaining: &mut usize) -> JsonDecode {
    let text = match value {
        Some(Value::String(text)) => text,
        Some(_) => return JsonDecode::Native,
        None => return JsonDecode::Missing,
    };
    if text.len() > (*remaining).min(MAX_DECODE_STRING_BYTES) {
        return JsonDecode::Limit;
    }
    *remaining -= text.len();
    serde_json::from_str(text).map_or(JsonDecode::Invalid, JsonDecode::Parsed)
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

struct Ambiguous;

// Only explicit projection paths support named array entries. Predicates and
// grouping use standard pointers and cannot represent an ambiguous result.
fn selected_at<'a, 'p>(
    mut value: &'a Value,
    path: &'p [String],
    depth: usize,
    indices: &mut BTreeMap<&'p [String], usize>,
) -> Result<Option<&'a Value>, Ambiguous> {
    for (i, segment) in path.iter().enumerate().skip(depth) {
        let next = if let Value::Array(items) = value
            && let Some((key, label)) = segment.split_once('=')
        {
            let mut matches = items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.get(key).and_then(Value::as_str) == Some(label));
            let first = matches.next();
            if matches.next().is_some() {
                return Err(Ambiguous);
            }
            first.map(|(index, item)| {
                indices.insert(&path[..=i], index);
                item
            })
        } else {
            value_at(value, std::slice::from_ref(segment))
        };
        let Some(child) = next else { return Ok(None) };
        value = child;
    }
    Ok(Some(value))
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
            Ok(fields) => {
                let mut row = selection.project_fields(&fields)?;
                // A miss on a flat key has no parent path to inspect. Reuse
                // the verified record's bounded key sample for reads only.
                if row.get("missing_fields").is_some()
                    && row.get("field_hint").is_none()
                    && crate::runtime::verified_payload(evidence)
                    && let Some(hint) = fields.as_object().and_then(|map| object_hint(map, ""))
                {
                    row["field_hint"] = hint;
                }
                if crate::runtime::verified_payload(evidence)
                    && let Some(args) = encoded_read_args(&fields, &row, evidence.record_id)
                {
                    row["field_hint"]["read_args"] = args;
                }
                row
            }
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

    #[test]
    fn array_labels_follow_unique_exact_string_keys_without_rewriting_objects() -> Result<()> {
        let field = "/attrs/k~1ey=from~0a~1b=c/value";
        let owner = json!({"k/ey":"from~a/b=c","value":"north"});
        let other = json!({"k/ey":"from~a/b=C","value":"south"});
        let projection = selection(&[field, "/attrs/0/value", "/k=label", "/attrs/k=1"], &[])?;
        for (attrs, first) in [
            (json!([owner,other,{"k":1}]), "north"),
            (json!([other,owner,{"k":1}]), "south"),
        ] {
            let row = json!({"attrs":attrs,"k=label":null});
            let result = projection.project_fields(&row)?;
            assert_eq!(
                result["parsed_fields"],
                json!({field:"north","/attrs/0/value":first,"/k=label":null})
            );
            assert_eq!(result["missing_fields"], json!(["/attrs/k=1"]));
            assert!(result.get("ambiguous_fields").is_none());
            assert!(result["field_hint"].get("string_examples").is_none());
            assert!(value_at(&row, &parse_pointer(field)?).is_none());
        }
        Ok(())
    }

    #[test]
    fn physical_paths_include_aliases_on_both_sides_of_a_decode_boundary() -> Result<()> {
        let inner = json!({"rows":[{"@key":"left","#data":"a"},{"@key":"right","#data":"b"}]});
        let row = json!({"in/box":[null,{"name":"one","content":inner.to_string()}]});
        let named = "/in~1box/name=one/content/rows/@key=right/#data";
        let mixed = "/in~1box/name=one/content/rows/1/#data";
        let numeric = "/in~1box/1/content/rows/1/#data";
        let selected = selection(
            &[named, mixed, numeric],
            &["/in~1box/name=one/content", "/in~1box/1/content"],
        )?;
        let (result, paths) = selected.project_with_paths(&row)?;
        assert_eq!(
            result["parsed_fields"],
            json!({named:"b", mixed:"b", numeric:"b"})
        );
        assert_eq!(paths[named], numeric);
        assert_eq!(paths[mixed], numeric);
        assert_eq!(paths.len(), 2);
        Ok(())
    }

    #[test]
    fn duplicate_labels_are_ambiguous_even_when_only_one_item_has_the_child() -> Result<()> {
        let doc = json!([
            {"tag":"origin","inner":r#"{"code":"wrong"}"#},
            {"tag":"recipient","inner":r#"{"code":"right"}"#},
            {"tag":"origin"}
        ]);
        let row = json!({"blob":doc.to_string()});
        let origin = "/blob/tag=origin/inner";
        let nested = "/blob/tag=origin/inner/code";
        let target = "/blob/tag=recipient/inner/code";
        for decoders in [
            &["/blob", "/blob/tag=recipient/inner"][..],
            &["/blob", "/blob/tag=recipient/inner", origin][..],
        ] {
            let projection = selection(&[origin, nested, target], decoders)?;
            let result = Selection::from_spec(&projection.spec()?)?.project_fields(&row)?;
            assert_eq!(result["parsed_fields"], json!({target:"right"}));
            assert_eq!(result["ambiguous_fields"], json!([origin, nested]));
            assert!(result.get("missing_fields").is_none());
            assert!(result.get("omitted_fields").is_none());
            if decoders.contains(&origin) {
                assert_eq!(result["decode_json_status"][origin], "ambiguous_field");
            }
        }
        Ok(())
    }

    #[test]
    fn omitted_decoded_arrays_offer_bounded_examples_for_narrower_reads() -> Result<()> {
        let data: Vec<_> = (0..40)
            .map(|i| json!({"label": format!("item{i}"), "content":"x".repeat(60)}))
            .collect();
        let record = json!({"raw":json!({"data/set":{"rows":data}}).to_string()});
        let result = selection(&["raw"], &["/raw"])?.project_fields(&record)?;
        assert_eq!(result["omitted_fields"], json!(["raw"]));
        let hint = &result["field_hint"];
        assert_eq!(hint["array_path"], "/raw/data~1set/rows");
        assert_eq!(hint["item_keys"], json!(["content", "label"]));
        assert_eq!(hint["string_examples"]["label"][0], "item0");
        assert!(hint["string_examples"].get("content").is_none());
        assert!(hint.to_string().len() <= HINT_PATH_BYTES);
        let field = "/raw/data~1set/rows/label=item0/content";
        let selected = selection(&[field], &["/raw"])?.project_fields(&record)?;
        assert_eq!(selected["parsed_fields"][field], "x".repeat(60));
        Ok(())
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
        let result = Selection::from_spec(&projection.spec()?)?.project_fields(&fields)?;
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
        let plain = selection(&["valid", "/valid/a~1b/0"], &[])?.project_fields(&fields)?;
        assert_eq!(plain["parsed_fields"]["valid"], fields["valid"]);
        assert_eq!(plain["missing_fields"], json!(["/valid/a~1b/0"]));
        assert!(plain.get("decode_json_status").is_none());
        assert!(selection(&["/a/b"], &["/a", "/a"]).is_err());
        assert!(selection(&["/a"], &["/b"]).is_err());
        assert!(selection(&["/a"], &["a"]).is_err());
        Ok(())
    }

    #[test]
    fn missing_descendants_offer_bounded_observed_paths_without_values() -> Result<()> {
        let inner = json!({"a/b~1":"private", "array":" [\"hidden\"]", "nested":"{invalid"});
        let record = json!({"a/b":[{"~inner":inner.to_string()}]});
        let path = "/a~1b/0/~0inner";
        let field = "/a~1b/0/~0inner/absent";
        let raw = selection(&[field], &[])?.project_fields(&record)?;
        assert_eq!(raw["field_hint"], json!({"possible_json_strings":[path]}));
        let decoded = selection(&[field], &[path])?.project_fields(&record)?;
        assert_eq!(decoded["missing_fields"], json!([field]));
        assert_eq!(
            decoded["field_hint"],
            json!({
                "available_paths":["/a~1b/0/~0inner/a~1b~01"],
                "possible_json_strings":["/a~1b/0/~0inner/array", "/a~1b/0/~0inner/nested"],
                "omitted_keys":0
            })
        );
        let many: Map<_, _> = (0..100)
            .map(|i| (format!("{i:03}{}", "\n".repeat(12)), json!("private")))
            .collect();
        let projected =
            selection(&["/value/unknown"], &[])?.project_fields(&json!({"value":many}))?;
        let hint = &projected["field_hint"];
        assert!(hint["omitted_keys"].as_u64().unwrap() >= 68);
        assert!(hint.to_string().len() < 550);
        assert!(!hint.to_string().contains("private"));
        Ok(())
    }

    #[test]
    fn nested_decoders_follow_explicit_paths_without_rewriting_parents() -> Result<()> {
        let child = json!({"a/b":[null,42]});
        let parent = json!({"data":child.to_string()});
        let record = json!({"entry":parent.to_string()});
        let projection = selection(
            &[
                "/entry/data/a~1b/1",
                "entry",
                "/entry/data",
                "/entry/data/a~1b/0",
            ],
            &["/entry/data", "/entry"],
        )?;
        let expected = json!({
            "/entry/data/a~1b/1":42, "entry":parent,
            "/entry/data":child, "/entry/data/a~1b/0":null
        });
        let result = projection.project_fields(&record)?;
        assert_eq!(result["parsed_fields"], expected);
        assert_eq!(
            result["decode_json_status"],
            json!({"/entry":"decoded","/entry/data":"decoded"})
        );
        let native = projection.project_fields(&json!({"entry":parent}))?;
        assert_eq!(native["parsed_fields"], expected);
        assert_eq!(
            native["decode_json_status"],
            json!({"/entry/data":"decoded"})
        );
        let native_child =
            projection.project_fields(&json!({"entry":json!({"data":child}).to_string()}))?;
        assert_eq!(native_child["parsed_fields"]["/entry/data/a~1b/1"], 42);
        assert_eq!(
            native_child["decode_json_status"],
            json!({"/entry":"decoded"})
        );
        for decoder in ["/entry", "/entry/data"] {
            let partial =
                selection(&["/entry/data/a~1b/1"], &[decoder])?.project_fields(&record)?;
            assert_eq!(partial["missing_fields"], json!(["/entry/data/a~1b/1"]));
        }
        Ok(())
    }

    #[test]
    fn nested_decoder_failures_do_not_count_as_missing_fields() -> Result<()> {
        let projection = selection(&["/a/b/value", "/a/c"], &["/a", "/a/b"])?;
        let invalid_parent = projection.project_fields(&json!({"a":"{"}))?;
        assert_eq!(
            invalid_parent["decode_json_status"],
            json!({"/a":"invalid_json"})
        );
        assert!(invalid_parent.get("missing_fields").is_none());
        let invalid_child =
            projection.project_fields(&json!({"a":json!({"b":"{","c":true}).to_string()}))?;
        assert_eq!(
            invalid_child["decode_json_status"],
            json!({"/a":"decoded","/a/b":"invalid_json"})
        );
        assert_eq!(invalid_child["parsed_fields"], json!({"/a/c":true}));
        assert!(invalid_child.get("missing_fields").is_none());
        let missing = projection.project_fields(&json!({"a":"{}"}))?;
        assert_eq!(missing["missing_fields"], json!(["/a/b/value", "/a/c"]));
        Ok(())
    }

    #[test]
    fn nested_decoding_charges_each_boundary_once_to_the_shared_budget() -> Result<()> {
        let payload = json!({"value":true,"padding":"x".repeat(11 * 1024)}).to_string();
        let entry = json!({"data":payload,"another":true}).to_string();
        let record = json!({"entry":entry,"extra":payload});
        let projection = selection(
            &["/entry/another", "/entry/data/value", "/extra/value"],
            &["/entry/data", "/extra", "/entry"],
        )?;
        let result = projection.project_fields(&record)?;
        assert_eq!(
            result["parsed_fields"],
            json!({"/entry/another":true,"/entry/data/value":true})
        );
        assert_eq!(
            result["decode_json_status"],
            json!({
                "/entry":"decoded","/entry/data":"decoded","/extra":"byte_limit"
            })
        );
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
        let decoded = selection(&["items"], &["/items"])?
            .project_fields(&json!({"items":fields["items"].to_string()}))?;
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
        let result = projection.project_fields(&fields)?;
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
        let payload = r#"{"status":503,"tags":[null,true],"detail":"{\"value\":42}","attrs":[{"label":"owner","value":"south"}]}"#;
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
            &[
                "/payload/status",
                "/payload/tags/0",
                "/payload/tags/1",
                "/payload/detail/value",
                "/payload/attrs/label=owner/value",
            ],
            &["/payload", "/payload/detail"],
        )?;
        let expect_result = |row: &Value| {
            assert_eq!(
                row["parsed_fields"],
                json!({"/payload/status":503, "/payload/tags/0":null, "/payload/tags/1":true, "/payload/detail/value":42,
                    "/payload/attrs/label=owner/value":"south"})
            );
            assert_eq!(
                row["decode_json_status"],
                json!({"/payload":"decoded","/payload/detail":"decoded"})
            );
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
        }
        Ok(())
    }
}
