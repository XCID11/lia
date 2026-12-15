//! The draft declares where each answer comes from. Only the renderer supplies
//! observed values. Never reuse a rendered answer or a previous draft as input.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result, ensure};
use duckdb::Connection;
use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};

use super::{RenderedReport, inline_literal, zero_for_selector};
use crate::{
    core_tools, coverage, ingest,
    projection::{EvidenceProjection, MAX_DECODE_JSON_PATHS, Selection},
    query, report, report_review, runtime,
    state::State,
};

pub(super) const MARKER: &str = "lia-answers";

// A quoted tool schema must not become an answer after a fence correction
// or a partial draft edit. Match binding shapes, not specific answer keys.
pub(super) fn reject_exposed_plan(text: &str) -> Result<()> {
    if !text.trim_start().starts_with(['{', '[']) {
        return Ok(());
    }
    let Ok(payload) = serde_json::from_str::<Value>(text) else {
        return Ok(());
    };
    let resembles_binding = |entry: &Value| {
        entry.as_object().is_some_and(|binding| {
            binding.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "key"
                        | "field"
                        | "evidence_id"
                        | "finding_id"
                        | "query_id"
                        | "judgment"
                        | "evidence"
                )
            }) && binding
                .keys()
                .any(|k| matches!(k.as_str(), "evidence_id" | "query_id" | "judgment"))
        })
    };
    let complete = |mut item: Value| {
        let Some(object) = item.as_object_mut() else {
            return false;
        };
        if payload.is_array() && !object.remove("key").is_some_and(|key| key.is_string()) {
            return false;
        }
        serde_json::from_value::<Binding>(item).is_ok()
    };
    let reserved = if let Some(items) = payload.as_array() {
        !items.is_empty() && items.iter().cloned().all(complete)
    } else if let Some(root) = payload.as_object() {
        if root.contains_key("tag")
            && root
                .keys()
                .all(|k| matches!(k.as_str(), "tag" | "fields" | "decode_json"))
        {
            root.get("fields")
                .and_then(Value::as_object)
                .is_some_and(|fields| !fields.is_empty() && fields.values().all(resembles_binding))
        } else if root.contains_key("answer_fields")
            && root.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "answer_fields" | "answer_decode_json" | "path" | "content"
                )
            })
        {
            root.get("answer_fields")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    !items.is_empty()
                        && items
                            .iter()
                            .all(|item| item.get("key").is_some() && resembles_binding(item))
                })
        } else {
            // An ordinary JSON object may itself describe one saved record.
            // Two or more complete bindings can all select the same source type.
            root.len() >= 2 && root.values().cloned().all(complete)
        }
    } else {
        false
    };
    ensure!(
        !reserved,
        "The JSON contains source bindings instead of answers. Use one lia-answers block for an internal plan, or write the requested values directly. Review the corrected draft."
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    tag: String,
    #[serde(deserialize_with = "ordered_fields")]
    fields: Vec<(String, Binding)>,
    #[serde(default)]
    decode_json: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Binding {
    Original {
        evidence_id: i64,
        field: String,
        finding_id: Option<i64>,
    },
    Count {
        query_id: i64,
    },
    Judgment {
        judgment: Value,
        evidence: Vec<i64>,
    },
}

// Preserve the requested key order and fail on duplicates, including escaped
// spellings of the same key. A JSON map would silently keep one binding.
fn ordered_fields<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<(String, Binding)>, D::Error> {
    struct Fields;
    impl<'de> Visitor<'de> for Fields {
        type Value = Vec<(String, Binding)>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object mapping answer keys to evidence or saved counts")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut result = Vec::new();
            let mut names = BTreeSet::new();
            while let Some((key, binding)) = map.next_entry::<String, Binding>()? {
                if result.len() >= report_review::MAX_CHECKS
                    || key.trim().is_empty()
                    || key.len() > 128
                    || !names.insert(key.clone())
                {
                    return Err(M::Error::custom(
                        "Use 1–8 unique nonempty answer keys up to 128 bytes each",
                    ));
                }
                result.push((key, binding));
            }
            Ok(result)
        }
    }
    deserializer.deserialize_map(Fields)
}

pub(crate) struct Answers {
    pub(crate) audit: Value,
    records: BTreeSet<i64>,
    citations: Vec<String>,
}

impl Answers {
    // Markdown link definitions elsewhere can hide otherwise valid references.
    pub(super) fn validate(&self, report: &RenderedReport<'_>) -> Result<()> {
        let markdown = report.markdown.as_ref();
        let visible = report::Citations::scan(markdown);
        let labels = visible
            .review_occurrences(markdown)
            .filter(|(_, location)| {
                report.inserts.iter().any(|insert| {
                    insert.rendered.contains(&location.byte_start)
                        && report.draft[insert.draft.clone()].starts_with("```lia-answers")
                })
            })
            .map(|(label, _)| label);
        ensure!(
            labels.eq(self.citations.iter().cloned()),
            "Remove Markdown that hides or changes assembled citations"
        );
        let matching = Parser::new(markdown)
            .filter(|event| matches!(event, Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(name))) if self.audit["tag"] == name.trim()))
            .count();
        ensure!(
            matching == 1,
            "Use one lia-answers block and omit any duplicate output fence"
        );
        Ok(())
    }

    pub(crate) fn validate_publication(&self, unchanged: &BTreeSet<i64>) -> Result<()> {
        ensure!(
            self.records.is_subset(unchanged),
            "Assembled evidence changed or is no longer verified. Review the current originals again."
        );
        Ok(())
    }
}

impl Plan {
    fn parse(source: &str) -> Result<Self> {
        let text = source
            .strip_prefix("```lia-answers")
            .and_then(|s| s.trim_start_matches([' ', '\t', '\r']).strip_prefix('\n'))
            .and_then(|s| s.rsplit_once('\n'))
            .filter(|(_, end)| end.trim() == "```")
            .map(|(text, _)| text)
            .context("Use a complete ```lia-answers block ending with ``` on its own line")?;
        let plan: Plan = serde_json::from_str(text).context("Invalid lia-answers JSON. Use tag and fields with evidence_id + field, query_id, or judgment + evidence")?;
        ensure!(
            (1..=64).contains(&plan.tag.len())
                && plan
                    .tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b))
                && plan.tag != MARKER,
            "Use a simple output fence tag of 1–64 characters"
        );
        ensure!(
            plan.fields
                .iter()
                .any(|(_, binding)| !matches!(binding, Binding::Judgment { .. })),
            "lia-answers needs at least one original field or complete saved count"
        );
        Ok(plan)
    }

    fn originals(&self, conn: &Connection, cancelled: &AtomicBool) -> Result<BTreeMap<i64, Value>> {
        let mut records = BTreeMap::<i64, BTreeSet<String>>::new();
        for (_, binding) in &self.fields {
            match binding {
                Binding::Original {
                    evidence_id, field, ..
                } => {
                    records
                        .entry(*evidence_id)
                        .or_default()
                        .insert(field.clone());
                }
                Binding::Judgment { evidence, .. } => {
                    ensure!(
                        (1..=ingest::MAX_EVIDENCE_IDS).contains(&evidence.len())
                            && evidence.iter().collect::<BTreeSet<_>>().len() == evidence.len(),
                        "A judgment requires 1–16 distinct cited originals"
                    );
                    for id in evidence {
                        records.entry(*id).or_default();
                    }
                }
                Binding::Count { .. } => {}
            }
        }
        ensure!(
            records.len() <= ingest::MAX_EVIDENCE_IDS && records.keys().all(|id| *id > 0),
            "Use at most 16 distinct positive evidence IDs in lia-answers"
        );
        ensure!(
            self.decode_json.len() <= MAX_DECODE_JSON_PATHS
                && self.decode_json.iter().all(|path| records
                    .values()
                    .flatten()
                    .any(|field| report_review::decoder_applies(field, path))),
            "Use up to four decode_json paths, each selecting a field or its ancestor"
        );
        let mut values = BTreeMap::new();
        let mut projector = EvidenceProjection::default();
        let ids = records.keys().copied().collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(values);
        }
        for record in ingest::read_citation_review(conn, &ids, cancelled)? {
            let id = record.record_id;
            ensure!(
                report_review::evidence_audit(&record).is_verified(),
                "Answer E{id} requires a verified original. Read the record and check the source."
            );
            let names = records.remove(&id).context("Unexpected evidence ID")?;
            let selected = if names.is_empty() {
                Value::Null
            } else {
                // Only project the fields and decoding boundaries requested for
                // this record. Other records can have an unrelated schema.
                let decoders = self
                    .decode_json
                    .iter()
                    .filter(|path| {
                        names
                            .iter()
                            .any(|field| report_review::decoder_applies(field, path))
                    })
                    .cloned()
                    .collect();
                let selection = Selection::with_decode_json(names.into_iter().collect(), decoders)?;
                let fields = projector.fields(conn, &record)?.map_err(|reason| {
                    anyhow::anyhow!("Cannot read assembled fields on E{id} ({reason})")
                })?;
                let native_json: bool = conn.query_row(
                    "SELECT format IN ('json', 'jsonl') FROM sources WHERE id = ?",
                    [record.source_id],
                    |row| row.get(0),
                )?;
                if native_json {
                    unique_json(
                        record
                            .raw_message
                            .strip_prefix('\u{feff}')
                            .unwrap_or(&record.raw_message),
                        id,
                    )?;
                }
                let (mut projected, resolved) = selection.project_with_paths(&fields)?;
                check_decoded_json(id, &fields, &projected, &resolved)?;
                projected["parsed_fields"].take()
            };
            values.insert(id, selected);
        }
        ensure!(
            values.len() == ids.len(),
            "Missing answer evidence. Check the selected original IDs."
        );
        Ok(values)
    }
}

// serde_json::Value keeps the last occurrence. Check each original object
// before accepting a projection, including objects nested in arrays. The
// input is bounded by citation review (128 KiB) or the smaller projection
// decode budget. serde_json's default recursion limit remains enabled.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Checked;
        impl<'de> Visitor<'de> for Checked {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON with unique object keys")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(M::Error::custom("duplicate JSON object key"));
                    }
                    object.insert(key, map.next_value::<UniqueJson>()?.0);
                }
                Ok(UniqueJson(Value::Object(object)))
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<UniqueJson>()? {
                    items.push(item.0);
                }
                Ok(UniqueJson(Value::Array(items)))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
        }
        deserializer.deserialize_any(Checked)
    }
}

fn unique_json(text: &str, id: i64) -> Result<Value> {
    serde_json::from_str::<UniqueJson>(text)
        .map(|v| v.0)
        .map_err(|e| {
            anyhow::anyhow!(
                "Cannot assemble an unambiguous field from E{id} ({e}). Inspect the original."
            )
        })
}

// Revisit only the strings actually decoded by Selection, once per boundary,
// from outermost to innermost. Use its resolved numeric array paths so a
// named member is authenticated at the exact same location as the projection.
fn check_decoded_json(
    id: i64,
    fields: &Value,
    projected: &Value,
    resolved: &BTreeMap<String, String>,
) -> Result<()> {
    let Some(status) = projected["decode_json_status"].as_object() else {
        return Ok(());
    };
    let mut paths: Vec<_> = status
        .iter()
        .filter(|(_, status)| *status == "decoded")
        .map(|(path, _)| path.as_str())
        .collect();
    paths.sort_unstable_by_key(|path| path.len());
    let mut checked: Vec<(&str, Value)> = Vec::new();
    for path in paths {
        let field = projected["parsed_fields"]
            .as_object()
            .and_then(|values| {
                values
                    .keys()
                    .find(|key| report_review::decoder_applies(key, path))
            })
            .with_context(|| {
                format!("Cannot verify a decoded answer field on E{id}. Inspect the selected path.")
            })?;
        let physical = resolved.get(field).map_or_else(
            || report_review::field_pointer(field),
            |s| s.as_str().into(),
        );
        let segments = crate::reference::parse_pointer(&physical)?;
        let depth = path.matches('/').count();
        let (parent, start) = checked
            .iter()
            .rev()
            .find(|(ancestor, _)| report_review::decoder_applies(path, ancestor))
            .map_or((fields, 0), |(ancestor, value)| {
                (value, ancestor.matches('/').count())
            });
        let text = segments
            .get(start..depth)
            .and_then(|suffix| crate::projection::value_at(parent, suffix))
            .and_then(Value::as_str)
            .with_context(|| format!("Cannot verify the decoded JSON boundary on E{id}"))?;
        checked.push((path, unique_json(text, id)?));
    }
    Ok(())
}

// Replay the exact saved selector, including classification and bucket filters.
// Re-authenticate each original once per render, even when the index can serve
// the count without consulting file contents.
fn count(
    conn: &Connection,
    state: &State,
    id: i64,
    verified_sources: &mut BTreeSet<i64>,
    cancelled: &AtomicBool,
) -> Result<(Value, Value)> {
    let saved = report::saved_query_evidence(state, id)?;
    let selector = &saved["selector"];
    let value = &saved["measurement"]["records"];
    ensure!(
        id > 0
            && saved["kind"] == "count"
            && saved["complete"] == true
            && saved["measurement"]["complete"] == true
            && saved["measurement"]["patterns"].is_null()
            && value.is_u64()
            && saved["result_count"] == *value
            && (*value != 0 || zero_for_selector(&saved)),
        "Q{id} must be a complete saved lia_count without patterns. Check field coverage for zero matches."
    );
    let (mut search, _, patterns) = core_tools::count_args(selector.clone())?;
    ensure!(
        patterns.is_none()
            && saved["revision"]
                == core_tools::aggregate_revision(conn, state, search.classification.is_some())?,
        "Q{id} has a stale index or unsuitable selector. Save a fresh lia_count."
    );
    let _filter = coverage::prepare_filter(conn, state, &mut search)?;
    let current =
        runtime::with_inventory_coverage(conn, &search, query::count_records(conn, &search)?)?;
    ensure!(
        current["complete"] == true
            && current["records"] == *value
            && current["source_scope"] == saved["source_scope"],
        "Q{id} no longer matches the complete indexed scope. Check coverage and run lia_count again."
    );
    let mut sources = conn.prepare(&format!(
        "SELECT id, path, byte_size, sha256 FROM sources WHERE {}
          AND (? IS NULL OR id = ?)
          AND (? IS NULL OR id = (SELECT source_id FROM records WHERE id = ?))",
        query::CURRENT_SOURCE
    ))?;
    let mut rows = sources.query([search.source, search.source, search.id, search.id])?;
    let mut found = 0;
    while let Some(row) = rows.next()? {
        found += 1;
        let source_id: i64 = row.get(0)?;
        if verified_sources.insert(source_id) {
            ingest::verify_reference_source(
                Path::new(&row.get::<_, String>(1)?),
                row.get(2)?,
                &row.get::<_, String>(3)?,
                cancelled,
            )
            .with_context(|| format!("Q{id} requires unchanged indexed originals"))?;
        }
    }
    ensure!(
        found > 0 && current["source_scope"]["sources"] == found,
        "Q{id} requires active original sources in the selected scope"
    );
    Ok((value.clone(), selector.clone()))
}

pub(super) fn render(
    conn: &Connection,
    state: &State,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<(String, Answers)> {
    let plan = Plan::parse(source)?;
    let originals = plan.originals(conn, cancelled)?;
    let mut verified_sources = BTreeSet::new();
    let mut citations = Vec::new();
    let mut lines = Vec::new();
    let mut members = Vec::new();
    let mut audit = Vec::new();
    for (key, binding) in &plan.fields {
        let (value, origin, mut entry, refs) = match binding {
            Binding::Original {
                evidence_id: id,
                field,
                finding_id,
            } => {
                let value = originals[id].get(field).with_context(||
                    format!("E{id} has no unique readable value for {field:?}. Check lia_read and decode_json."))?;
                let mut refs = vec![format!("E{id}")];
                let mut entry =
                    json!({"origin":"verified_original","evidence_id":id,"field":field});
                if let Some(f) = finding_id {
                    let page = state.finding_page_by_id(*f)?;
                    let finding = &page["items"][0];
                    ensure!(
                        matches!(
                            finding["review_status"].as_str(),
                            Some("reviewed" | "unreviewed")
                        ) && finding["evidence"]
                            .as_array()
                            .is_some_and(|ids| ids.contains(&json!(id))),
                        "F{f} must be a current, non-dismissed Finding linking E{id}"
                    );
                    refs.push(format!("F{f}"));
                    entry["finding_id"] = json!(f);
                }
                (
                    value.clone(),
                    format!("from {}", inline_literal(&json!(field).to_string())),
                    entry,
                    refs,
                )
            }
            Binding::Count { query_id: id } => {
                let (value, selector) = count(conn, state, *id, &mut verified_sources, cancelled)?;
                (
                    value,
                    format!(
                        "matching records for {}",
                        inline_literal(&selector.to_string())
                    ),
                    json!({"origin":"saved_count","query_id":id}),
                    vec![format!("Q{id}")],
                )
            }
            Binding::Judgment { judgment, evidence } => (
                judgment.clone(),
                "investigator judgment".to_owned(),
                json!({"origin":"investigator_judgment","evidence":evidence}),
                evidence.iter().map(|id| format!("E{id}")).collect(),
            ),
        };
        ensure!(
            !value.is_array()
                && !value.is_object()
                && !query::has_unsafe_json_integer(&value)
                && serde_json::to_vec(&value)?.len() <= 256,
            "Assemble only JSON scalars of at most 256 bytes with safe integers"
        );
        entry["key"] = json!(key);
        entry["value"] = value.clone();
        audit.push(entry);
        let member = format!("{}: {}", json!(key), value);
        let links = refs
            .iter()
            .map(|label| format!("[{label}]"))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!("- {} — {origin} {links}", inline_literal(&member)));
        members.push(member);
        citations.extend(refs);
    }
    let text = format!(
        "{}\n\n```{}\n{{{}}}\n```",
        lines.join("\n"),
        plan.tag,
        members.join(", ")
    );
    let audit = json!({"tag":plan.tag,"fields":audit,"decode_json":plan.decode_json,
        "interpretations_verified":false});
    Ok((
        text,
        Answers {
            audit,
            records: originals.into_keys().collect(),
            citations,
        },
    ))
}

#[cfg(test)]
#[path = "report_assembly_tests.rs"]
mod tests;
