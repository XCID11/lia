use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

// Count each original once, even when the same record occurs in several windows.
pub(super) fn finish(mut result: Value, mut hint: Option<Value>) -> Value {
    let mut seen = BTreeSet::new();
    let rows = result["items"]
        .as_array()
        .map_or(std::slice::from_ref(&result), Vec::as_slice)
        .iter()
        .flat_map(|row| {
            std::iter::once(row).chain(row["neighbors"].as_array().into_iter().flatten())
        })
        .filter(|row| seen.insert(row["record_id"].as_i64()))
        .collect::<Vec<_>>();
    if rows.iter().any(|row| row.get("offset").is_some()) {
        let mut partial = rows.iter().filter(|row| row["next_offset"].is_number());
        if let Some(first) = partial.next() {
            result["continuation_guidance"] = json!(format!(
                "Partial raw text ({}/{} records, including E{}). Use lia_read with ids and fields or send each next_args separately. Leave unseen values unknown.",
                1 + partial.count(),
                rows.len(),
                first["record_id"]
            ));
        } else if rows.iter().any(|row| {
            row["original_record_truncated"] == true || row["payload_available"] == false
        }) {
            result["continuation_guidance"] = json!(
                "Some originals are truncated or unavailable. Check original_status and original_record_truncated. Leave unseen values unknown."
            );
        }
    } else if let Some(summary) = projection_gaps(&rows) {
        // Keep optional guidance with the schema sample so the model result
        // budget can drop them together without losing any returned values.
        hint.get_or_insert_with(|| json!({}))["incomplete"] = summary;
    }
    if let Some(hint) = hint {
        result["field_hint"] = hint;
    }
    result
}

fn projection_gaps(rows: &[&Value]) -> Option<Value> {
    let mut gaps = BTreeMap::new();
    let mut incomplete = 0;
    for row in rows {
        let mut affected = false;
        let mut note = |reason, field| {
            let (count, _) = gaps
                .entry((reason, field))
                .or_insert((0, &row["record_id"]));
            *count += 1;
            affected = true;
        };
        for reason in ["missing_fields", "omitted_fields", "ambiguous_fields"] {
            for field in row[reason].as_array().into_iter().flatten() {
                note(reason, field.as_str());
            }
        }
        if let Some(status) = row["projection_status"].as_str() {
            note(status, None);
        }
        if let Some(statuses) = row["decode_json_status"].as_object() {
            for (path, status) in statuses {
                // Ambiguous decoders already report the affected fields above.
                if let Some(reason @ ("invalid_json" | "byte_limit")) = status.as_str() {
                    note(reason, Some(path.as_str()));
                }
            }
        }
        incomplete += usize::from(affected);
    }
    if gaps.is_empty() {
        return None;
    }
    let mut gaps = gaps.into_iter().collect::<Vec<_>>();
    gaps.sort_by_key(|(_, (count, _))| std::cmp::Reverse(*count));
    let mut examples = Vec::new();
    let mut remaining: usize = 384;
    for ((reason, field), (count, id)) in &gaps {
        let mut example = json!({"reason":reason,"records":count,"example_ref":format!("E{id}")});
        if let Some(field) = field {
            // A heavily escaped key can exceed the entire sample budget.
            let name = json!(field);
            if name.to_string().len() <= 256 {
                example["field"] = name;
            } else {
                example["field_omitted"] = json!(true);
            }
        }
        if let Some(left) = remaining.checked_sub(example.to_string().len() + 1) {
            examples.push(example);
            remaining = left;
        }
    }
    Some(json!({
        "records":incomplete,"total_records":rows.len(),
        "examples":examples,"other_gaps":gaps.len()-examples.len(),
        "guidance":"Leave unresolved values unknown. For available originals, use lia_read with affected ids and exact or narrower fields. Check ambiguous values in raw text by id."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::tool_arguments,
        core_tools::{add_read_refs, read_records},
        ingest::{self, ImportOptions},
        runtime::EvidencePager,
    };
    use anyhow::Result;
    use duckdb::Connection;
    use std::{fs, sync::atomic::AtomicBool};

    #[test]
    fn batch_miss_shows_observed_keys_without_fetching_unselected_values() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("rows.jsonl");
        let record = json!({"code":null,"level":3,"padding":"x".repeat(640),"zone/~":"west"});
        fs::write(&source, format!("{record}\n").repeat(11))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[source], &ImportOptions::default())?;
        let read = |args| -> Result<Value> {
            let mut result = read_records(
                &conn,
                tool_arguments(args)?,
                &mut EvidencePager::default(),
                &AtomicBool::new(false),
            )?;
            add_read_refs(&mut result);
            Ok(result)
        };

        let ids = (1..=11).collect::<Vec<_>>();
        let result = read(json!({"ids":ids,"fields":["level","code","zone"]}))?;
        let hint = &result["field_hint"];
        assert_eq!(hint["incomplete"]["records"], 11);
        assert_eq!(
            hint["incomplete"]["examples"],
            json!([
                {"reason":"missing_fields","records":11,"field":"zone","example_ref":"E1"}
            ])
        );
        let path = hint["available_paths"].as_array().unwrap().last().unwrap();
        assert_eq!(path, "/zone~1~0");
        assert!(!result.to_string().contains("west"));
        assert_eq!(
            result["items"][0]["parsed_fields"],
            json!({"code":null,"level":3})
        );

        let raw = read(json!({"ids":ids}))?;
        assert!(
            raw["continuation_guidance"]
                .as_str()
                .unwrap()
                .contains("11/11")
        );
        assert!(!raw.to_string().contains("west"));
        assert_eq!(
            raw["items"][6]["next_args"],
            json!({"id":"E7","offset":256})
        );
        let corrected = read(json!({"ids":ids,"fields":[path,"code"]}))?;
        assert_eq!(
            corrected["items"][6]["parsed_fields"][path.as_str().unwrap()],
            "west"
        );
        assert!(corrected.get("field_hint").is_none());
        assert!(corrected.get("continuation_guidance").is_none());
        Ok(())
    }

    #[test]
    fn projection_summary_counts_each_affected_original_once_and_bounds_examples() {
        let first = json!({"record_id":2,"ambiguous_fields":["/items/k=a"],
            "omitted_fields":["items"],"decode_json_status":{"/items":"decoded"}});
        let second = json!({"record_id":3,"decode_json_status":{"/data":"invalid_json"}});
        let result = finish(
            json!({"items":[first, second,
            {"record_id":4,"neighbors":[first, second]}]}),
            None,
        );
        let summary = &result["field_hint"]["incomplete"];
        assert_eq!(summary["records"], 2);
        assert_eq!(summary["total_records"], 3);
        assert_eq!(summary["examples"].as_array().unwrap().len(), 3);
        assert_eq!(summary["examples"][0]["records"], 1);

        let names = (0..16)
            .map(|i| format!("{i}{}", "\n".repeat(50)))
            .collect::<Vec<_>>();
        let result = finish(json!({"record_id":1,"missing_fields":names}), None);
        let summary = &result["field_hint"]["incomplete"];
        assert!(summary["other_gaps"].as_u64().unwrap() > 0);
        assert!(summary.to_string().len() <= 640);

        let result = finish(
            json!({"record_id":1,"missing_fields":["\n".repeat(200)]}),
            None,
        );
        assert_eq!(
            result["field_hint"]["incomplete"]["examples"][0]["field_omitted"],
            true
        );
    }

    #[test]
    fn missing_encoded_paths_offer_verified_reads_and_explicit_check_replacements() -> Result<()> {
        use crate::core_tools::{CaseFiles, Context, GroupPager, Reviews, State};
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let source = root.join("messages.jsonl");
        let content =
            json!({"items":[{"label":"origin","v":"ridge"},{"label":"destination","v":"lake"}]});
        let original = json!({"outer/key":content.to_string()});
        fs::write(&source, format!("{original}\n"))?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import(&mut conn, &[source], &Default::default())?;
        let mut core = Context {
            conn: &conn,
            state: &State::open(&root.join("case.sqlite"))?,
            session: "fixture",
            cancelled: &AtomicBool::new(false),
            evidence: &mut EvidencePager::default(),
            groups: &mut GroupPager::default(),
            reviews: &mut Reviews::default(),
            files: &CaseFiles::new(root, None)?,
            case_id: "fixture",
        };
        let full = "/outer~1key/items/label=origin/v";
        let other = "/outer~1key/items/label=destination/v";
        let relative = "items/label=origin/v";
        let miss = core.execute(
            "read",
            &json!({"id":"E1","fields":[relative,"destination",full]}),
        )?;
        assert_eq!(miss["parsed_fields"], json!({}));
        assert_eq!(
            miss["missing_fields"],
            json!([relative, "destination", full])
        );
        assert!(!miss.to_string().contains("ridge") && !miss.to_string().contains("lake"));
        let retry = &miss["field_hint"]["read_args"];
        assert_eq!(
            *retry,
            json!({"id":"E1","fields":[full,other],"decode_json":["/outer~1key"]})
        );
        let read = core.execute("read", retry)?;
        assert_eq!(read["parsed_fields"], json!({full:"ridge",other:"lake"}));

        let path = "review.md";
        core.execute(
            "work_write",
            &json!({"path":path,"content":"Origin ridge [E1]."}),
        )?;
        let review = core.execute(
            "report_review",
            &json!({"path":path,"checks":[
                {"evidence_id":1,"field":relative,"equals":"ridge","role":"actor"}
            ]}),
        )?;
        assert_eq!(review["review_state"], "checks_pending");
        assert!(review["next_args"].get("retry_decode").is_none());
        let failed = &review["failed_checks"][0];
        assert_eq!(failed["reason"], "possible_encoded_field");
        assert_eq!(failed["next_action"]["arguments"]["fields"], json!([full]));
        let repair = &failed["replace_check"];
        assert_eq!(
            repair["checks"][0],
            json!({"check_id":1,"evidence_id":1,
            "field":full,"role":"actor","equals":"ridge"})
        );
        assert_eq!(repair["decode_json"], json!(["/outer~1key"]));
        let fixed = core.execute("report_review", repair)?;
        assert_eq!(fixed["publishable"], true);
        assert_eq!(fixed["review_progress"]["current_check_count"], 1);

        // A missing comparison between two fields in the same record
        // must suggest the failed side, without changing either selector.
        let pair = core.execute(
            "report_review",
            &json!({"path":path,"add_checks":true,"checks":[
                {"evidence_id":1,"field":relative,"equals":{"evidence_id":1,"field":"destination"}}
            ]}),
        )?;
        let failed = &pair["failed_checks"][0];
        assert_eq!(failed["next_action"]["arguments"]["fields"], json!([full]));
        assert_eq!(failed["replace_check"]["checks"][0]["field"], relative);
        Ok(())
    }

    #[test]
    fn uncertain_or_oversized_encoded_paths_never_offer_a_replacement() {
        let valid = json!({"zone":"south"}).to_string();
        let duplicate = json!([{"k":"zone","v":"south"},{"k":"zone","v":"north"}]).to_string();
        let unsupported = json!([{"k":"zone","v":"south","other":"north"}]).to_string();
        for record in [
            json!({"a":valid,"b":valid}),
            json!({"a":duplicate}),
            json!({"a":unsupported}),
            json!({"a":valid,"b":"{oops"}),
            json!({"a":valid,"b":format!("[{}]"," ".repeat(16*1024))}),
            json!({"a":json!({"zone":"long".repeat(256)}).to_string()}),
        ] {
            let retries =
                crate::projection::encoded_retries(&record, &json!({"missing_fields":["zone"]}), 1);
            assert!(retries.is_empty(), "{retries:?}");
        }
    }

    #[test]
    fn complete_projections_are_unchanged() {
        let result = json!({"items":[
            {"record_id":1,"parsed_fields":{"/details/status":null},"decode_json_status":{"/details":"decoded"}},
            {"record_id":2,"parsed_fields":null,"parsed_fields_json":r#"{"large":9007199254740993}"#}
        ]});
        assert_eq!(finish(result.clone(), None), result);
    }
}
