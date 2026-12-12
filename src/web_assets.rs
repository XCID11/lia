//! Read-only evidence sample. Each edge means only that two identifiers occur in
//! the same verified record. Never infer ownership, resolution or traffic direction.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{LazyLock, atomic::AtomicBool},
};

use anyhow::Result;
use duckdb::{Connection, params_from_iter};
use regex::Regex;
use serde_json::{Value, json};

use crate::{
    ingest, projection::EvidenceProjection, query::CURRENT_SOURCE, runtime::verified_payload,
};

const LIMIT: usize = ingest::MAX_EVIDENCE_IDS;
const CANDIDATES_PER_GROUP: usize = LIMIT * 8;
const PER_RECORD: usize = 6;
// A verification hashes each original and may decompress through the final span.
const VERIFY_BUDGET: i64 = 256 * 1024 * 1024;

pub(crate) fn sample(conn: &Connection, graph: &Value, cancelled: &AtomicBool) -> Result<Value> {
    let tx = conn.unchecked_transaction()?;
    // Batches append consecutive IDs. Start at the last eligible batch so a
    // recent archive or large file cannot obscure every earlier record.
    let (total, last_id): (i64, i64) = tx.query_row(
        &format!(
            "WITH eligible AS (
            SELECT coalesce(sum(records), 0)::BIGINT AS active_count,
                   max(batch_id) FILTER (WHERE records > 0 AND byte_size <= ?) AS last_batch
            FROM sources WHERE {CURRENT_SOURCE}
        )
        SELECT active_count, (SELECT coalesce(sum(records), 0)::BIGINT
            FROM import_batches WHERE id <= last_batch) FROM eligible"
        ),
        [VERIFY_BUDGET],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let cited = ["findings", "entities", "relations"]
        .into_iter()
        .flat_map(|key| graph[key].as_array().into_iter().flatten())
        .flat_map(|item| item["evidence"].as_array().into_iter().flatten())
        .filter_map(Value::as_i64);
    let recent = (1..=last_id).rev().take(CANDIDATES_PER_GROUP);
    let mut seen = BTreeSet::new();
    let ids: Vec<_> = cited
        .take(CANDIDATES_PER_GROUP)
        .chain(recent)
        .filter(|&id| seen.insert(id))
        .collect();
    let mut nodes = BTreeMap::<String, Vec<i64>>::new();
    let mut links = BTreeMap::<(String, String), Vec<i64>>::new();
    let mut examined = 0;
    let mut clipped = false;
    let (selected, attempted) = within_budget(&tx, &ids)?;
    if !selected.is_empty() {
        let mut projection = EvidenceProjection::default();
        for record in ingest::read_original_sample(&tx, &selected, cancelled)? {
            if !verified_payload(&record) || record.truncated {
                continue;
            }
            examined += 1;
            let mut assets = BTreeSet::new();
            network_identifiers(&record.raw_message, &mut assets);
            if assets.len() <= PER_RECORD
                && let Ok(fields) = projection.fields(&tx, &record)?
            {
                named_identifiers(&fields, &mut assets);
            }
            clipped |= assets.len() > PER_RECORD;
            let assets: Vec<_> = assets.into_iter().take(PER_RECORD).collect();
            for (i, from) in assets.iter().enumerate() {
                nodes
                    .entry(from.clone())
                    .or_default()
                    .push(record.record_id);
                for to in &assets[i + 1..] {
                    links
                        .entry((from.clone(), to.clone()))
                        .or_default()
                        .push(record.record_id);
                }
            }
        }
    }
    tx.commit()?;
    let nodes: Vec<_> = nodes
        .into_iter()
        .map(|(id, evidence)| {
            let (kind, label) = id.split_once(':').expect("typed asset");
            json!({"id":id,"kind":kind,"label":label,"evidence":evidence})
        })
        .collect();
    let links: Vec<_> = links.into_iter().map(|((from, to), evidence)| {
        json!({"from":from,"to":to,"kind":"co_occurrence","evidence":evidence})
    }).collect();
    Ok(json!({
        "nodes":nodes, "links":links, "examined":examined, "skipped":attempted-examined,
        "partial":clipped || total > examined as i64 || attempted > examined,
        "scope":format!("Up to {LIMIT} active records, cited first then recently indexed. Large files or records may be skipped."),
        "limit":LIMIT
    }))
}

fn within_budget(conn: &Connection, ids: &[i64]) -> Result<(Vec<i64>, usize)> {
    if ids.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT r.id, sources.id, sources.byte_size,
                CASE WHEN sources.compressed THEN r.byte_offset + r.byte_length ELSE 0 END
         FROM records r JOIN sources ON sources.id = r.source_id
         WHERE {CURRENT_SOURCE} AND NOT r.truncated AND r.byte_length <= {} AND r.id IN ({})",
        ingest::MAX_CITATION_REVIEW_RECORD_BYTES,
        vec!["?"; ids.len()].join(",")
    ))?;
    let info = stmt
        .query_map(params_from_iter(ids), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                (
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ),
            ))
        })?
        .collect::<duckdb::Result<BTreeMap<_, _>>>()?;
    let mut reserved = BTreeMap::new();
    let mut remaining = VERIFY_BUDGET;
    let mut selected = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let Some(&(source, size, decoded)) = info.get(id) else {
            continue;
        };
        let cost = size.saturating_add(decoded);
        let used = reserved.entry(source).or_insert(0);
        let additional = (cost - *used).max(0);
        if additional <= remaining {
            remaining -= additional;
            *used += additional;
            selected.push(*id);
            if selected.len() == LIMIT {
                return Ok((selected, index + 1));
            }
        }
    }
    Ok((selected, ids.len()))
}

fn dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn dns_name(name: &str) -> bool {
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    name.len() <= 253
        && name.split('.').all(dns_label)
        && (suffix.bytes().all(|c| c.is_ascii_alphabetic()) || suffix.starts_with("xn--"))
}

// Only free text needs a conservative filename heuristic. Typed fields and
// explicit URL authorities can use any syntactically valid private suffix.
fn likely_domain_in_prose(name: &str) -> bool {
    const COMMON: &[&str] = &[
        "com", "org", "net", "edu", "gov", "info", "biz", "io", "dev", "app", "cloud", "local",
        "internal", "arpa", "test", "example", "invalid",
    ];
    const EXTENSIONS: &[&str] = &[
        "js", "ts", "py", "sh", "rb", "go", "rs", "gz", "cs", "so", "db", "md",
    ];
    name.rsplit_once('.').is_some_and(|(_, suffix)| {
        COMMON.contains(&suffix) || (suffix.len() == 2 && !EXTENSIONS.contains(&suffix))
    })
}

fn network_identifiers(raw: &str, assets: &mut BTreeSet<String>) {
    static TOKENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w.:-]+").unwrap());
    for token in TOKENS.find_iter(raw) {
        let text = token.as_str().trim_end_matches('.');
        if text.len() > 260
            || !(text.contains('.') || text.contains("::") || text.matches(':').count() >= 2)
        {
            continue;
        }
        let prefix = &raw[..token.start()];
        let authority = prefix.ends_with("://") || prefix.ends_with('@');
        if !authority && prefix.ends_with(['/', '\\']) {
            continue;
        }
        let host = text
            .rsplit_once(':')
            .filter(|(name, port)| !name.contains(':') && port.parse::<u16>().is_ok())
            .map_or(text, |(name, _)| name);
        if let Ok(ip) = host.parse::<IpAddr>() {
            assets.insert(format!("ip:{ip}"));
        } else {
            let host = host.to_ascii_lowercase();
            if dns_name(&host) && (authority || likely_domain_in_prose(&host)) {
                assets.insert(format!("domain:{host}"));
            }
        }
        if assets.len() > PER_RECORD {
            break;
        }
    }
}

fn named_identifiers(fields: &Value, assets: &mut BTreeSet<String>) {
    match fields {
        Value::Object(map) => {
            for (key, value) in map {
                if assets.len() > PER_RECORD {
                    break;
                }
                let Some(text) = value.as_str() else {
                    named_identifiers(value, assets);
                    continue;
                };
                if text.is_empty()
                    || text.len() > 253
                    || !text.bytes().any(|c| c.is_ascii_alphabetic())
                    || matches!(
                        text.to_ascii_lowercase().as_str(),
                        "none" | "null" | "unknown" | "undefined"
                    )
                {
                    continue;
                }
                let role = key.to_ascii_lowercase().replace(['_', '-', '.'], "");
                let host = matches!(
                    role.as_str(),
                    "host"
                        | "hostname"
                        | "computer"
                        | "computername"
                        | "workstation"
                        | "workstationname"
                );
                match role.as_str() {
                    key if host
                        || matches!(
                            key,
                            "domain" | "domainname" | "fqdn" | "dnsname" | "qname"
                        ) =>
                    {
                        let name = text.trim_end_matches('.').to_ascii_lowercase();
                        if dns_name(&name) {
                            assets.insert(format!("domain:{name}"));
                        } else if host && dns_label(&name) {
                            assets.insert(format!("host:{name}"));
                        }
                    }
                    "user" | "username" | "account" | "accountname" | "targetusername"
                    | "subjectusername"
                        if text.len() <= 96
                            && text
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b".-_@\\$".contains(&c)) =>
                    {
                        assets.insert(format!("account:{text}"));
                    }
                    _ => {}
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                named_identifiers(value, assets);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        runtime::{self, Workspace},
        state::State,
    };
    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    #[test]
    fn network_literals_are_distinct_from_ports_versions_and_filenames() {
        let mut ids = BTreeSet::new();
        network_identifiers(
            "192.0.2.1:8080 https://API.EXAMPLE:8443/path [2001:db8::2]:22 api.example. alpha.exe foo.txt report.csv my.dll 1.2.3 v1.2.3.4 /tmp/file.com \\example.org 999.0.0.0 bad..test",
            &mut ids,
        );
        assert_eq!(
            ids,
            BTreeSet::from([
                "ip:192.0.2.1".to_owned(),
                "ip:2001:db8::2".to_owned(),
                "domain:api.example".to_owned()
            ])
        );
        let mut names = BTreeSet::new();
        named_identifiers(
            &json!({"host.name":"Box.Experiment","domain":"Mail.XN--P1AI"}),
            &mut names,
        );
        assert_eq!(
            names,
            BTreeSet::from([
                "domain:box.experiment".to_owned(),
                "domain:mail.xn--p1ai".to_owned()
            ])
        );
    }

    #[test]
    fn live_and_offline_readers_use_only_verified_same_record_pairs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let original = root.path().join("requests.jsonl");
        let data = concat!(
            "{\"address\":\"192.0.2.1\",\"host\":\"API.EXAMPLE\",\"user_name\":\"Ada\"}\n",
            "{\"address\":\"192.0.2.1\",\"host\":\"api.example\"}\n",
            "{\"address\":\"2001:db8::1\",\"nested\":{\"hostname\":\"Cache\"}}\n"
        );
        fs::write(&original, data)?;
        let case = Workspace::acquire(&root.path().join("case"), true)?.unwrap();
        let mut conn = case.connect(false, "256MB", 1)?;
        let state = State::open(&case.state_path())?;
        let reader = |conn: &Connection| -> Result<_> {
            Ok(runtime::web_reader(
                conn.try_clone()?,
                conn.try_clone()?,
                Arc::new(Mutex::default()),
                case.state_path(),
                Arc::new(AtomicBool::new(false)),
                None,
            ))
        };
        let live = reader(&conn)?;
        let assets = || live("assets", &Default::default());
        assert_eq!(assets()?["nodes"], json!([]));
        ingest::import(
            &mut conn,
            std::slice::from_ref(&original),
            &Default::default(),
        )?;
        let graph = assets()?;
        assert_eq!(graph["partial"], false);
        assert_eq!(graph["examined"], 3);
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 5);
        let links = graph["links"].as_array().unwrap();
        assert_eq!(links.len(), 4);
        assert!(links.contains(&json!({"kind":"co_occurrence","from":"domain:api.example","to":"ip:192.0.2.1","evidence":[2,1]})));
        assert!(links.contains(&json!({"kind":"co_occurrence","from":"host:cache","to":"ip:2001:db8::1","evidence":[3]})));
        assert_eq!(state.dashboard_graph()?["entities"], json!([]));
        drop(live);
        // Even if a record has cached text, verification must still succeed.
        conn.execute(
            "UPDATE records SET raw_message='192.0.2.9 stale.example' WHERE id = 1",
            [],
        )?;
        drop(conn);
        let offline = reader(&case.connect(true, "256MB", 1)?)?;
        assert_eq!(offline("assets", &Default::default())?, graph);
        fs::write(&original, data.replace("Ada", "Eve"))?;
        let changed = offline("assets", &Default::default())?;
        assert_eq!(changed["nodes"], json!([]));
        assert_eq!(changed["links"], json!([]));
        assert_eq!(changed["skipped"], 3);
        assert_eq!(changed["partial"], true);
        fs::remove_file(&original)?;
        assert_eq!(offline("assets", &Default::default())?, changed);
        Ok(())
    }

    #[test]
    fn bounded_selection_prioritizes_citations_and_caps_fanout() -> Result<()> {
        let root = tempfile::tempdir()?;
        let original = root.path().join("input.log");
        let case = Workspace::acquire(&root.path().join("case"), true)?.unwrap();
        let mut conn = case.connect(false, "256MB", 1)?;
        let state = State::open(&case.state_path())?;
        fs::write(
            &original,
            format!("192.0.2.1 target.test\n{}", "nothing here\n".repeat(LIMIT)),
        )?;
        ingest::import(&mut conn, &[original], &Default::default())?;
        let view = || sample(&conn, &state.dashboard_graph()?, &AtomicBool::new(false));
        let initial = view()?;
        assert_eq!(initial["examined"], LIMIT);
        assert_eq!(initial["partial"], true);
        assert_eq!(initial["links"], json!([]));
        state.record_finding("fact", "Observed pair", "", &[1])?;
        assert_eq!(view()?["links"][0]["evidence"], json!([1]));
        let mut many = BTreeSet::new();
        network_identifiers(
            &(1..100)
                .map(|n| format!("192.0.2.{n} "))
                .collect::<String>(),
            &mut many,
        );
        assert_eq!(many.len(), PER_RECORD + 1);
        conn.execute("UPDATE sources SET byte_size=?", [VERIFY_BUDGET + 1])?;
        assert_eq!(view()?["examined"], 0);
        assert_eq!(view()?["partial"], true);
        Ok(())
    }

    #[test]
    fn bounds_apply_after_excluding_archived_and_oversized_candidates() -> Result<()> {
        let root = tempfile::tempdir()?;
        let case = Workspace::acquire(&root.path().join("case"), true)?.unwrap();
        let mut conn = case.connect(false, "256MB", 1)?;
        for (name, text) in [
            ("active.log", "192.0.2.1 target.test\n".to_owned()),
            (
                "old.log",
                "192.0.2.2 archived.test\n".repeat(CANDIDATES_PER_GROUP + 1),
            ),
            (
                "large.log",
                "192.0.2.3 large.test\n".repeat(CANDIDATES_PER_GROUP + 1),
            ),
        ] {
            let path = root.path().join(name);
            fs::write(&path, text)?;
            ingest::import(&mut conn, &[path], &Default::default())?;
        }
        // A stale active flag must not override an explicit archive.
        conn.execute("UPDATE sources SET archived=true WHERE id=2", [])?;
        conn.execute(
            "UPDATE sources SET byte_size=? WHERE id=3",
            [VERIFY_BUDGET + 1],
        )?;
        let cited: Vec<_> = (2..2 + LIMIT).collect();
        let graph = json!({"findings":[{"evidence":cited}]});
        let data = sample(&conn, &graph, &AtomicBool::new(false))?;
        assert_eq!(data["examined"], 1);
        assert_eq!(data["skipped"], LIMIT);
        assert_eq!(data["partial"], true);
        assert_eq!(data["links"][0]["evidence"], json!([1]));
        Ok(())
    }
}
