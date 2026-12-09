use anyhow::{Context, Result, bail};
use duckdb::{Connection, params_from_iter, types::Value as SqlValue};
use serde_json::{Value, json};

use crate::{
    query::{CONTENT_UNAVAILABLE, RECORDS_FROM, Search},
    state::State,
};

// Cap the size of the generated statement, including group patterns and search filters.
const MAX_ACTIVE_CLASSIFICATIONS: usize = 512;

pub fn summary(conn: &Connection, state: &State) -> Result<Value> {
    let active = state.classifications()?;
    if active.len() > MAX_ACTIVE_CLASSIFICATIONS {
        return Ok(json!({
            "available": false,
            "active_classifications": active.len(),
            "max_active_classifications": MAX_ACTIVE_CLASSIFICATIONS,
            "reason": "Too many active classifications to evaluate aggregate coverage.",
        }));
    }

    let (records, benign, suspicious, undetermined): (i64, i64, i64, i64) = if active.is_empty() {
        let records = conn.query_row("SELECT count(*) FROM records", [], |row| row.get(0))?;
        (records, 0, 0, 0)
    } else {
        let mut parameters = Vec::new();
        let mut cases = Vec::with_capacity(active.len());
        for rule in active.iter().rev() {
            let search: Search = serde_json::from_value(rule.scope.clone())
                .with_context(|| format!("Read selector for classification {}", rule.id))?;
            let state_code = match rule.status.as_str() {
                "benign" => 1,
                "suspicious" => 2,
                "undetermined" => 3,
                status => bail!("Unknown classification status {status:?}"),
            };
            parameters.push(SqlValue::BigInt(rule.max_batch_id));
            let predicate = search
                .predicate(&mut parameters)
                .with_context(|| format!("Evaluate selector for classification {}", rule.id))?;
            cases.push(format!(
                "WHEN CASE WHEN records.batch_id <= ? THEN ({predicate}) ELSE false END THEN {state_code}"
            ));
        }
        let expression = cases.join("\n");
        let result = conn.query_row(
            &format!(
                "SELECT count(*),
                        count(*) FILTER (WHERE status = 1),
                        count(*) FILTER (WHERE status = 2),
                        count(*) FILTER (WHERE status = 3)
                 FROM (SELECT CASE {expression} ELSE 0 END AS status FROM {RECORDS_FROM})"
            ),
            params_from_iter(parameters),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        );
        match result {
            Ok(counts) => counts,
            Err(error) if error.to_string().contains(CONTENT_UNAVAILABLE) => {
                return Ok(json!({
                    "available": false,
                    "active_classifications": active.len(),
                    "reason": "An active classification requires original content from a missing or changed source.",
                }));
            }
            Err(error) => return Err(error.into()),
        }
    };
    let reviewed = benign + suspicious + undetermined;
    Ok(json!({
        "available": true,
        "active_classifications": active.len(),
        "records": records,
        "reviewed": reviewed,
        "benign": benign,
        "suspicious": suspicious,
        "undetermined": undetermined,
        "unreviewed": records - reviewed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_effective_counts_across_overlapping_rules_and_later_batches() -> Result<()> {
        let logs = Connection::open_in_memory()?;
        logs.execute_batch(
            "CREATE TABLE sources (id BIGINT, path VARCHAR, byte_size BIGINT, compressed BOOLEAN,
                   modified_unix_ns BIGINT, options VARCHAR);
             INSERT INTO sources VALUES (1, '/not-used', 0, false, 0, '{}');
             CREATE TABLE records (id BIGINT, batch_id BIGINT, source_id BIGINT, raw_message VARCHAR,
                   byte_offset BIGINT, byte_length BIGINT);
             INSERT INTO records VALUES
                (1, 1, 1, 'login failed', 0, 12),
                (2, 1, 1, 'login failed for test account', 13, 29),
                (3, 1, 1, 'login accepted', 43, 14),
                (4, 2, 1, NULL, 0, 12);
             CREATE MACRO lia_reference_raw(p, size, compressed, mtime, ofs, len, cap) AS NULL::VARCHAR;",
        )?;
        let workspace = tempfile::tempdir()?;
        let state = State::open(&workspace.path().join("investigation.sqlite"))?;
        assert_eq!(summary(&logs, &state)?["unreviewed"], 4);

        state.record_classification(
            &json!({"source": 1, "text": "login failed"}),
            1,
            2,
            "suspicious",
            "Review failed logins",
            &[1],
            "analyst",
        )?;
        let exception = state.record_classification(
            &json!({"id": 2}),
            1,
            1,
            "benign",
            "Expected failure in a test account",
            &[2],
            "analyst",
        )?;
        state.record_classification(
            &json!({"id": 3}),
            1,
            1,
            "undetermined",
            "Account context needed",
            &[3],
            "analyst",
        )?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["reviewed"], 3);
        assert_eq!(coverage["benign"], 1);
        assert_eq!(coverage["suspicious"], 1);
        assert_eq!(coverage["undetermined"], 1);
        assert_eq!(coverage["unreviewed"], 1);

        state.undo_classification(exception, "reviewer")?;
        let coverage = summary(&logs, &state)?;
        assert_eq!(coverage["reviewed"], 3);
        assert_eq!(coverage["benign"], 0);
        assert_eq!(coverage["suspicious"], 2);
        assert_eq!(coverage["unreviewed"], 1);
        Ok(())
    }
}
