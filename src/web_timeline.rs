use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Datelike, Months, TimeDelta, Utc};
use duckdb::{Connection, params, params_from_iter};
use serde_json::{Value, json};

use crate::{
    coverage::{self, StatusRange},
    inventory,
    query::{self, GroupMode, RECORDS_FROM, RecordStatus, Search, TimeInterval},
    state::State,
};

const MAX_BUCKETS: usize = 200;
const MAX_JS_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum HistogramInterval {
    #[default]
    Auto,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

impl std::str::FromStr for HistogramInterval {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        match input {
            "auto" => Ok(Self::Auto),
            "minute" => Ok(Self::Minute),
            "hour" => Ok(Self::Hour),
            "day" => Ok(Self::Day),
            "week" => Ok(Self::Week),
            "month" => Ok(Self::Month),
            "year" => Ok(Self::Year),
            _ => anyhow::bail!(
                "Timeline interval must be auto, minute, hour, day, week, month or year"
            ),
        }
    }
}

impl HistogramInterval {
    const ORDERED: [Self; 6] = [
        Self::Minute,
        Self::Hour,
        Self::Day,
        Self::Week,
        Self::Month,
        Self::Year,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Year => "year",
        }
    }

    fn ordinal(self, timestamp: DateTime<Utc>) -> i64 {
        match self {
            Self::Minute => timestamp.timestamp().div_euclid(60),
            Self::Hour => timestamp.timestamp().div_euclid(3600),
            Self::Day => timestamp.timestamp().div_euclid(86_400),
            // DuckDB aligns week buckets to Monday.
            Self::Week => (timestamp.timestamp().div_euclid(86_400) + 3).div_euclid(7),
            Self::Month => i64::from(timestamp.year()) * 12 + i64::from(timestamp.month0()),
            Self::Year => i64::from(timestamp.year()),
            Self::Auto => unreachable!("auto has no bucket ordinal"),
        }
    }

    fn choose(self, bounds: Option<(DateTime<Utc>, DateTime<Utc>)>) -> (Self, i64) {
        let Some((first, last)) = bounds else {
            return (if self == Self::Auto { Self::Day } else { self }, 1);
        };
        let begin = Self::ORDERED
            .iter()
            .position(|&interval| interval == self)
            .unwrap_or(0);
        for interval in Self::ORDERED.into_iter().skip(begin) {
            let span = interval.ordinal(last) - interval.ordinal(first) + 1;
            if span <= MAX_BUCKETS as i64 {
                return (interval, 1);
            }
        }
        let years = i64::from(last.year()) - i64::from(first.year()) + 1;
        // An anchored interval can use one partial bucket at either edge.
        (
            Self::Year,
            (years + MAX_BUCKETS as i64 - 2) / (MAX_BUCKETS as i64 - 1),
        )
    }
    fn advance(self, date: DateTime<Utc>, step: i64) -> Result<DateTime<Utc>> {
        let next = match self {
            Self::Auto => unreachable!("auto has no bucket width"),
            Self::Minute => date.checked_add_signed(TimeDelta::minutes(step)),
            Self::Hour => date.checked_add_signed(TimeDelta::hours(step)),
            Self::Day => date.checked_add_signed(TimeDelta::days(step)),
            Self::Week => date.checked_add_signed(TimeDelta::weeks(step)),
            Self::Month => date.checked_add_months(Months::new(u32::try_from(step)?)),
            Self::Year => date.checked_add_months(Months::new(u32::try_from(step * 12)?)),
        };
        next.context("Timeline bucket end is outside the supported range")
    }
}

pub(crate) fn histogram(
    conn: &Connection,
    state: &State,
    search: &Search,
    requested: HistogramInterval,
) -> Result<Value> {
    let transaction = conn.unchecked_transaction()?;
    let result = histogram_in_snapshot(&transaction, state, search, requested)?;
    transaction.commit()?;
    Ok(result)
}

fn histogram_in_snapshot(
    conn: &Connection,
    state: &State,
    search: &Search,
    requested: HistogramInterval,
) -> Result<Value> {
    let mut search = search.clone();
    let (ranges, classification_error) = statuses_for_view(conn, state, &search)?;
    let classification_complete = classification_error.is_none();
    if !classification_complete
        && search.classification.as_ref().is_some_and(|statuses| {
            !statuses.is_empty()
                && !RecordStatus::ALL
                    .iter()
                    .all(|status| statuses.contains(status))
        })
    {
        return Ok(json!({"available":false,"classification_complete":false,
            "classification_error":classification_error,"complete":false,"buckets":[],
            "interval":requested.name(),"interval_step":1,"from":null,"to":null,"unknown_timestamps":null}));
    }

    let _filter = coverage::prepare_filter_from_ranges(conn, &mut search, &ranges)?;
    let (interval, step) = requested.choose(indexed_bounds(conn, &search)?);
    let duration = format!("INTERVAL '{step} {}'", interval.name());
    let stage = TimelineStatuses::new(conn, &ranges)?;
    let (join, status) = if stage.staged() {
        (
            "ASOF LEFT JOIN temp.main.lia_timeline_status AS c ON selected.id >= c.first_id",
            "CASE WHEN selected.id <= c.last_id THEN c.status ELSE 3 END",
        )
    } else {
        ("", "3")
    };
    let mut params = Vec::new();
    let selection = search.timeline_predicate(&mut params)?;
    let mut statement = conn.prepare(&format!(
        "WITH selected AS (
            SELECT records.id, normalized_timestamp FROM {RECORDS_FROM} WHERE {selection}
          ), bins AS (
            SELECT time_bucket({duration}, normalized_timestamp) AS start_at, {status} AS status
            FROM selected {join}
          )
          SELECT epoch_us(start_at), epoch_us(start_at + {duration}), count(*),
                 count(*) FILTER (WHERE status=0), count(*) FILTER (WHERE status=1),
                 count(*) FILTER (WHERE status=2), count(*) FILTER (WHERE status=3)
          FROM bins GROUP BY start_at ORDER BY start_at NULLS LAST LIMIT {}",
        MAX_BUCKETS + 2
    ))?;
    let mut rows = statement.query(params_from_iter(params))?;
    let mut buckets = Vec::new();
    let mut undated = counts([0; 5], classification_complete);
    let mut previous_end = None;
    while let Some(row) = rows.next()? {
        let tally = [
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
        ];
        let value = counts(tally, classification_complete);
        if let Some(start) = row.get::<_, Option<i64>>(0)? {
            let start = timestamp(start)?;
            let end = timestamp(row.get(1)?)?;
            while let Some(gap) = previous_end.filter(|gap| *gap < start) {
                let next = interval.advance(gap, step)?;
                push_bucket(
                    &mut buckets,
                    gap,
                    next,
                    counts([0; 5], classification_complete),
                )?;
                previous_end = Some(next);
            }
            push_bucket(&mut buckets, start, end, value)?;
            previous_end = Some(end);
        } else {
            undated = value;
        }
    }
    drop(rows);
    drop(statement);
    drop(stage);
    let mut result = query::group_coverage(
        conn,
        &search,
        &GroupMode::Time {
            interval: TimeInterval::Day,
        },
    )?;
    if let Some(fields) = result.as_object_mut() {
        for field in ["scope", "bucket_scope", "grouping", "membership_replayable"] {
            fields.remove(field);
        }
    }
    if search.source.is_none() && search.id.is_none() {
        let mut inventory = inventory::stats(conn)?;
        let unindexed = inventory["unindexed"].as_i64().unwrap_or_default();
        let missing = inventory["missing"].as_i64().unwrap_or_default();
        inventory["complete"] = json!(unindexed == 0 && missing == 0);
        inventory["basis"] = json!("registered_metadata");
        result["complete"] = json!(result["complete"] == true && inventory["complete"] == true);
        result["inventory_scope"] = inventory;
    }
    result["available"] = json!(true);
    result["scope_basis"] = json!("indexed_records");
    result["classification_complete"] = json!(classification_complete);
    result["classification_error"] = json!(classification_error);
    result["interval"] = json!(interval.name());
    result["interval_step"] = json!(step);
    result["from"] = search
        .from
        .as_deref()
        .map(normalize_bound)
        .transpose()?
        .map_or_else(
            || {
                buckets
                    .first()
                    .map_or(Value::Null, |bucket| bucket["start"].clone())
            },
            |from| json!(from),
        );
    result["to"] = search
        .to
        .as_deref()
        .map(normalize_bound)
        .transpose()?
        .map_or_else(
            || {
                buckets
                    .last()
                    .map_or(Value::Null, |bucket| bucket["end"].clone())
            },
            |to| json!(to),
        );
    result["unknown_timestamps"] = undated["count"].clone();
    result["unknown_counts"] = undated;
    result["buckets"] = json!(buckets);
    Ok(result)
}

fn indexed_bounds(
    conn: &Connection,
    search: &Search,
) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>> {
    // Only indexed metadata sets the bucket size. The later aggregation evaluates
    // content predicates once and reports which records actually matched.
    let axis = Search {
        source: search.source,
        id: search.id,
        from: search.from.clone(),
        to: search.to.clone(),
        ..Search::default()
    };
    let mut params = Vec::new();
    let predicate = axis.predicate(&mut params, true, false)?;
    let bounds: (Option<i64>, Option<i64>) = conn.query_row(
        &format!(
            "SELECT epoch_us(min(normalized_timestamp)), epoch_us(max(normalized_timestamp))
                  FROM {RECORDS_FROM} WHERE {predicate}"
        ),
        params_from_iter(params),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    bounds
        .0
        .zip(bounds.1)
        .map(|(first, last)| Ok((timestamp(first)?, timestamp(last)?)))
        .transpose()
}

fn timestamp(micros: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(micros)
        .context("Timeline timestamp is outside the supported range")
}

fn normalize_bound(value: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)?.to_utc())
}

fn counts(
    [count, benign, suspicious, undetermined, unreviewed]: [i64; 5],
    classified: bool,
) -> Value {
    json!({"count":count,"benign":classified.then_some(benign),"suspicious":classified.then_some(suspicious),
           "undetermined":classified.then_some(undetermined),"unreviewed":classified.then_some(unreviewed)})
}

fn push_bucket(
    buckets: &mut Vec<Value>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    mut counts: Value,
) -> Result<()> {
    ensure!(
        buckets.len() < MAX_BUCKETS,
        "Timeline exceeds its bucket limit; narrow the range"
    );
    counts["start"] = json!(start);
    counts["end"] = json!(end);
    buckets.push(counts);
    Ok(())
}

pub(crate) struct TimelineStatuses<'a>(Option<&'a Connection>);

impl<'a> TimelineStatuses<'a> {
    pub(crate) fn new(conn: &'a Connection, ranges: &[StatusRange]) -> Result<Self> {
        if ranges.is_empty() {
            return Ok(Self(None));
        }
        let guard = Self(Some(conn));
        conn.execute_batch("DROP TABLE IF EXISTS temp.main.lia_timeline_status;
            CREATE TEMP TABLE lia_timeline_status (first_id BIGINT, last_id BIGINT, status TINYINT)")?;
        {
            let mut writer =
                conn.appender_to_catalog_and_db("lia_timeline_status", "temp", "main")?;
            for &(first, last, status) in ranges {
                let status = match status {
                    RecordStatus::Benign => 0_i8,
                    RecordStatus::Suspicious => 1,
                    RecordStatus::Undetermined => 2,
                    RecordStatus::Unreviewed => 3,
                };
                writer.append_row(params![first, last, status])?;
            }
            writer.flush()?;
        }
        Ok(guard)
    }

    pub(crate) fn staged(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for TimelineStatuses<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.0 {
            let _ = conn.execute_batch("DROP TABLE IF EXISTS temp.main.lia_timeline_status");
        }
    }
}

pub(crate) fn records_page(
    conn: &Connection,
    state: &State,
    search: &Search,
    limit: usize,
    offset: usize,
    timeline: bool,
    after_id: Option<i64>,
) -> Result<Value> {
    let mut search = search.clone();
    let (ranges, classification_error) = statuses_for_view(conn, state, &search)?;
    let _filter = filter_for_view(
        conn,
        state,
        &mut search,
        &ranges,
        classification_error.is_none(),
    )?;
    let mut page = query::records_page(conn, &search, limit, offset, timeline, after_id)?;
    annotate_records(&mut page, &ranges, classification_error.as_deref())?;
    Ok(page)
}

pub(crate) fn groups_page(
    conn: &Connection,
    state: &State,
    search: &Search,
    mode: &GroupMode,
    limit: usize,
    offset: usize,
) -> Result<Value> {
    let mut search = search.clone();
    let (ranges, classification_error) = statuses_for_view(conn, state, &search)?;
    let known = classification_error.is_none();
    let _filter = filter_for_view(conn, state, &mut search, &ranges, known)?;
    let stage = TimelineStatuses::new(conn, &ranges)?;
    let review_counts = if !known {
        query::GroupReviewCounts::Unavailable
    } else if stage.staged() {
        query::GroupReviewCounts::Staged
    } else {
        query::GroupReviewCounts::NoReviewedRecords
    };
    let mut page =
        query::groups_with_status_counts(conn, &search, mode, limit, offset, review_counts)?;
    page["classification_complete"] = json!(known);
    if let Some(error) = classification_error {
        page["classification_error"] = json!(error);
    }
    Ok(page)
}

fn filter_for_view<'a>(
    conn: &'a Connection,
    state: &State,
    search: &mut Search,
    ranges: &[StatusRange],
    known: bool,
) -> Result<coverage::FilterTables<'a>> {
    if known {
        coverage::prepare_filter_from_ranges(conn, search, ranges)
    } else {
        // Some old exact-source decisions can be replayed for an explicit filter.
        // Their badges still require a proven frozen status snapshot.
        coverage::prepare_filter(conn, state, search)
    }
}

pub(crate) fn statuses_for_view(
    conn: &Connection,
    state: &State,
    search: &Search,
) -> Result<(Vec<StatusRange>, Option<String>)> {
    match coverage::effective_status_ranges(conn, state, search) {
        Ok(ranges) => Ok((ranges, None)),
        Err(error) if error.is::<coverage::Unavailable>() => {
            Ok((Vec::new(), Some(error.to_string())))
        }
        Err(error) => Err(error),
    }
}

fn annotate_records(
    page: &mut Value,
    ranges: &[StatusRange],
    classification_error: Option<&str>,
) -> Result<()> {
    page["classification_complete"] = json!(classification_error.is_none());
    if let Some(error) = classification_error {
        page["classification_error"] = json!(error);
    }
    if let Some(id) = page["next_after_id"]
        .as_i64()
        .filter(|id| id.unsigned_abs() > MAX_JS_INTEGER)
    {
        page["next_after_id_text"] = json!(id.to_string());
    }
    if let Some(items) = page["items"].as_array_mut() {
        for item in items {
            let id = item["id"]
                .as_i64()
                .context("Timeline record is missing its ID")?;
            if id.unsigned_abs() > MAX_JS_INTEGER {
                item["id_text"] = json!(id.to_string());
            }
            if query::has_unsafe_json_integer(&item["parsed_fields"]) {
                item["parsed_fields_json"] = json!(serde_json::to_string(&item["parsed_fields"])?);
            }
            item["classification"] = json!(
                classification_error
                    .is_none()
                    .then(|| record_status(ranges, id))
            );
        }
    }
    Ok(())
}

fn record_status(ranges: &[StatusRange], id: i64) -> RecordStatus {
    ranges
        .partition_point(|&(first, _, _)| first <= id)
        .checked_sub(1)
        .filter(|&index| id <= ranges[index].1)
        .map_or(RecordStatus::Unreviewed, |index| ranges[index].2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ingest, reference};
    use duckdb::{AccessMode, Config};
    use std::{fs, sync::atomic::AtomicBool};

    #[test]
    fn timeline_keeps_status_precedence_and_undated_counts_in_a_read_only_catalog() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let original = folder.path().join("events.jsonl");
        let indexed_path = folder.path().join("logs.duckdb");
        fs::write(
            &original,
            concat!(
                "{\"timestamp\":\"2026-11-10T00:15:00Z\",\"action\":\"auth\"}\n",
                "{\"timestamp\":\"2026-11-10T00:45:00Z\",\"action\":\"auth\"}\n",
                "{\"timestamp\":\"2026-11-10T01:10:00Z\",\"action\":\"service\"}\n",
                "{\"action\":\"auth\"}\n",
                "{\"timestamp\":\"2026-11-10T01:20:00Z\",\"action\":\"auth\"}\n",
                "{\"timestamp\":\"2026-11-10T03:15:00Z\",\"action\":\"service\"}\n",
            ),
        )?;
        let mut conn = Connection::open(&indexed_path)?;
        ingest::init(&conn)?;
        reference::register(&conn)?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&original),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        let state = State::open(&folder.path().join("investigation.sqlite"))?;
        state.record_classification(
            &json!({"source":1}),
            1,
            3,
            "benign",
            "Fixture review",
            &[1],
            "fixture",
            &[(1, 3)],
        )?;
        state.record_classification(
            &json!({"id":2}),
            1,
            1,
            "suspicious",
            "Fixture overlap",
            &[2],
            "fixture",
            &[(2, 2)],
        )?;
        state.record_classification(
            &json!({"id":4}),
            1,
            1,
            "undetermined",
            "No timestamp",
            &[4],
            "fixture",
            &[(4, 4)],
        )?;
        let search = Search {
            from: Some("2026-11-10T00:00:00Z".into()),
            to: Some("2026-11-10T01:00:00Z".into()),
            predicate: Some(serde_json::from_value(
                json!({"op":"field","field":"action","value":"auth"}),
            )?),
            ..Default::default()
        };
        let clipped = histogram(&conn, &state, &search, HistogramInterval::Hour)?;
        assert_eq!(clipped["buckets"].as_array().unwrap().len(), 1);
        assert_eq!(clipped["buckets"][0]["count"], 2);
        assert_eq!(clipped["buckets"][0]["benign"], 1);
        assert_eq!(clipped["buckets"][0]["suspicious"], 1);
        assert_eq!(clipped["unknown_timestamps"], 1);
        assert_eq!(clipped["unknown_counts"]["undetermined"], 1);
        let group = groups_page(
            &conn,
            &state,
            &Search::default(),
            &GroupMode::Field {
                field: "action".into(),
            },
            10,
            0,
        )?;
        assert_eq!(group["items"][0]["key"], "auth");
        assert_eq!(group["items"][0]["count"], 4);
        assert_eq!(group["items"][0]["unreviewed"], 1);
        drop(conn);
        fs::remove_file(&original)?;
        let conn = Connection::open_with_flags(
            &indexed_path,
            Config::default().access_mode(AccessMode::ReadOnly)?,
        )?;
        reference::register(&conn)?;

        let dataset = Search {
            source: Some(1),
            ..Default::default()
        };
        let data = histogram(&conn, &state, &dataset, HistogramInterval::Hour)?;
        assert_eq!(data["scope_basis"], "indexed_records");
        assert_eq!(data["classification_complete"], true);
        assert_eq!(data["buckets"][0]["start"], "2026-11-10T00:00:00Z");
        assert_eq!(data["buckets"][0]["end"], "2026-11-10T01:00:00Z");
        assert_eq!(data["buckets"][0]["suspicious"], 1);
        assert_eq!(data["buckets"][1]["unreviewed"], 1);
        assert_eq!(data["buckets"][2]["start"], "2026-11-10T02:00:00Z");
        assert_eq!(data["buckets"][2]["count"], 0);
        assert_eq!(data["unknown_timestamps"], 1);
        let unreviewed = Search {
            classification: Some(vec![RecordStatus::Unreviewed]),
            ..dataset.clone()
        };
        let filtered = histogram(&conn, &state, &unreviewed, HistogramInterval::Hour)?;
        assert_eq!(filtered["buckets"].as_array().unwrap().len(), 3);
        assert_eq!(filtered["buckets"][0]["unreviewed"], 1);
        assert_eq!(filtered["unknown_timestamps"], 0);

        let mut records = json!({"items":[{"id":2,"parsed_fields":{"code":9007199254740993_u64}},
            {"id":9007199254740993_i64}],"next_after_id":9007199254740993_i64});
        let (ranges, error) = statuses_for_view(&conn, &state, &dataset)?;
        annotate_records(&mut records, &ranges, error.as_deref())?;
        assert_eq!(records["items"][0]["classification"], "suspicious");
        assert_eq!(
            records["items"][0]["parsed_fields_json"],
            "{\"code\":9007199254740993}"
        );
        assert_eq!(records["items"][1]["id_text"], "9007199254740993");
        assert_eq!(records["next_after_id_text"], "9007199254740993");
        let page = records_page(&conn, &state, &unreviewed, 10, 0, true, None)?;
        assert_eq!(page["items"][0]["id"], 5);
        assert_eq!(page["items"][0]["classification"], "unreviewed");
        Ok(())
    }

    #[test]
    fn legacy_classification_degrades_colours_and_fails_closed_when_filtered() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let original = folder.path().join("events.jsonl");
        fs::write(
            &original,
            "{\"timestamp\":\"2026-11-10T00:15:00Z\",\"action\":\"auth\"}\n",
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&original),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        let state_path = folder.path().join("case.sqlite");
        let state = State::open(&state_path)?;
        state.record_classification(
            &json!({"text":"auth"}),
            1,
            1,
            "benign",
            "Legacy fixture",
            &[1],
            "fixture",
            &[(1, 1)],
        )?;
        rusqlite::Connection::open(state_path)?
            .execute("UPDATE classifications SET membership_id = NULL", [])?;
        fs::remove_file(original)?;
        let search = Search::default();
        let plain = histogram(&conn, &state, &search, HistogramInterval::Minute)?;
        assert_eq!(plain["available"], true);
        assert_eq!(plain["classification_complete"], false);
        assert_eq!(plain["buckets"][0]["count"], 1);
        assert!(plain["buckets"][0]["unreviewed"].is_null());
        let filter = Search {
            classification: Some(vec![RecordStatus::Unreviewed]),
            ..search
        };
        let unavailable = histogram(&conn, &state, &filter, HistogramInterval::Hour)?;
        assert_eq!(unavailable["available"], false);
        assert_eq!(unavailable["buckets"], json!([]));
        let short = normalize_bound("2026-01-01T00:00:00Z")?;
        let long = normalize_bound("2028-01-01T00:00:00Z")?;
        assert_eq!(
            HistogramInterval::Minute.choose(Some((short, long))),
            (HistogramInterval::Week, 1)
        );
        Ok(())
    }
}
