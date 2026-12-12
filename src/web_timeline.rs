use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Datelike, Months, NaiveDateTime, TimeDelta};
use duckdb::{Connection, OptionalExt, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    coverage::{self, StatusRange},
    inventory,
    query::{self, GroupMode, RECORDS_FROM, RecordOrder, RecordStatus, Search, TimeInterval},
    state::State,
};

const MAX_BUCKETS: usize = 200;
const MAX_JS_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TimeBasis {
    #[default]
    Utc,
    SourceLocal,
}

impl TimeBasis {
    pub(crate) fn is_local(self) -> bool {
        self == Self::SourceLocal
    }

    pub(crate) fn order(self) -> RecordOrder {
        match self {
            Self::Utc => RecordOrder::Utc,
            Self::SourceLocal => RecordOrder::Local,
        }
    }

    fn column(self) -> &'static str {
        match self {
            Self::Utc => "normalized_timestamp",
            Self::SourceLocal => "local_timestamp",
        }
    }

    fn display(self, value: NaiveDateTime) -> Value {
        match self {
            Self::Utc => json!(value.and_utc()),
            Self::SourceLocal => json!(value),
        }
    }
}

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

    fn ordinal(self, timestamp: NaiveDateTime) -> i64 {
        let seconds = timestamp.and_utc().timestamp();
        match self {
            Self::Minute => seconds.div_euclid(60),
            Self::Hour => seconds.div_euclid(3600),
            Self::Day => seconds.div_euclid(86_400),
            // DuckDB aligns week buckets to Monday.
            Self::Week => (seconds.div_euclid(86_400) + 3).div_euclid(7),
            Self::Month => i64::from(timestamp.year()) * 12 + i64::from(timestamp.month0()),
            Self::Year => i64::from(timestamp.year()),
            Self::Auto => unreachable!("auto has no bucket ordinal"),
        }
    }

    fn choose(self, bounds: Option<(NaiveDateTime, NaiveDateTime)>) -> (Self, i64) {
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
    fn advance(self, date: NaiveDateTime, step: i64) -> Result<NaiveDateTime> {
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

// Only the initial dashboard view chooses a clock. Explicit timeline queries
// keep their requested basis, including UTC queries with no matching rows.
pub(crate) fn overview(conn: &Connection) -> Result<Value> {
    let transaction = conn.unchecked_transaction()?;
    let mut data = query::overview(&transaction)?;
    data["inventory"] = inventory::stats(&transaction)?;
    if data["sources"] == 1 && data["records"] != 0 && data["records"] == data["unknown_timestamps"]
    {
        let sql = format!(
            "SELECT records.source_id FROM {RECORDS_FROM}
             WHERE {} AND records.local_timestamp IS NOT NULL LIMIT 1",
            query::CURRENT_SOURCE,
        );
        if let Some(id) = transaction
            .query_row(&sql, [], |row| row.get::<_, i64>(0))
            .optional()?
        {
            data["local_clock_source"] = json!(id.to_string());
        }
    }
    transaction.commit()?;
    Ok(data)
}

pub(crate) fn histogram(
    conn: &Connection,
    state: &State,
    search: &Search,
    requested: HistogramInterval,
    basis: TimeBasis,
) -> Result<Value> {
    let transaction = conn.unchecked_transaction()?;
    let result = histogram_in_snapshot(&transaction, state, search, requested, basis)?;
    transaction.commit()?;
    Ok(result)
}

fn histogram_in_snapshot(
    conn: &Connection,
    state: &State,
    search: &Search,
    requested: HistogramInterval,
    basis: TimeBasis,
) -> Result<Value> {
    let mut search = search.clone();
    let local_bounds = search.local_bounds(basis.is_local(), !basis.is_local())?;
    let (ranges, classification_error) = match statuses_for_view(state, &search) {
        Ok(result) => result,
        Err(error) if error.is::<coverage::Unavailable>() => {
            return Ok(json!({"available":false,"classification_complete":false,
                "classification_error":error.to_string(),"complete":false,"buckets":[],
                "interval":requested.name(),"interval_step":1,"from":null,"to":null,"unknown_timestamps":null,
                "time_basis":basis}));
        }
        Err(error) => return Err(error),
    };
    let classification_complete = classification_error.is_none();

    let _filter = coverage::prepare_filter_from_ranges(conn, &mut search, &ranges)?;
    let (interval, step) = requested.choose(indexed_bounds(conn, &search, basis)?);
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
    let selection = search.timeline_predicate(&mut params, basis.is_local())?;
    let clock = basis.column();
    let mut statement = conn.prepare(&format!(
        "WITH selected AS (
            SELECT records.id, {clock} AS clock FROM {RECORDS_FROM} WHERE {selection}
          ), bins AS (
            SELECT time_bucket({duration}, clock) AS start_at, {status} AS status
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
                    basis,
                )?;
                previous_end = Some(next);
            }
            push_bucket(&mut buckets, start, end, value, basis)?;
            previous_end = Some(end);
        } else {
            undated = value;
        }
    }
    drop(rows);
    drop(statement);
    drop(stage);
    let mode = match basis {
        TimeBasis::Utc => GroupMode::Time {
            interval: TimeInterval::Day,
        },
        TimeBasis::SourceLocal => GroupMode::LocalTime {
            interval: TimeInterval::Day,
        },
    };
    let mut result = query::group_coverage(conn, &search, &mode)?;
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
    result["time_basis"] = json!(basis);
    result["classification_complete"] = json!(classification_complete);
    result["classification_error"] = json!(classification_error);
    result["interval"] = json!(interval.name());
    result["interval_step"] = json!(step);
    let (from, to) = if basis.is_local() {
        local_bounds
    } else {
        (
            search.from.as_deref().map(normalize_bound).transpose()?,
            search.to.as_deref().map(normalize_bound).transpose()?,
        )
    };
    result["from"] = from.map_or_else(
        || {
            buckets
                .first()
                .map_or(Value::Null, |bucket| bucket["start"].clone())
        },
        |from| basis.display(from),
    );
    result["to"] = to.map_or_else(
        || {
            buckets
                .last()
                .map_or(Value::Null, |bucket| bucket["end"].clone())
        },
        |to| basis.display(to),
    );
    result["unknown_timestamps"] = undated["count"].clone();
    result["unknown_counts"] = undated;
    result["buckets"] = json!(buckets);
    Ok(result)
}

fn indexed_bounds(
    conn: &Connection,
    search: &Search,
    basis: TimeBasis,
) -> Result<Option<(NaiveDateTime, NaiveDateTime)>> {
    // Only indexed metadata sets the bucket size. The later aggregation evaluates
    // content predicates once and reports which records actually matched.
    let axis = Search {
        source: search.source,
        id: search.id,
        from: search.from.clone(),
        to: search.to.clone(),
        local_from: search.local_from.clone(),
        local_to: search.local_to.clone(),
        ..Search::default()
    };
    let mut params = Vec::new();
    let predicate = axis.metadata_for_order(&mut params, basis.order())?;
    let clock = basis.column();
    let bounds: (Option<i64>, Option<i64>) = conn.query_row(
        &format!(
            "SELECT epoch_us(min({clock})), epoch_us(max({clock}))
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

fn timestamp(micros: i64) -> Result<NaiveDateTime> {
    DateTime::from_timestamp_micros(micros)
        .map(|time| time.naive_utc())
        .context("Timeline timestamp is outside the supported range")
}

fn normalize_bound(value: &str) -> Result<NaiveDateTime> {
    Ok(DateTime::parse_from_rfc3339(value)?.naive_utc())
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
    start: NaiveDateTime,
    end: NaiveDateTime,
    mut counts: Value,
    basis: TimeBasis,
) -> Result<()> {
    ensure!(
        buckets.len() < MAX_BUCKETS,
        "Timeline exceeds its bucket limit; narrow the range"
    );
    counts["start"] = basis.display(start);
    counts["end"] = basis.display(end);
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
    order: RecordOrder,
    after_id: Option<i64>,
) -> Result<Value> {
    let mut search = search.clone();
    let (ranges, classification_error) = statuses_for_view(state, &search)?;
    let _filter = coverage::prepare_filter_from_ranges(conn, &mut search, &ranges)?;
    let mut page =
        query::records_page_projected(conn, &search, limit, offset, order, after_id, None)?;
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
    let (ranges, classification_error) = statuses_for_view(state, &search)?;
    let known = classification_error.is_none();
    let _filter = coverage::prepare_filter_from_ranges(conn, &mut search, &ranges)?;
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

fn statuses_for_view(state: &State, search: &Search) -> Result<(Vec<StatusRange>, Option<String>)> {
    match coverage::effective_status_ranges(state) {
        Ok(ranges) => Ok((ranges, None)),
        // A badge may be omitted, but a requested status filter must remain exact.
        Err(error)
            if error.is::<coverage::Unavailable>() && !coverage::needs_status_ranges(search) =>
        {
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
        let clipped = histogram(
            &conn,
            &state,
            &search,
            HistogramInterval::Hour,
            TimeBasis::Utc,
        )?;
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
        let data = histogram(
            &conn,
            &state,
            &dataset,
            HistogramInterval::Hour,
            TimeBasis::Utc,
        )?;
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
        let filtered = histogram(
            &conn,
            &state,
            &unreviewed,
            HistogramInterval::Hour,
            TimeBasis::Utc,
        )?;
        assert_eq!(filtered["buckets"].as_array().unwrap().len(), 3);
        assert_eq!(filtered["buckets"][0]["unreviewed"], 1);
        assert_eq!(filtered["unknown_timestamps"], 0);

        let mut records = json!({"items":[{"id":2,"parsed_fields":{"code":9007199254740993_u64}},
            {"id":9007199254740993_i64}],"next_after_id":9007199254740993_i64});
        let (ranges, error) = statuses_for_view(&state, &dataset)?;
        annotate_records(&mut records, &ranges, error.as_deref())?;
        assert_eq!(records["items"][0]["classification"], "suspicious");
        assert_eq!(
            records["items"][0]["parsed_fields_json"],
            "{\"code\":9007199254740993}"
        );
        assert_eq!(records["items"][1]["id_text"], "9007199254740993");
        assert_eq!(records["next_after_id_text"], "9007199254740993");
        let page = records_page(&conn, &state, &unreviewed, 10, 0, RecordOrder::Utc, None)?;
        assert_eq!(page["items"][0]["id"], 5);
        assert_eq!(page["items"][0]["classification"], "unreviewed");
        Ok(())
    }

    #[test]
    fn overview_suggests_only_a_single_active_clock_without_utc() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        reference::register(&conn)?;
        let add = |conn: &mut Connection, file: &str, content: &str| -> Result<()> {
            let csv = folder.path().join(file);
            fs::write(&csv, format!("timestamp,value\n{content}"))?;
            ingest::import(conn, &[csv], &ingest::ImportOptions::default())?;
            Ok(())
        };
        add(&mut conn, "unavailable.csv", "unknown,x\n")?;
        assert_eq!(overview(&conn)?["local_clock_source"], Value::Null);
        conn.execute_batch("UPDATE sources SET archived = TRUE WHERE id = 1")?;
        add(&mut conn, "local.csv", "2025-05-01T08:00:00,x\nunknown,y\n")?;
        let local = overview(&conn)?;
        assert_eq!(local["records"], 2);
        assert_eq!(local["local_clock_source"], "2");
        add(&mut conn, "other.csv", "2025-05-01T12:00:00,y\n")?;
        assert_eq!(overview(&conn)?["local_clock_source"], Value::Null);
        conn.execute_batch("UPDATE sources SET active = FALSE")?;
        add(
            &mut conn,
            "mixed.csv",
            "2025-05-01T03:00:00Z,z\n2025-05-01T08:00:00,x\n",
        )?;
        let mixed = overview(&conn)?;
        assert_eq!(mixed["records"], 2);
        assert_eq!(mixed["unknown_timestamps"], 1);
        assert_eq!(mixed["local_clock_source"], Value::Null);
        Ok(())
    }

    #[test]
    fn local_timeline_keeps_source_and_boundaries_separate_from_utc() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let csv = folder.path().join("proxy.csv");
        fs::write(
            &csv,
            concat!(
                "timestamp,status,path\n",
                "2026-11-10T02:15:00.000000003,302,/index\n",
                "2026-11-10T02:15:00.000000001,200,/index\n",
                "2026-11-10T04:45:00,503,/health\n",
                "unknown,200,/index\n"
            ),
        )?;
        let jsonl = folder.path().join("app.jsonl");
        fs::write(
            &jsonl,
            "{\"timestamp\":\"2026-11-10T02:30:00-05:00\",\"http\":{\"status\":302}}\n",
        )?;
        let text = folder.path().join("service.log");
        fs::write(
            &text,
            "2026-11-10T02:30:00+02:00 job started\njob finished\n",
        )?;
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        reference::register(&conn)?;
        for original in [csv, jsonl, text] {
            ingest::import(&mut conn, &[original], &ingest::ImportOptions::default())?;
        }
        let state = State::open(&folder.path().join("case.sqlite"))?;
        let source = Search {
            source: Some(1),
            ..Search::default()
        };
        let local = histogram(
            &conn,
            &state,
            &source,
            HistogramInterval::Hour,
            TimeBasis::SourceLocal,
        )?;
        assert_eq!(local["time_basis"], "source_local");
        assert_eq!(local["from"], "2026-11-10T02:00:00");
        assert_eq!(local["to"], "2026-11-10T05:00:00");
        assert_eq!(local["buckets"][0]["count"], 2);
        assert_eq!(local["buckets"][1]["count"], 0);
        assert_eq!(local["buckets"][2]["count"], 1);
        assert_eq!(local["unknown_timestamps"], 1);
        assert_eq!(local["omitted"]["unknown_local_timestamps"], 1);
        let scoped_search = Search {
            local_from: Some("2026-11-10T02:15:00.000000001".into()),
            local_to: Some("2026-11-10T02:15:00.000000003".into()),
            ..source.clone()
        };
        let clipped = histogram(
            &conn,
            &state,
            &scoped_search,
            HistogramInterval::Hour,
            TimeBasis::SourceLocal,
        )?;
        assert_eq!(clipped["buckets"][0]["count"], 1);
        assert_eq!(clipped["to"], "2026-11-10T02:15:00.000000003");
        assert_eq!(clipped["unknown_timestamps"], 1);
        let page = records_page(&conn, &state, &source, 1, 0, RecordOrder::Local, None)?;
        assert_eq!(page["items"][0]["id"], 2);
        assert_eq!(
            page["items"][0]["local_timestamp"],
            "2026-11-10T02:15:00.000000001"
        );
        assert_eq!(page["items"][0]["timestamp"], Value::Null);
        let next = records_page(
            &conn,
            &state,
            &source,
            1,
            0,
            RecordOrder::Local,
            page["next_after_id"].as_i64(),
        )?;
        assert_eq!(next["items"][0]["id"], 1);
        let ids = records_page(&conn, &state, &source, 10, 0, RecordOrder::Id, None)?;
        assert_eq!(ids["items"].as_array().unwrap().len(), 4);
        assert_eq!(ids["items"][3]["local_timestamp"], Value::Null);

        for (id, expected_utc, unknown) in [
            (2, "2026-11-10T07:00:00Z", 0),
            (3, "2026-11-10T00:00:00Z", 1),
        ] {
            let scope = Search {
                source: Some(id),
                ..Search::default()
            };
            let local = histogram(
                &conn,
                &state,
                &scope,
                HistogramInterval::Hour,
                TimeBasis::SourceLocal,
            )?;
            let utc = histogram(
                &conn,
                &state,
                &scope,
                HistogramInterval::Hour,
                TimeBasis::Utc,
            )?;
            assert_eq!(local["buckets"][0]["start"], "2026-11-10T02:00:00");
            assert_eq!(local["buckets"][0]["count"], 1);
            assert_eq!(local["unknown_timestamps"], unknown);
            assert_eq!(utc["buckets"][0]["start"], expected_utc);
            assert_eq!(utc["unknown_timestamps"], unknown);
        }
        let utc = histogram(
            &conn,
            &state,
            &source,
            HistogramInterval::Hour,
            TimeBasis::Utc,
        )?;
        assert_eq!(utc["buckets"], json!([]));
        assert_eq!(utc["unknown_timestamps"], 4);
        assert!(
            histogram(
                &conn,
                &state,
                &Search::default(),
                HistogramInterval::Hour,
                TimeBasis::SourceLocal
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn minute_histogram_widens_for_multi_year_data() -> Result<()> {
        let short = normalize_bound("2026-01-01T00:00:00Z")?;
        let long = normalize_bound("2028-01-01T00:00:00Z")?;
        assert_eq!(
            HistogramInterval::Minute.choose(Some((short, long))),
            (HistogramInterval::Week, 1)
        );
        Ok(())
    }
}
