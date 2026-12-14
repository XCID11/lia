use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDateTime, TimeDelta, Timelike, Utc};
use duckdb::{
    Connection, OptionalExt, params_from_iter,
    types::{TimeUnit, Value as Param},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap, HashSet},
    ops::Range,
};

use crate::{projection, reference};

const MAX_PAGE: usize = 200;
pub(crate) const MAX_OFFSET: usize = 1_000_000;
const MAX_MEMBERSHIP_RANGES: usize = 1_000_000;
const MAX_GROUP_SCOPES: usize = 8;
const MISSING_LOCAL_SOURCE: &str = "Invalid arguments: set source to one explicit indexed source ID from lia_sources for local time bounds, sorting or grouping.";
const MAX_PREDICATE_SPEC_BYTES: usize = 8192;
const EARLY_TEXT_CANDIDATES: usize = 4096;
const FIELD_PREVIEW_BYTES: usize = 8192;
const DIAGNOSTIC_SOURCES: usize = 4;
const DIAGNOSTIC_RECORDS: usize = 8;
const DIAGNOSTIC_FIELDS: usize = 24;
const COUNT_REF_LIMIT: i64 = 10;
const KNOWN_UNPARSED: &str = "(records.malformed OR records.parse_failed)";
pub(crate) const CURRENT_SOURCE: &str = "sources.active AND NOT sources.archived";
pub(crate) const RECORDS_FROM: &str = "records JOIN sources ON sources.id = records.source_id";
pub(crate) const CONTENT_UNAVAILABLE: &str =
    "Original source content is unavailable for a referenced record";
const REFERENCE_ARGS: &str = "sources.path, sources.byte_size,
    sources.compressed, coalesce(sources.modified_unix_ns, 0::BIGINT), records.byte_offset, records.byte_length,
    COALESCE(CAST(json_extract(sources.options, '$.max_record_bytes') AS BIGINT), 1048576),
    sources.sha256, coalesce(sources.file_identity, '')";
const SOURCE_AVAILABLE: &str =
    "lia_reference_preview(sources.path, sources.byte_size, sources.compressed,
        coalesce(sources.modified_unix_ns, 0::BIGINT), 0::BIGINT, 0::BIGINT, 1::BIGINT,
        sources.sha256, coalesce(sources.file_identity, ''), 1::BIGINT) IS NOT NULL";

fn preview(chars: usize) -> String {
    format!(
        "coalesce(left(records.raw_message, {chars}),
             lia_reference_preview({REFERENCE_ARGS}, {chars}::BIGINT))"
    )
}

fn text_match(text: &str, params: &mut Vec<Param>, require_original: bool) -> String {
    params.extend([Param::Text(text.to_owned()), Param::Text(text.to_owned())]);
    format!(
        "coalesce(contains(lower(records.raw_message), lower(?)),
          lia_reference_contains({REFERENCE_ARGS}, ?){})",
        unavailable_error(require_original)
    )
}

fn unavailable_error(require_original: bool) -> String {
    if require_original {
        format!(", error('{CONTENT_UNAVAILABLE}')")
    } else {
        String::new()
    }
}

fn raw() -> String {
    format!("coalesce(records.raw_message, lia_reference_raw({REFERENCE_ARGS}))")
}

pub(crate) fn referenced_fields(raw: &str) -> String {
    format!(
        "lia_reference_fields({raw}, sources.format, sources.options, coalesce(sources.headers, ''),
         records.truncated OR records.malformed)"
    )
}

fn fields() -> String {
    format!(
        "CASE WHEN NOT {KNOWN_UNPARSED} THEN {} END",
        referenced_fields(&raw())
    )
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub text: Option<String>,
    pub source: Option<i64>,
    pub id: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) local_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) local_to: Option<String>,
    pub group: Option<GroupScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) group_filters: Vec<GroupScope>,
    #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<Predicate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Vec<RecordStatus>>,
    #[serde(skip)]
    pub(crate) classified_ids: Option<ClassifiedIds>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Benign,
    Suspicious,
    Undetermined,
    Unreviewed,
}

impl RecordStatus {
    pub(crate) const ALL: [Self; 4] = [
        Self::Benign,
        Self::Suspicious,
        Self::Undetermined,
        Self::Unreviewed,
    ];
}

#[derive(Clone, Debug)]
pub(crate) struct ClassifiedIds {
    // Unreviewed is the complement of the effective reviewed ranges.
    pub(crate) negate: bool,
    pub(crate) ranges: ClassifiedRanges,
}

#[derive(Clone, Debug)]
pub(crate) enum ClassifiedRanges {
    Inline(Membership),
    Staged,
}

impl ClassifiedIds {
    fn predicate(&self, params: &mut Vec<Param>) -> String {
        let sql = match &self.ranges {
            ClassifiedRanges::Inline(ranges) if ranges.is_empty() => "FALSE".to_owned(),
            ClassifiedRanges::Inline(ranges) => {
                for &(first, last) in ranges {
                    params.extend([Param::BigInt(first), Param::BigInt(last)]);
                }
                format!(
                    "({})",
                    vec!["records.id BETWEEN ? AND ?"; ranges.len()].join(" OR ")
                )
            }
            ClassifiedRanges::Staged => {
                "(records.id IN (SELECT id FROM temp.main.lia_classification_ids))".to_owned()
            }
        };
        if self.negate {
            format!("NOT {sql}")
        } else {
            sql
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub enum Predicate<T = FieldOperand> {
    Text {
        text: String,
    },
    Regex {
        pattern: String,
    },
    Field {
        #[serde(
            default,
            deserialize_with = "present_operand",
            skip_serializing_if = "Option::is_none"
        )]
        field: Option<String>,
        #[serde(
            default,
            deserialize_with = "present_operand",
            skip_serializing_if = "Option::is_none"
        )]
        path: Option<String>,
        #[serde(
            default,
            deserialize_with = "present_operand",
            skip_serializing_if = "Option::is_none"
        )]
        value: Option<T>,
        #[serde(
            default,
            deserialize_with = "present_operand",
            skip_serializing_if = "Option::is_none"
        )]
        value_json: Option<String>,
    },
    And {
        terms: Vec<Self>,
    },
    Or {
        terms: Vec<Self>,
    },
    Not {
        term: Box<Self>,
    },
}

fn present_operand<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    // A present JSON null is an ordinary typed value, so deserialize T before wrapping it.
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct FieldOperand {
    decoded: Value,
    #[serde(skip)]
    exact: Option<String>,
}

impl FieldOperand {
    fn canonical(&self) -> Result<String> {
        match self.exact.as_ref() {
            Some(exact) => Ok(exact.clone()),
            None => Ok(serde_json::to_string(&self.decoded)?),
        }
    }

    fn from_canonical(exact: &str) -> Result<Self> {
        ensure!(exact.len() <= 4096, "Field match value exceeds 4096 bytes");
        Ok(Self {
            decoded: serde_json::from_str(exact)?,
            exact: Some(exact.to_owned()),
        })
    }
}

fn canonical_json_operand(input: &str) -> Result<String> {
    ensure!(input.len() <= 4096, "Field value_json exceeds 4096 bytes");
    let value: Value =
        serde_json::from_str(input).context("Field value_json must contain valid JSON")?;
    Ok(serde_json::to_string(&value)?)
}

pub(crate) fn has_unsafe_json_integer(value: &Value) -> bool {
    const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
    match value {
        // serde_json also represents integer literals beyond u64 as f64.
        // Distinct large IDs can round to the same floating-point value.
        Value::Number(number) => number
            .as_f64()
            .is_none_or(|value| value.abs() > MAX_SAFE_INTEGER as f64),
        Value::Array(items) => items.iter().any(has_unsafe_json_integer),
        Value::Object(fields) => fields.values().any(has_unsafe_json_integer),
        _ => false,
    }
}

impl<T> Predicate<T> {
    fn map_fields<U>(
        &self,
        convert: impl Fn(&T) -> Result<U> + Copy,
        parse: impl Fn(&str) -> Result<U> + Copy,
    ) -> Result<Predicate<U>> {
        Ok(match self {
            Self::Text { text } => Predicate::Text { text: text.clone() },
            Self::Regex { pattern } => Predicate::Regex {
                pattern: pattern.clone(),
            },
            Self::Field {
                field,
                path,
                value,
                value_json,
            } => Predicate::Field {
                field: field.clone(),
                path: path.clone(),
                value: Some(match (value, value_json) {
                    (Some(value), None) => convert(value)?,
                    (None, Some(input)) => parse(input)?,
                    _ => {
                        anyhow::bail!("Field predicate requires exactly one of value or value_json")
                    }
                }),
                value_json: None,
            },
            Self::And { terms } => Predicate::And {
                terms: terms
                    .iter()
                    .map(|term| term.map_fields(convert, parse))
                    .collect::<Result<_>>()?,
            },
            Self::Or { terms } => Predicate::Or {
                terms: terms
                    .iter()
                    .map(|term| term.map_fields(convert, parse))
                    .collect::<Result<_>>()?,
            },
            Self::Not { term } => Predicate::Not {
                term: Box::new(term.map_fields(convert, parse)?),
            },
        })
    }

    fn uses(&self, matches: fn(&Self) -> bool) -> bool {
        matches(self)
            || match self {
                Self::And { terms } | Self::Or { terms } => {
                    terms.iter().any(|term| term.uses(matches))
                }
                Self::Not { term } => term.uses(matches),
                _ => false,
            }
    }

    fn uses_text(&self) -> bool {
        self.uses(|term| matches!(term, Self::Text { .. } | Self::Regex { .. }))
    }

    pub(crate) fn uses_fields(&self) -> bool {
        self.uses(|term| matches!(term, Self::Field { .. }))
    }
}

impl Predicate {
    fn sql(&self, params: &mut Vec<Param>, require_original: bool) -> Result<String> {
        let canonical = self.map_fields(FieldOperand::canonical, canonical_json_operand)?;
        let spec = serde_json::to_string(&canonical)?;
        ensure!(
            spec.len() <= MAX_PREDICATE_SPEC_BYTES,
            "Compound selector exceeds {MAX_PREDICATE_SPEC_BYTES} bytes"
        );
        reference::validate_predicate(&canonical)?;
        params.extend([Param::Text(spec.clone()), Param::Text(spec)]);
        let parser = "sources.format, sources.options, coalesce(sources.headers, '')";
        let evaluate = format!(
            "CASE WHEN NOT records.truncated THEN CASE WHEN records.raw_message IS NOT NULL
                 THEN lia_cached_predicate(records.raw_message, NOT {KNOWN_UNPARSED}, {parser}, ?)
                 ELSE lia_reference_predicate({REFERENCE_ARGS}, NOT {KNOWN_UNPARSED}, {parser}, ?)
                 END END"
        );
        if require_original {
            Ok(format!(
                "coalesce({evaluate}, error('{CONTENT_UNAVAILABLE}'))"
            ))
        } else {
            Ok(evaluate)
        }
    }

    fn needs_original(&self) -> &'static str {
        if self.uses_text() {
            "(records.raw_message IS NULL AND NOT records.truncated)"
        } else {
            "(records.raw_message IS NULL AND NOT records.truncated
              AND NOT records.malformed AND NOT records.parse_failed)"
        }
    }
}

type DateBounds = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);
pub(crate) type LocalBounds = (Option<NaiveDateTime>, Option<NaiveDateTime>);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupScope {
    pub mode: GroupMode,
    pub key_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BucketSelection {
    key_sha256: String,
    scope: Search,
    grouping: GroupMode,
    canonical_where: Option<Predicate<String>>,
}

impl BucketSelection {
    pub(crate) fn selector(self, predicate: Option<Predicate>) -> Result<Search> {
        let mut scope = self.scope.within_bucket(GroupScope {
            mode: self.grouping,
            key_sha256: self.key_sha256,
        })?;
        scope.restore_canonical_where(self.canonical_where)?;
        scope.add_predicate(predicate);
        Ok(scope)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GroupMode {
    #[default]
    Normalized,
    Exact,
    Field {
        field: String,
    },
    Fields {
        fields: Vec<String>,
    },
    FieldPaths {
        paths: Vec<String>,
    },
    Time {
        interval: TimeInterval,
    },
    LocalTime {
        interval: TimeInterval,
    },
    Pattern {
        pattern: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeInterval {
    Minute,
    Hour,
    Day,
}

impl std::str::FromStr for TimeInterval {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "minute" => Ok(Self::Minute),
            "hour" => Ok(Self::Hour),
            "day" => Ok(Self::Day),
            _ => anyhow::bail!("Choose minute, hour or day"),
        }
    }
}

impl TimeInterval {
    fn unit(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    fn width(self) -> TimeDelta {
        match self {
            Self::Minute => TimeDelta::minutes(1),
            Self::Hour => TimeDelta::hours(1),
            Self::Day => TimeDelta::days(1),
        }
    }

    fn label(self, local: bool) -> String {
        let column = if local {
            "local_timestamp"
        } else {
            "normalized_timestamp"
        };
        clock_label(
            &format!("date_trunc('{}', {column})", self.unit()),
            "0",
            local,
        )
    }

    fn digest(self, key: &str, local: bool) -> String {
        let basis = if local { "local" } else { "utc" };
        format!(
            "sha256('lia:{basis}-bucket:v1:{}:' || ({key}))",
            self.unit()
        )
    }
}

fn field_result(
    field: &str,
    params: &mut Vec<Param>,
    function: &str,
    required: bool,
) -> Result<String> {
    ensure!(
        !field.is_empty() && field.len() <= 256,
        "field must be 1–256 bytes"
    );
    Ok(field_expression(field, params, "field", function, required))
}

fn tuple_result(
    fields: &[String],
    params: &mut Vec<Param>,
    function: &str,
    required: bool,
) -> Result<String> {
    reference::validate_group_fields(fields)?;
    Ok(field_expression(
        &serde_json::to_string(fields)?,
        params,
        "tuple",
        function,
        required,
    ))
}

fn field_paths_result(
    paths: &[String],
    params: &mut Vec<Param>,
    function: &str,
    required: bool,
) -> Result<String> {
    reference::validate_group_field_paths(paths)?;
    Ok(field_expression(
        &serde_json::to_string(paths)?,
        params,
        "field_paths",
        function,
        required,
    ))
}

fn field_expression(
    selection: &str,
    params: &mut Vec<Param>,
    operation: &str,
    function: &str,
    required: bool,
) -> String {
    params.extend([
        Param::Text(selection.to_owned()),
        Param::Text(selection.to_owned()),
    ]);
    let parser_args = "sources.format, sources.options, coalesce(sources.headers, ''), ?";
    let referenced =
        format!("lia_reference_{operation}_{function}({REFERENCE_ARGS}, {parser_args})");
    let referenced = if required {
        format!("coalesce({referenced}{})", unavailable_error(true))
    } else {
        referenced
    };
    // The no-match sentinel becomes NULL after checking for unavailable text.
    format!(
        "CASE WHEN NOT {KNOWN_UNPARSED} AND NOT records.truncated THEN
            nullif(CASE WHEN records.raw_message IS NOT NULL
                THEN lia_cached_{operation}_{function}(records.raw_message, {parser_args})
                ELSE {referenced}
            END, '') END"
    )
}

fn bind_pattern(pattern: &str, params: &mut Vec<Param>) -> Result<()> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= 512,
        "pattern must be 1–512 bytes"
    );
    crate::reference::grouping_pattern(pattern)?;
    params.extend([
        Param::Text(pattern.to_owned()),
        Param::Text(pattern.to_owned()),
    ]);
    Ok(())
}

impl GroupMode {
    fn uses_payload(&self) -> bool {
        self.time_bucket().is_none()
    }

    fn time_bucket(&self) -> Option<(TimeInterval, bool)> {
        match self {
            Self::Time { interval } => Some((*interval, false)),
            Self::LocalTime { interval } => Some((*interval, true)),
            _ => None,
        }
    }

    fn uses_fields(&self) -> bool {
        matches!(
            self,
            Self::Field { .. } | Self::Fields { .. } | Self::FieldPaths { .. }
        )
    }

    fn digest(&self, params: &mut Vec<Param>, required: bool) -> Result<String> {
        let digest = match self {
            Self::Normalized => {
                let referenced_digest =
                    format!("lia_reference_normalized_sha256({REFERENCE_ARGS}, sources.options)");
                let referenced_digest = if required {
                    format!("coalesce({referenced_digest}, error('{CONTENT_UNAVAILABLE}'))")
                } else {
                    referenced_digest
                };
                format!(
                    "coalesce(records.normalized_sha256,
                        CASE WHEN records.raw_message IS NOT NULL
                          THEN sha256(lia_reference_normalize(records.raw_message, sources.options))
                          ELSE {referenced_digest}
                        END)"
                )
            }
            Self::Exact => {
                format!(
                    "coalesce(sha256(records.raw_message),
                         lia_reference_exact_sha256({REFERENCE_ARGS}){})",
                    unavailable_error(required)
                )
            }
            Self::Field { field } => field_result(field, params, "sha256", required)?,
            Self::Fields { fields } => tuple_result(fields, params, "sha256", required)?,
            Self::FieldPaths { paths } => field_paths_result(paths, params, "sha256", required)?,
            Self::Time { interval } => return Ok(interval.digest(&interval.label(false), false)),
            Self::LocalTime { interval } => return Ok(interval.digest(&interval.label(true), true)),
            Self::Pattern { pattern } => {
                bind_pattern(pattern, params)?;
                let reference_digest = format!("lia_reference_pattern_sha256({REFERENCE_ARGS}, ?)");
                let reference_digest = if required {
                    format!("coalesce({reference_digest}{})", unavailable_error(true))
                } else {
                    reference_digest
                };
                format!(
                    "nullif(CASE WHEN records.raw_message IS NOT NULL
                        THEN lia_pattern_sha256(records.raw_message, ?)
                        ELSE {reference_digest} END, '')"
                )
            }
        };
        // A captured prefix cannot prove equality of complete records.
        Ok(format!("CASE WHEN NOT records.truncated THEN {digest} END"))
    }

    fn needs_original(&self) -> Option<String> {
        if !self.uses_payload() {
            return None;
        }
        let extra = match self {
            Self::Normalized => "AND records.normalized_sha256 IS NULL",
            _ => "",
        };
        let parsed = if self.uses_fields() {
            format!("AND NOT {KNOWN_UNPARSED}")
        } else {
            String::new()
        };
        Some(format!(
            "(records.raw_message IS NULL AND NOT records.truncated {extra} {parsed})"
        ))
    }

    fn preview_expression(&self, params: &mut Vec<Param>) -> Result<String> {
        Ok(match self {
            Self::Normalized => {
                format!("lia_reference_normalize({}, sources.options)", preview(520))
            }
            Self::Exact => preview(513),
            Self::Field { field } => field_result(field, params, "preview", false)?,
            Self::Fields { fields } => tuple_result(fields, params, "preview", false)?,
            Self::FieldPaths { paths } => field_paths_result(paths, params, "preview", false)?,
            Self::Time { interval } => interval.label(false),
            Self::LocalTime { interval } => interval.label(true),
            Self::Pattern { pattern } => {
                bind_pattern(pattern, params)?;
                format!(
                    "CASE WHEN records.raw_message IS NOT NULL
                          THEN lia_pattern_preview(records.raw_message, ?, 513::BIGINT)
                          ELSE lia_reference_pattern_preview({REFERENCE_ARGS}, ?, 513::BIGINT)
                     END"
                )
            }
        })
    }
}

impl Search {
    pub(crate) fn restrict_classification(
        &mut self,
        extra: Option<Vec<RecordStatus>>,
    ) -> Result<()> {
        if let Some(extra) = extra {
            ensure!(
                extra.len() <= RecordStatus::ALL.len(),
                "Choose up to four classification statuses"
            );
            let intact = self.classification.as_deref().unwrap_or(&RecordStatus::ALL);
            self.classification = Some(
                RecordStatus::ALL
                    .into_iter()
                    .filter(|status| intact.contains(status) && extra.contains(status))
                    .collect(),
            );
        }
        Ok(())
    }

    /// Record the exact selector used to make a decision or export a result.
    pub(crate) fn audit_scope(&self) -> Result<Value> {
        let mut scope = serde_json::to_value(self)?;
        let Some(predicate) = &self.predicate else {
            return Ok(scope);
        };
        let needs_exact = Cell::new(false);
        let canonical = predicate.map_fields(
            |field| {
                let exact = field.canonical()?;
                if !needs_exact.get() {
                    let decoded: Value = serde_json::from_str(&exact)?;
                    needs_exact.set(
                        field.exact.is_some()
                            || has_unsafe_json_integer(&field.decoded)
                            || serde_json::to_string(&decoded)? != exact,
                    );
                }
                Ok(exact)
            },
            |input| {
                needs_exact.set(true);
                canonical_json_operand(input)
            },
        )?;
        if needs_exact.get() {
            let fields = scope
                .as_object_mut()
                .context("Search scope must be an object")?;
            fields.remove("where");
            fields.insert("canonical_where".into(), serde_json::to_value(canonical)?);
        }
        Ok(scope)
    }

    fn restore_canonical_where(&mut self, canonical: Option<Predicate<String>>) -> Result<()> {
        if let Some(canonical) = canonical {
            ensure!(
                self.predicate.is_none(),
                "Search scope must use either where or canonical_where"
            );
            ensure!(
                serde_json::to_vec(&canonical)?.len() <= MAX_PREDICATE_SPEC_BYTES,
                "Compound selector exceeds {MAX_PREDICATE_SPEC_BYTES} bytes"
            );
            self.predicate = Some(canonical.map_fields(
                |value| FieldOperand::from_canonical(value),
                |_| anyhow::bail!("Copy canonical_where with its existing value operands"),
            )?);
        }
        Ok(())
    }

    pub(crate) fn within_bucket(mut self, group: GroupScope) -> Result<Self> {
        ensure!(
            self.can_add_bucket(),
            "At most {MAX_GROUP_SCOPES} group predicates may be combined"
        );
        if self.group.is_none() {
            self.group = Some(group);
        } else {
            self.group_filters.push(group);
        }
        Ok(self)
    }

    pub(crate) fn can_add_bucket(&self) -> bool {
        self.group_scope_count() < MAX_GROUP_SCOPES
    }

    fn group_scope_count(&self) -> usize {
        usize::from(self.group.is_some()) + self.group_filters.len()
    }

    fn group_scopes(&self) -> impl Iterator<Item = &GroupScope> {
        self.group.iter().chain(&self.group_filters)
    }

    pub(crate) fn add_predicate(&mut self, extra: Option<Predicate>) {
        if let Some(extra) = extra {
            self.predicate = Some(match self.predicate.take() {
                Some(prior) => Predicate::And {
                    terms: vec![prior, extra],
                },
                None => extra,
            });
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_none()
            && self.source.is_none()
            && self.id.is_none()
            && self.from.is_none()
            && self.to.is_none()
            && self.local_from.is_none()
            && self.local_to.is_none()
            && self.group_scope_count() == 0
            && self.predicate.is_none()
            && self.classification.as_ref().is_none_or(|statuses| {
                RecordStatus::ALL
                    .iter()
                    .all(|status| statuses.contains(status))
            })
    }

    fn uses_content(&self) -> bool {
        self.text.is_some()
            || self.group_scopes().any(|group| group.mode.uses_payload())
            || self.predicate.is_some()
    }

    fn uses_fields(&self) -> bool {
        self.group_scopes().any(|scope| scope.mode.uses_fields())
            || self.predicate.as_ref().is_some_and(Predicate::uses_fields)
    }

    fn date_bounds(&self) -> Result<DateBounds> {
        let bound = |field: &str, value: Option<&str>| {
            value.map(DateTime::parse_from_rfc3339).transpose().map_err(|_| {
                anyhow::anyhow!(
                    "Invalid arguments: {field} requires RFC3339 with a known offset or Z. \
                     For offsetless times use local_from/local_to and one source ID. Do not guess an offset."
                )
            })
        };
        let from = bound("from", self.from.as_deref())?;
        let to = bound("to", self.to.as_deref())?;
        if let (Some(from), Some(to)) = (from, to) {
            ensure!(from < to, "Invalid arguments: from must precede to");
        }
        Ok((
            from.map(|value| value.to_utc()),
            to.map(|value| value.to_utc()),
        ))
    }

    fn uses_local_chronology(&self, explicitly_local: bool) -> bool {
        explicitly_local
            || self.local_from.is_some()
            || self.local_to.is_some()
            || self
                .group_scopes()
                .any(|group| matches!(group.mode, GroupMode::LocalTime { .. }))
    }

    fn uses_utc_chronology(&self, explicitly_utc: bool) -> bool {
        explicitly_utc
            || self.from.is_some()
            || self.to.is_some()
            || self
                .group_scopes()
                .any(|group| matches!(group.mode, GroupMode::Time { .. }))
    }

    fn group_uses_local_clock(&self, mode: &GroupMode) -> Result<bool> {
        // Non-time buckets inherit the selector's clock for first/last seen and coverage.
        let local = self.uses_local_chronology(matches!(mode, GroupMode::LocalTime { .. }));
        self.local_bounds(local, matches!(mode, GroupMode::Time { .. }))?;
        Ok(local)
    }

    pub(crate) fn local_bounds(
        &self,
        explicitly_local: bool,
        utc_timeline: bool,
    ) -> Result<LocalBounds> {
        if !self.uses_local_chronology(explicitly_local) {
            return Ok((None, None));
        }
        ensure!(self.source.is_some(), MISSING_LOCAL_SOURCE);
        ensure!(
            !self.uses_utc_chronology(utc_timeline),
            "Invalid arguments: use source-local time or UTC time in one selector. Remove UTC bounds, grouping or sorting to use source-local time."
        );
        let from = self
            .local_from
            .as_deref()
            .map(parse_local_bound)
            .transpose()?;
        let to = self
            .local_to
            .as_deref()
            .map(parse_local_bound)
            .transpose()?;
        if let (Some(from), Some(to)) = (from, to) {
            ensure!(
                from < to,
                "Invalid arguments: local_from must precede local_to"
            );
        }
        Ok((from, to))
    }

    fn source_predicate(&self, params: &mut Vec<Param>) -> Result<String> {
        let mut parts = vec!["TRUE".to_owned()];
        if self.source.is_none() && self.id.is_none() {
            parts.push(CURRENT_SOURCE.into());
        }
        for (value, column) in [(self.source, "source_id"), (self.id, "records.id")] {
            if let Some(value) = value {
                ensure!(value > 0, "record and source IDs must be positive");
                parts.push(format!("{column} = ?"));
                params.push(Param::BigInt(value));
            }
        }
        if self.classification.is_some() {
            parts.push(
                self.classified_ids
                    .as_ref()
                    .context(
                        "Classification selector has not been resolved against saved decisions",
                    )?
                    .predicate(params),
            );
        }
        Ok(parts.join(" AND "))
    }

    fn metadata_predicate(&self, params: &mut Vec<Param>, timeline: bool) -> Result<String> {
        self.metadata_for_order(
            params,
            if timeline {
                RecordOrder::Utc
            } else {
                RecordOrder::Id
            },
        )
    }

    pub(crate) fn metadata_for_order(
        &self,
        params: &mut Vec<Param>,
        order: RecordOrder,
    ) -> Result<String> {
        let mut parts = vec![self.source_predicate(params)?];
        if let Some((column, _)) = order.clock_columns() {
            parts.push(format!("{column} IS NOT NULL"));
        }
        let local_bounds =
            self.local_bounds(order == RecordOrder::Local, order == RecordOrder::Utc)?;
        append_time_bounds(&mut parts, params, self.date_bounds()?, local_bounds);
        Ok(parts.join(" AND "))
    }

    pub(crate) fn predicate(
        &self,
        params: &mut Vec<Param>,
        timeline: bool,
        require_original: bool,
    ) -> Result<String> {
        let metadata = self.metadata_predicate(params, timeline)?;
        self.with_content_predicate(params, metadata, require_original)
    }

    /// Keep undated rows inside the non-time filters so a timeline can count them separately.
    pub(crate) fn timeline_predicate(
        &self,
        params: &mut Vec<Param>,
        local: bool,
    ) -> Result<String> {
        let local_bounds = self.local_bounds(local, !local)?;
        let source = self.source_predicate(params)?;
        let mut dates = Vec::new();
        append_time_bounds(&mut dates, params, self.date_bounds()?, local_bounds);
        let metadata = if dates.is_empty() {
            source
        } else {
            let axis = if local {
                "local_timestamp"
            } else {
                "normalized_timestamp"
            };
            format!(
                "({source}) AND ({axis} IS NULL OR ({}))",
                dates.join(" AND ")
            )
        };
        self.with_content_predicate(params, metadata, false)
    }

    fn with_content_predicate(
        &self,
        params: &mut Vec<Param>,
        metadata: String,
        require_original: bool,
    ) -> Result<String> {
        let mut content = Vec::new();
        if let Some(text) = &self.text {
            ensure!(
                !text.is_empty() && text.len() <= 4096,
                "search text must be 1–4096 bytes"
            );
            content.push(text_match(text, params, require_original));
        }
        ensure!(
            self.group_scope_count() <= MAX_GROUP_SCOPES,
            "At most {MAX_GROUP_SCOPES} group predicates may be combined"
        );
        for group in self.group_scopes() {
            ensure!(
                group.key_sha256.len() == 64
                    && group
                        .key_sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit()),
                "group key must be a SHA-256 digest"
            );
            content.push(format!(
                "{} = ?",
                group.mode.digest(params, require_original)?
            ));
            params.push(Param::Text(group.key_sha256.to_ascii_lowercase()));
        }
        if let Some(predicate) = &self.predicate {
            content.push(predicate.sql(params, require_original)?);
        }
        // The content reader must never see rows outside the indexed scope.
        if !content.is_empty() {
            return Ok(format!(
                "CASE WHEN ({metadata}) THEN ({}) ELSE false END",
                content.join(" AND ")
            ));
        }
        Ok(metadata)
    }

    fn truncated_candidates(&self, conn: &Connection, sort: RecordOrder) -> Result<i64> {
        let mut params = Vec::new();
        let metadata = self.metadata_for_order(&mut params, sort)?;
        Ok(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM} WHERE records.truncated AND ({metadata})"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unparsed_candidates(&self, conn: &Connection, sort: RecordOrder) -> Result<i64> {
        let mut params = Vec::new();
        let metadata = self.metadata_for_order(&mut params, sort)?;
        Ok(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM} WHERE ({metadata})
                 AND NOT records.truncated AND {KNOWN_UNPARSED}"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unavailable_candidates(
        &self,
        conn: &Connection,
        sort: RecordOrder,
        group_mode: Option<&GroupMode>,
    ) -> Result<i64> {
        let mut required = Vec::new();
        if self.text.is_some() {
            required.push("records.raw_message IS NULL".to_owned());
        }
        required.extend(
            self.predicate
                .as_ref()
                .map(|predicate| predicate.needs_original().to_owned()),
        );
        required.extend(
            self.group_scopes()
                .map(|scope| &scope.mode)
                .chain(group_mode)
                .filter_map(GroupMode::needs_original),
        );
        if required.is_empty() {
            return Ok(0);
        }

        // Candidates can be counted from index metadata. Check each relevant
        // original once rather than replaying the text or group selector.
        let mut params = Vec::new();
        let metadata = self.metadata_for_order(&mut params, sort)?;
        Ok(conn.query_row(
            &format!(
                "WITH required_originals AS (
                   SELECT source_id, count(*) AS candidates FROM {RECORDS_FROM}
                   WHERE ({metadata}) AND ({})
                   GROUP BY source_id
                 )
                 SELECT coalesce(sum(candidates) FILTER (WHERE NOT ({SOURCE_AVAILABLE})), 0)::BIGINT
                 FROM required_originals JOIN sources ON sources.id = required_originals.source_id",
                required.join(" OR "),
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?)
    }

    fn unknown_timestamps(&self, conn: &Connection, timeline: bool) -> Result<i64> {
        let (unknown, _) = self.utc_omission_counts(conn, timeline)?;
        Ok(unknown)
    }

    // Count candidates before time and content filters. A missing UTC timestamp
    // prevents testing a UTC window even if a source-local clock is available.
    fn utc_omission_counts(&self, conn: &Connection, timeline: bool) -> Result<(i64, i64)> {
        if !self.uses_utc_chronology(timeline) {
            return Ok((0, 0));
        }
        let mut params = Vec::new();
        let source_scope = self.source_predicate(&mut params)?;
        Ok(conn.query_row(
            &format!(
                "SELECT count(*), count(local_timestamp) FROM {RECORDS_FROM}
                 WHERE ({source_scope}) AND normalized_timestamp IS NULL"
            ),
            params_from_iter(params),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    fn unknown_local_timestamps(
        &self,
        conn: &Connection,
        explicitly_local: bool,
    ) -> Result<Option<i64>> {
        if !self.uses_local_chronology(explicitly_local) {
            return Ok(None);
        }
        let source = self.source.context(MISSING_LOCAL_SOURCE)?;
        let known: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sources WHERE id = ?)",
            [source],
            |row| row.get(0),
        )?;
        ensure!(known, "Unknown indexed source {source}");
        let mut params = Vec::new();
        let source_scope = self.source_predicate(&mut params)?;
        Ok(Some(conn.query_row(
            &format!(
                "SELECT count(*) FROM {RECORDS_FROM}
                 WHERE ({source_scope}) AND local_timestamp IS NULL"
            ),
            params_from_iter(params),
            |row| row.get(0),
        )?))
    }
}

pub(crate) fn parse_local_bound(value: &str) -> Result<NaiveDateTime> {
    const FORMAT_HINT: &str =
        "Invalid arguments: use an offsetless local time YYYY-MM-DDTHH:MM:SS[.fffffffff]";
    let bytes = value.as_bytes();
    ensure!(
        (19..=29).contains(&bytes.len())
            && bytes[..19]
                .iter()
                .enumerate()
                .all(|(index, byte)| match index {
                    4 | 7 => *byte == b'-',
                    10 => *byte == b'T',
                    13 | 16 => *byte == b':',
                    _ => byte.is_ascii_digit(),
                })
            && (bytes.len() == 19
                || (bytes.len() >= 21
                    && bytes[19] == b'.'
                    && bytes[20..].iter().all(u8::is_ascii_digit))),
        FORMAT_HINT
    );
    let timestamp =
        NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").context(FORMAT_HINT)?;
    ensure!(
        timestamp.nanosecond() < 1_000_000_000,
        "Invalid arguments: local time does not support leap seconds"
    );
    Ok(timestamp)
}

struct DiagnosticTarget {
    field: reference::DiagnosticField,
    role: &'static str,
    term: String,
}

fn diagnostic_predicates(
    predicate: &Predicate<String>,
    term: String,
    targets: &mut Vec<DiagnosticTarget>,
) -> Result<()> {
    match predicate {
        Predicate::Field {
            field, path, value, ..
        } => targets.push(DiagnosticTarget {
            field: reference::DiagnosticField {
                target: reference::FieldTarget::new(field.as_deref(), path.as_deref())?,
                expected: value.clone(),
            },
            role: "predicate",
            term,
        }),
        Predicate::And { terms } | Predicate::Or { terms } => {
            for (index, part) in terms.iter().enumerate() {
                diagnostic_predicates(part, format!("{term}/terms/{index}"), targets)?;
            }
        }
        Predicate::Not { term: part } => {
            diagnostic_predicates(part, format!("{term}/term"), targets)?;
        }
        _ => {}
    }
    Ok(())
}

fn diagnostic_group(
    mode: &GroupMode,
    role: &'static str,
    term: &str,
    targets: &mut Vec<DiagnosticTarget>,
) -> Result<()> {
    let (names, paths) = match mode {
        GroupMode::Field { field } => (std::slice::from_ref(field), false),
        GroupMode::Fields { fields } => (fields.as_slice(), false),
        GroupMode::FieldPaths { paths } => (paths.as_slice(), true),
        _ => return Ok(()),
    };
    for name in names {
        targets.push(DiagnosticTarget {
            field: reference::DiagnosticField {
                target: reference::FieldTarget::new(
                    (!paths).then_some(name),
                    paths.then_some(name),
                )?,
                expected: None,
            },
            role,
            term: term.to_owned(),
        });
    }
    Ok(())
}

struct DiagnosticSource {
    id: i64,
    path: String,
    size: u64,
    mtime: Option<i64>,
    compressed: bool,
    sha256: String,
    identity: String,
    format: String,
    options: String,
    headers: String,
}

#[derive(Default)]
struct DiagnosticObservations {
    present: usize,
    equal: usize,
    types: BTreeSet<&'static str>,
    matches: Vec<i64>,
}

struct DiagnosticSample {
    id: i64,
    declared: Option<Vec<String>>,
    fields: Vec<DiagnosticObservations>,
    examined: usize,
    evaluated: usize,
    parse_failed: usize,
    unavailable: usize,
    skipped: usize,
    more: bool,
}

impl DiagnosticSample {
    fn exhaustive(&self) -> bool {
        !self.more && self.examined == self.evaluated
    }

    fn description(&self) -> Value {
        json!({"source_id":self.id,"sampled_records":self.examined,"evaluated_records":self.evaluated,
               "parse_failed_records":self.parse_failed,"original_unavailable_records":self.unavailable,
               "skipped_records":self.skipped,"more_records":self.more,"declared_schema":self.declared.is_some(),
               "inspect_schema":{"tool":"lia_sources","arguments":{"source":self.id,"schema":true}}})
    }
}

fn diagnostic_sources(conn: &Connection, search: &Search) -> Result<Vec<DiagnosticSource>> {
    let (scope, params) = if let Some(source) = search.source {
        ("sources.id=?", vec![Param::BigInt(source)])
    } else if let Some(id) = search.id {
        (
            "sources.id=(SELECT source_id FROM records WHERE id=?)",
            vec![Param::BigInt(id)],
        )
    } else {
        (CURRENT_SOURCE, Vec::new())
    };
    let mut statement = conn.prepare(&format!(
        "SELECT id,path,byte_size,modified_unix_ns,compressed,sha256,coalesce(file_identity,''),format,
                CASE WHEN strlen(options)<=131072 THEN options ELSE '' END,
                CASE WHEN strlen(headers)<=131072 THEN headers ELSE '' END
         FROM sources WHERE ({scope}) AND records>0 ORDER BY id DESC LIMIT {}",
        DIAGNOSTIC_SOURCES + 1,
    ))?;
    let sources = statement
        .query_map(params_from_iter(params), |row| {
            Ok(DiagnosticSource {
                id: row.get(0)?,
                path: row.get(1)?,
                size: row.get(2)?,
                mtime: row.get(3)?,
                compressed: row.get(4)?,
                sha256: row.get(5)?,
                identity: row.get(6)?,
                format: row.get(7)?,
                options: row.get(8)?,
                headers: row.get(9)?,
            })
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    Ok(sources)
}

fn diagnostic_sample(
    conn: &Connection,
    scope: &str,
    mut params: Vec<Param>,
    source: &DiagnosticSource,
    fields: &[&reference::DiagnosticField],
) -> Result<DiagnosticSample> {
    use reference::{FIELD_SAMPLE_BYTES, FieldSample};
    params.push(Param::BigInt(source.id));
    let mut statement = conn.prepare(&format!(
        "WITH sampled_ids AS MATERIALIZED (
            SELECT records.id FROM {RECORDS_FROM} WHERE ({scope}) AND records.source_id=?
            ORDER BY records.id LIMIT {}
         )
         SELECT records.byte_offset,records.byte_length,records.truncated,
                {KNOWN_UNPARSED},
                records.raw_message IS NOT NULL,
                CASE WHEN strlen(records.raw_message)<={FIELD_SAMPLE_BYTES}
                     THEN records.raw_message END, records.id
         FROM sampled_ids JOIN records ON records.id=sampled_ids.id
         JOIN sources ON sources.id=records.source_id ORDER BY records.id",
        DIAGNOSTIC_RECORDS + 1,
    ))?;
    let parser =
        crate::ingest::ReferenceParser::new(&source.options, &source.format, &source.headers).ok();
    let declared =
        reference::declared_sample_fields(&source.format, &source.options, &source.headers)
            .ok()
            .flatten();
    let mut sample = DiagnosticSample {
        id: source.id,
        declared,
        fields: (0..fields.len())
            .map(|_| DiagnosticObservations::default())
            .collect(),
        examined: 0,
        evaluated: 0,
        parse_failed: 0,
        unavailable: 0,
        skipped: 0,
        more: false,
    };
    let mut cached = Vec::new();
    let mut originals = Vec::new();
    let mut original_ids = Vec::new();
    let mut rows = statement.query(params_from_iter(params))?;
    while let Some(row) = rows.next()? {
        if sample.examined == DIAGNOSTIC_RECORDS {
            sample.more = true;
            break;
        }
        sample.examined += 1;
        let truncated = row.get::<_, bool>(2)?;
        let failed = row.get::<_, bool>(3)?;
        let has_cache = row.get::<_, bool>(4)?;
        let raw: Option<String> = row.get(5)?;
        let id: i64 = row.get(6)?;
        let observation = if truncated {
            FieldSample::Limited
        } else if failed {
            FieldSample::ParseFailed
        } else if let Some(raw) = raw {
            parser.as_ref().map_or(FieldSample::ParseFailed, |parser| {
                reference::field_sample(parser, &raw)
            })
        } else if has_cache {
            FieldSample::Limited
        } else {
            originals.push((row.get(0)?, row.get(1)?));
            original_ids.push(id);
            continue;
        };
        cached.push((id, observation));
    }
    if let Some(parser) = &parser {
        cached.extend(
            original_ids
                .into_iter()
                .zip(reference::sample_original_fields(
                    reference::FieldSampleSource {
                        path: &source.path,
                        size: source.size,
                        mtime: source.mtime,
                        compressed: source.compressed,
                        sha256: &source.sha256,
                        identity: &source.identity,
                    },
                    parser,
                    &originals,
                )?),
        );
    } else {
        sample.parse_failed += originals.len();
    }
    for (id, record) in cached {
        match record {
            FieldSample::ParseFailed => sample.parse_failed += 1,
            FieldSample::OriginalUnavailable => sample.unavailable += 1,
            FieldSample::Limited => sample.skipped += 1,
            FieldSample::Parsed(value) => {
                sample.evaluated += 1;
                for (data, field) in sample.fields.iter_mut().zip(fields) {
                    let observed = field.observe(&value);
                    if let Some(observed) = observed {
                        data.present += 1;
                        data.equal += usize::from(observed.equal);
                        if observed.equal {
                            data.matches.push(id);
                        }
                        data.types.insert(observed.kind);
                    }
                }
            }
        }
    }
    Ok(sample)
}

fn diagnostic_item(
    target: &DiagnosticTarget,
    index: usize,
    sources: &[DiagnosticSample],
    more_sources: bool,
    exact_no_matches: bool,
) -> Value {
    let field = &target.field;
    let expected = field.expected_type();
    let mut observed = BTreeSet::new();
    let mut declared = BTreeSet::new();
    let mut present = 0;
    let mut equal = 0;
    let mut sources_with_records = 0;
    let mut unavailable = false;
    let mut exhaustive = !more_sources;
    let mut fixed_or_exhaustive = !more_sources;
    for source in sources.iter().filter(|source| source.examined != 0) {
        sources_with_records += 1;
        let data = &source.fields[index];
        present += data.present;
        equal += data.equal;
        observed.extend(data.types.iter().copied());
        if let Some(kind) = source
            .declared
            .as_deref()
            .and_then(|fields| field.declared_type(fields))
        {
            declared.insert(kind);
        }
        unavailable |= source.unavailable > 0 || source.parse_failed > 0;
        exhaustive &= source.exhaustive();
        fixed_or_exhaustive &= source.declared.is_some() || source.exhaustive();
    }
    let has_field = present > 0 || !declared.is_empty();
    let has_type = expected.is_some_and(|kind| observed.contains(kind) || declared.contains(kind));
    let status = if sources_with_records == 0 && !more_sources {
        "no_scope_records"
    } else if !has_field && fixed_or_exhaustive {
        "field_missing"
    } else if expected.is_some() && has_field && !has_type && fixed_or_exhaustive {
        "type_mismatch"
    } else if equal > 0 {
        "value_observed"
    } else if has_type && (exhaustive || exact_no_matches) {
        "no_matching_value"
    } else if expected.is_none() && has_field {
        "field_present"
    } else if unavailable {
        "evaluation_unavailable"
    } else if has_type {
        "type_observed"
    } else {
        "schema_unknown"
    };
    let mut item = json!({"field":field.target.name,"field_path":field.target.path.is_some(),"role":target.role,"term":target.term,
           "status":status,"expected_type":expected,"observed_types":observed,"declared_types":declared,
           "sampled_present_records":present,"sampled_matching_records":equal});
    if equal > 0 {
        let refs = sources
            .iter()
            .flat_map(|source| &source.fields[index].matches)
            .take(3)
            .map(|id| format!("E{id}"))
            .collect::<Vec<_>>();
        item["sampled_matching_refs"] = json!(refs);
    }
    item
}

// A key such as "/a/b" may itself be stored at the top level. Observe
// both interpretations against the same sample without changing the query.
fn alternate_target(target: &DiagnosticTarget) -> Option<DiagnosticTarget> {
    let name = target.field.target.name.as_str();
    if !name.starts_with('/') {
        return None;
    }
    let is_path = target.field.target.path.is_some();
    let alternative =
        reference::FieldTarget::new(is_path.then_some(name), (!is_path).then_some(name)).ok()?;
    Some(DiagnosticTarget {
        field: reference::DiagnosticField {
            target: alternative,
            expected: target.field.expected.clone(),
        },
        role: target.role,
        term: target.term.clone(),
    })
}

pub(crate) fn field_diagnostics(
    conn: &Connection,
    search: &Search,
    grouping: Option<&GroupMode>,
    order: RecordOrder,
    exact_no_matches: bool,
) -> Result<Option<Value>> {
    let mut targets = Vec::new();
    if let Some(predicate) = search
        .predicate
        .as_ref()
        .filter(|predicate| predicate.uses_fields())
    {
        let canonical = predicate.map_fields(FieldOperand::canonical, canonical_json_operand)?;
        diagnostic_predicates(&canonical, "/where".to_owned(), &mut targets)?;
    }
    if let Some(mode) = grouping {
        diagnostic_group(mode, "grouping", "/grouping", &mut targets)?;
    }
    for (index, scope) in search.group_scopes().enumerate() {
        diagnostic_group(
            &scope.mode,
            "within",
            &format!("/within/{index}"),
            &mut targets,
        )?;
    }
    if targets.is_empty() {
        return Ok(None);
    }
    let more_fields = targets.len() > DIAGNOSTIC_FIELDS;
    targets.truncate(DIAGNOSTIC_FIELDS);
    let alternatives = targets
        .iter()
        .enumerate()
        .filter_map(|(i, target)| Some((i, alternate_target(target)?)))
        .collect::<Vec<_>>();
    let fields = targets
        .iter()
        .chain(alternatives.iter().map(|(_, target)| target))
        .map(|target| &target.field)
        .collect::<Vec<_>>();
    let candidates = diagnostic_sources(conn, search)?;
    let more_sources = candidates.len() > DIAGNOSTIC_SOURCES;
    let mut params = Vec::new();
    let metadata = search.metadata_for_order(&mut params, order)?;
    let samples = candidates
        .iter()
        .take(DIAGNOSTIC_SOURCES)
        .map(|source| diagnostic_sample(conn, &metadata, params.clone(), source, &fields))
        .collect::<Result<Vec<_>>>()?;
    // An overall zero proves anything about a leaf only when that leaf is the
    // entire content selector. Compound and grouped terms are observed alone.
    let exact_no_matches = exact_no_matches
        && !grouping.is_some_and(GroupMode::uses_fields)
        && matches!(&search.predicate, Some(Predicate::Field { .. }))
        && search.group_scope_count() == 0
        && search.text.is_none();
    let mut items = targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            diagnostic_item(target, index, &samples, more_sources, exact_no_matches)
        })
        .collect::<Vec<_>>();
    for (offset, (index, target)) in alternatives.iter().enumerate() {
        let mut other = diagnostic_item(
            target,
            targets.len() + offset,
            &samples,
            more_sources,
            false,
        );
        if other["sampled_present_records"] == 0 && target.field.target.path.is_none() {
            continue;
        }
        let name = &target.field.target.name;
        let item = &mut items[*index];
        let (literal, pointer) = (json!({"field":name}), json!({"path":name}));
        let (selected, alternative) = if target.field.target.path.is_some() {
            (literal, pointer)
        } else {
            (pointer, literal)
        };
        item["selector"] = selected;
        other["selector"] = alternative;
        item["alternative"] = other;
        item["guidance"] = json!(
            "field uses the literal top-level key. path follows a JSON Pointer. Only the selected interpretation was used. Check the matching records before citing the count."
        );
    }
    let sources = samples
        .iter()
        .map(DiagnosticSample::description)
        .collect::<Vec<_>>();
    Ok(Some(
        json!({"items":items,"sources":sources,"more_sources":more_sources,"more_fields":more_fields,
                   "sample_scope":"indexed_source_time_and_classification_before_content_filter",
                   "guidance":"Field diagnostics sample individual fields. Use the main result for the count and completeness of the full selector."}),
    ))
}

/// DuckDB may rewrite two row comparisons into an unsupported struct
/// BETWEEN. Use scalar comparisons on both clocks, including cache windows.
pub(crate) fn append_time_bounds(
    parts: &mut Vec<String>,
    params: &mut Vec<Param>,
    (from, to): DateBounds,
    (local_from, local_to): LocalBounds,
) {
    // TIMESTAMP is zone-free. Encode local calendar components as-is.
    for (column, fraction, lower, upper) in [
        (
            "normalized_timestamp",
            "normalized_submicro_ns",
            from.map(|t| t.naive_utc()),
            to.map(|t| t.naive_utc()),
        ),
        ("local_timestamp", "local_submicro_ns", local_from, local_to),
    ] {
        for (bound, strict, comparison) in [(lower, ">", ">="), (upper, "<", "<")] {
            let Some(bound) = bound else { continue };
            let timestamp =
                Param::Timestamp(TimeUnit::Microsecond, bound.and_utc().timestamp_micros());
            let remainder = (bound.nanosecond() % 1000) as i16;
            if remainder == 0 {
                parts.push(format!("{column} {comparison} ?"));
                params.push(timestamp);
            } else {
                parts.push(format!(
                    "({column} {strict} ? OR ({column} = ? AND {fraction} {comparison} ?))"
                ));
                params.extend([timestamp.clone(), timestamp, Param::SmallInt(remainder)]);
            }
        }
    }
}

fn timestamp_label(micros: &str, remainder: &str) -> String {
    clock_label(micros, remainder, false)
}

fn clock_label(micros: &str, remainder: &str, local: bool) -> String {
    let suffix = if local { "" } else { " || 'Z'" };
    format!(
        "(strftime({micros}, '%Y-%m-%dT%H:%M:%S.%f')
          || CASE WHEN {remainder} > 0 THEN lpad(CAST({remainder} AS VARCHAR), 3, '0') ELSE '' END{suffix})"
    )
}

pub(crate) fn citation_times(conn: &Connection, ids: &[i64]) -> Result<HashMap<i64, Value>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let params = vec!["?"; ids.len()].join(",");
    let timestamp = timestamp_label("normalized_timestamp", "normalized_submicro_ns");
    let local = clock_label("local_timestamp", "local_submicro_ns", true);
    let mut statement = conn.prepare(&format!(
        "SELECT id, {timestamp}, original_timestamp, {local}, source_id FROM records WHERE id IN ({params})"
    ))?;
    Ok(statement
        .query_map(params_from_iter(ids.iter()), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                json!({
                    "timestamp":row.get::<_, Option<String>>(1)?,
                    "original_timestamp":row.get::<_, Option<String>>(2)?,
                    "local_timestamp":row.get::<_, Option<String>>(3)?,
                    "source_id":row.get::<_, i64>(4)?,
                }),
            ))
        })?
        .collect::<duckdb::Result<HashMap<_, _>>>()?)
}

pub fn page(items: &mut Vec<Value>, limit: usize, offset: usize) -> Value {
    let truncated = items.len() > limit;
    items.truncate(limit);
    json!({"items": items, "truncated": truncated, "next_offset": truncated.then_some(offset + limit)})
}

fn check_page(limit: usize, offset: usize) -> Result<()> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "limit must be 1–{MAX_PAGE}"
    );
    ensure!(offset <= MAX_OFFSET, "offset must be at most {MAX_OFFSET}");
    Ok(())
}

#[cfg(test)]
pub fn records(
    conn: &Connection,
    search: &Search,
    limit: usize,
    offset: usize,
    timeline: bool,
) -> Result<Value> {
    records_page(conn, search, limit, offset, timeline, None)
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(crate) enum RecordOrder {
    #[serde(rename = "record_id", alias = "id")]
    Id,
    #[serde(rename = "timestamp")]
    Utc,
    #[serde(rename = "local_timestamp")]
    Local,
}

impl RecordOrder {
    fn clock_columns(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Id => None,
            Self::Utc => Some(("normalized_timestamp", "normalized_submicro_ns")),
            Self::Local => Some(("local_timestamp", "local_submicro_ns")),
        }
    }

    fn sql(self) -> String {
        if let Some((timestamp, remainder)) = self.clock_columns() {
            format!("{timestamp}, {remainder}, records.id")
        } else {
            "records.id".into()
        }
    }
}

fn add_record_frontier(
    predicate: &mut String,
    params: &mut Vec<Param>,
    id: i64,
    timestamp: Option<(i64, i64)>,
    order: RecordOrder,
) {
    if let (Some((micros, nanos)), Some((column, remainder))) = (timestamp, order.clock_columns()) {
        predicate.push_str(&format!(
            " AND row({column}, {remainder}, records.id) > row(?, ?, ?)"
        ));
        params.push(Param::Timestamp(TimeUnit::Microsecond, micros));
        params.push(Param::BigInt(nanos));
    } else {
        predicate.push_str(" AND records.id > ?");
    }
    params.push(Param::BigInt(id));
}

fn ordered_text_matches(
    conn: &Connection,
    search: &Search,
    metadata: &str,
    metadata_params: &[Param],
    sort: RecordOrder,
    generation: u64,
    page: Range<usize>,
) -> Result<Vec<i64>> {
    let order = sort.sql();
    let (position, fraction) = sort.clock_columns().unwrap_or(("NULL::TIMESTAMP", "0"));
    let wanted = page.len();
    let mut skip = page.start;
    let mut matched = Vec::with_capacity(wanted);
    let mut frontier = None;
    // Probe small, ordered metadata windows before invoking the content UDF.
    // A finite budget avoids repeated index scans for sparse or absent hits.
    let mut probed = 0;
    let mut chunk = page.end.min(EARLY_TEXT_CANDIDATES);
    while EARLY_TEXT_CANDIDATES - probed >= skip + wanted - matched.len() {
        reference::check_interrupted(generation)?;
        let mut filter = metadata.to_owned();
        let mut params = metadata_params.to_vec();
        if let Some((id, timestamp)) = frontier {
            add_record_frontier(&mut filter, &mut params, id, timestamp, sort);
        }
        let mut statement = conn.prepare(&format!(
            "SELECT records.id, epoch_us({position}), {fraction}
             FROM {RECORDS_FROM} WHERE {filter} ORDER BY {order} LIMIT {chunk}"
        ))?;
        let candidates = statement
            .query_map(params_from_iter(params), |row| {
                let micros: Option<i64> = row.get(1)?;
                let nanos: i64 = row.get(2)?;
                Ok((row.get::<_, i64>(0)?, micros.map(|micros| (micros, nanos))))
            })?
            .collect::<duckdb::Result<Vec<_>>>()?;
        let Some(last) = candidates.last().copied() else {
            return Ok(matched);
        };

        reference::check_interrupted(generation)?;
        let placeholders = vec!["?"; candidates.len()].join(", ");
        let (lowest, highest) = candidates
            .iter()
            .fold((last.0, last.0), |(lowest, highest), (id, _)| {
                (lowest.min(*id), highest.max(*id))
            });
        let mut params = vec![Param::BigInt(lowest), Param::BigInt(highest)];
        params.extend(candidates.iter().map(|(id, _)| Param::BigInt(*id)));
        // The CASE gate prevents optimizer filter reordering from evaluating
        // the volatile raw-content reader for records outside this window.
        let filter = search.with_content_predicate(
            &mut params,
            format!("records.id IN ({placeholders})"),
            false,
        )?;
        let mut statement = conn.prepare(&format!(
            "SELECT records.id FROM {RECORDS_FROM} WHERE records.id BETWEEN ? AND ? AND {filter}"
        ))?;
        let hits = statement
            .query_map(params_from_iter(params), |row| row.get(0))?
            .collect::<duckdb::Result<HashSet<i64>>>()?;
        for (id, _) in &candidates {
            if hits.contains(id) {
                if skip > 0 {
                    skip -= 1;
                } else {
                    matched.push(*id);
                    if matched.len() == wanted {
                        return Ok(matched);
                    }
                }
            }
        }
        if candidates.len() < chunk {
            return Ok(matched);
        }
        frontier = Some(last);
        probed += chunk;
        chunk = (chunk * 4).min(EARLY_TEXT_CANDIDATES - probed);
    }

    reference::check_interrupted(generation)?;
    let mut filter = metadata.to_owned();
    let mut params = metadata_params.to_vec();
    if let Some((id, timestamp)) = frontier {
        add_record_frontier(&mut filter, &mut params, id, timestamp, sort);
    }
    let filter = search.with_content_predicate(&mut params, filter, false)?;
    let remaining = wanted - matched.len();
    let mut statement = conn.prepare(&format!(
        "SELECT records.id FROM {RECORDS_FROM}
         WHERE {filter} ORDER BY {order} LIMIT {remaining} OFFSET {skip}"
    ))?;
    for id in statement.query_map(params_from_iter(params), |row| row.get::<_, i64>(0))? {
        matched.push(id?);
    }
    Ok(matched)
}

pub fn records_page(
    conn: &Connection,
    search: &Search,
    limit: usize,
    offset: usize,
    timeline: bool,
    after_id: Option<i64>,
) -> Result<Value> {
    let order = if timeline {
        RecordOrder::Utc
    } else {
        RecordOrder::Id
    };
    records_page_projected(conn, search, limit, offset, order, after_id, None)
}

pub(crate) fn records_page_projected(
    conn: &Connection,
    search: &Search,
    limit: usize,
    offset: usize,
    sort: RecordOrder,
    after_id: Option<i64>,
    projection: Option<&projection::Selection>,
) -> Result<Value> {
    if search.text.is_some() || search.predicate.is_some() {
        let generation = reference::read_generation();
        // The probes, projected rows and scope counters must see the same
        // index even if a source refresh commits on another connection.
        let tx = conn.unchecked_transaction()?;
        let page = records_page_inner(
            &tx,
            search,
            (limit, offset),
            sort,
            after_id,
            Some(generation),
            projection,
        )?;
        reference::check_interrupted(generation)?;
        tx.commit()?;
        return Ok(page);
    }
    records_page_inner(
        conn,
        search,
        (limit, offset),
        sort,
        after_id,
        None,
        projection,
    )
}

fn records_page_inner(
    conn: &Connection,
    search: &Search,
    page_size: (usize, usize),
    sort: RecordOrder,
    after_id: Option<i64>,
    generation: Option<u64>,
    projection: Option<&projection::Selection>,
) -> Result<Value> {
    let (limit, offset) = page_size;
    check_page(limit, offset)?;
    let mut params = Vec::new();
    let mut metadata = search.metadata_for_order(&mut params, sort)?;
    if let Some(id) = after_id {
        ensure!(id > 0, "The continuation record ID must be positive");
        ensure!(offset == 0, "Use an offset or a continuation record ID");
        let timestamp = if let Some((column, remainder)) = sort.clock_columns() {
            let cursor_source = if sort == RecordOrder::Local {
                search.source
            } else {
                None
            };
            Some(
                conn.query_row(
                    &format!(
                        "SELECT epoch_us({column}), {remainder}
                         FROM records WHERE id=? AND {column} IS NOT NULL
                         AND source_id=coalesce(?::BIGINT, source_id)"
                    ),
                    duckdb::params![id, cursor_source],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .with_context(|| {
                    format!("Record {id} has no indexed timestamp in this pagination scope")
                })?,
            )
        } else {
            None
        };
        add_record_frontier(&mut metadata, &mut params, id, timestamp, sort);
    }
    let order = sort.sql();
    let selected = if let Some(generation) = generation {
        let ids = ordered_text_matches(
            conn,
            search,
            &metadata,
            &params,
            sort,
            generation,
            offset..offset + limit + 1,
        )?;
        params = ids.iter().copied().map(Param::BigInt).collect();
        if ids.is_empty() {
            "SELECT NULL::BIGINT AS id WHERE false".to_owned()
        } else {
            let positions = vec!["(?)"; ids.len()].join(", ");
            format!("SELECT id FROM (VALUES {positions}) AS matched(id)")
        }
    } else {
        let filter = search.with_content_predicate(&mut params, metadata, false)?;
        format!(
            "SELECT records.id FROM {RECORDS_FROM}
             WHERE {filter} ORDER BY {order} LIMIT {} OFFSET {offset}",
            limit + 1
        )
    };
    let timestamp = timestamp_label("normalized_timestamp", "normalized_submicro_ns");
    let local_timestamp = clock_label("local_timestamp", "local_submicro_ns", true);
    let (raw, fields, fields_deferred) = if projection.is_some() {
        (
            "NULL::VARCHAR".to_owned(),
            "NULL::VARCHAR".to_owned(),
            "false".to_owned(),
        )
    } else if search.id.is_some() {
        (preview(2049), fields(), "false".to_owned())
    } else {
        let preview_fields = referenced_fields(&preview(FIELD_PREVIEW_BYTES));
        (
            preview(2049),
            format!(
                "CASE WHEN NOT {KNOWN_UNPARSED} AND records.byte_length <= {FIELD_PREVIEW_BYTES} THEN {preview_fields} END"
            ),
            format!("NOT {KNOWN_UNPARSED} AND records.byte_length > {FIELD_PREVIEW_BYTES}"),
        )
    };
    let projected = if let Some(selection) = projection {
        let spec = selection.spec()?;
        params.extend([Param::Text(spec.clone()), Param::Text(spec)]);
        let parser = "sources.format, sources.options, coalesce(sources.headers, ''), ?";
        format!(
            "CASE WHEN NOT {KNOWN_UNPARSED} AND NOT records.truncated THEN
               CASE WHEN records.raw_message IS NOT NULL THEN
                 lia_cached_projection(records.raw_message, {parser})
               ELSE lia_reference_projection({REFERENCE_ARGS}, {parser}) END
             END"
        )
    } else {
        "NULL::VARCHAR".to_owned()
    };
    if let Some(generation) = generation {
        reference::check_interrupted(generation)?;
    }
    let mut statement = conn.prepare(&format!(
        "WITH selected AS MATERIALIZED ({selected})
         SELECT records.id, source_id, path, start_line, end_line,
                {timestamp}, original_timestamp, {raw}, truncated, records.batch_id,
                LEFT({fields}, 4097), {fields_deferred}, records.parse_failed, records.malformed,
                {projected}, {local_timestamp}
         FROM {RECORDS_FROM} SEMI JOIN selected ON selected.id = records.id
         ORDER BY {order}",
    ))?;
    let mut rows = statement
        .query_map(params_from_iter(params), |row| {
            let parse_failed: bool = row.get(12)?;
            let malformed: bool = row.get(13)?;
            let truncated = row.get::<_, bool>(8)?;
            let mut item = json!({
                "id": row.get::<_, i64>(0)?,
                "source_id": row.get::<_, i64>(1)?,
                "path": row.get::<_, String>(2)?,
                "start_line": row.get::<_, i64>(3)?,
                "end_line": row.get::<_, i64>(4)?,
                "timestamp": row.get::<_, Option<String>>(5)?,
                "original_timestamp": row.get::<_, Option<String>>(6)?,
                "batch_id": row.get::<_, i64>(9)?,
                "parse_failed": malformed || parse_failed,
            });
            if let Some(local_timestamp) = row.get::<_, Option<String>>(15)? {
                item["local_timestamp"] = json!(local_timestamp);
            }
            if projection.is_some() {
                let data: Option<String> = row.get(14)?;
                let selected = match data {
                    Some(data) => serde_json::from_str(&data).map_err(|err| {
                        duckdb::Error::FromSqlConversionFailure(
                            14,
                            duckdb::types::Type::Text,
                            Box::new(err),
                        )
                    })?,
                    None if truncated => projection::unavailable("record_truncated"),
                    None if malformed || parse_failed => projection::unavailable("parse_failed"),
                    None => projection::unavailable("unavailable"),
                };
                projection::attach_projection(&mut item, selected);
            } else {
                let (raw, excerpt_truncated) = bounded(row.get(7)?, 2048);
                let (fields, fields_truncated) = bounded(row.get(10)?, 4096);
                item["raw_available"] = json!(raw.is_some());
                item["raw_truncated"] = json!(raw.is_some() && (truncated || excerpt_truncated));
                item["raw"] = json!(raw);
                item["parsed_fields"] = fields
                    .filter(|_| !fields_truncated)
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .unwrap_or(Value::Null);
                item["parsed_fields_truncated"] = json!(fields_truncated);
                item["parsed_fields_deferred"] = json!(row.get::<_, bool>(11)?);
            }
            Ok(item)
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    if let Some(generation) = generation {
        reference::check_interrupted(generation)?;
    }
    let truncated = if search.uses_content() {
        search.truncated_candidates(conn, sort)?
    } else {
        0
    };
    let unparsed = if search.uses_fields() {
        search.unparsed_candidates(conn, sort)?
    } else {
        0
    };
    let mut result = page(&mut rows, limit, offset);
    if projection.is_none() {
        result["preview_coverage"] = preview_coverage(&rows, "raw_available");
    }
    if after_id.is_some() || offset + limit > MAX_OFFSET {
        result["next_offset"] = Value::Null;
    }
    result["next_after_id"] = if result["truncated"] == true {
        rows.last().map_or(Value::Null, |row| row["id"].clone())
    } else {
        Value::Null
    };
    let (unknown_timestamps, local_only) =
        search.utc_omission_counts(conn, sort == RecordOrder::Utc)?;
    if sort == RecordOrder::Utc && local_only > 0 {
        let source = search.source.map_or_else(
            || "one explicit source ID from lia_sources per query".to_owned(),
            |id| format!("source={id}"),
        );
        result["timeline_guidance"] = json!(format!(
            "UTC sort excluded records with local time ({local_only} before time and content filters). \
             For a separate local timeline start a new query with {source} and sort=local_timestamp. \
             Use local_from/local_to only for known local bounds. Do not infer UTC or reuse UTC bounds or buckets."
        ));
    }
    with_completeness(
        conn,
        search,
        result,
        Omissions {
            truncated,
            unparsed,
            unavailable: search.unavailable_candidates(conn, sort, None)?,
            unknown_timestamps,
            unknown_local_timestamps: search
                .unknown_local_timestamps(conn, sort == RecordOrder::Local)?,
        },
    )
}

// Aggregate each clock with its submicrosecond part and a stable evidence
// reference. Physical endpoints must include undated rows. Ordering tuples by
// offset then ID keeps the endpoints independent of timestamp and insertion order.
fn clock_bounds_sql(filter: &str, per_source: bool) -> String {
    let from = if per_source { "records" } else { RECORDS_FROM };
    let label =
        |clock: &str, local| clock_label(&format!("{clock}[1]"), &format!("{clock}[2]"), local);
    let matches = format!(", array_to_string(min(id, {COUNT_REF_LIMIT}), ',') AS match_ids");
    let (endpoints, group, physical) = if per_source {
        (
            ", min(row(byte_offset, id, utc_clock, local_clock)) AS head,
               max(row(byte_offset, id, utc_clock, local_clock)) AS tail",
            "GROUP BY source_id",
            format!(
                ", {}, {}, {}, {}, head[2], tail[2]",
                label("head[3]", false),
                label("tail[3]", false),
                label("head[4]", true),
                label("tail[4]", true)
            ),
        )
    } else {
        (matches.as_str(), "", ", match_ids".to_owned())
    };
    format!(
        "WITH matches AS (
             SELECT source_id, records.id, records.byte_offset,
                 CASE WHEN normalized_timestamp IS NOT NULL THEN
                     row(normalized_timestamp, normalized_submicro_ns, records.id) END AS utc_clock,
                 CASE WHEN local_timestamp IS NOT NULL THEN
                     row(local_timestamp, local_submicro_ns, records.id) END AS local_clock
             FROM {from} WHERE {filter}
         ), bounds AS (
             SELECT count(*) AS total, count(utc_clock) AS utc_known, count(local_clock) AS local_known,
                 CASE WHEN min(source_id) = max(source_id) THEN min(source_id) END AS single_source,
                 min(utc_clock) AS utc_min, max(utc_clock) AS utc_max,
                 min(local_clock) AS local_min, max(local_clock) AS local_max {endpoints}
             FROM matches {group}
         )
         SELECT total, utc_known, local_known, single_source,
                {}, {}, utc_min[3], utc_max[3], {}, {}, local_min[3], local_max[3] {physical}
         FROM bounds",
        label("utc_min", false), label("utc_max", false),
        label("local_min", true), label("local_max", true),
    )
}

fn read_clock_bounds(row: &duckdb::Row<'_>, per_source: bool) -> duckdb::Result<Value> {
    let mut result = json!({});
    let source = row.get::<_, Option<i64>>(3)?;
    for (basis, count, start, endpoints) in [("utc", 1, 4, 12), ("local", 2, 8, 14)] {
        let known = row.get::<_, i64>(count)?;
        // Never report a single range spanning unrelated source-local clocks.
        if known == 0 || (basis == "local" && source.is_none()) {
            continue;
        }
        let mut values = json!({
            "known":known,
            "min":row.get::<_, String>(start)?,
            "max":row.get::<_, String>(start + 1)?,
            "min_ref":format!("E{}",row.get::<_, i64>(start + 2)?),
            "max_ref":format!("E{}",row.get::<_, i64>(start + 3)?),
        });
        if per_source {
            values["first_record_timestamp"] = json!(row.get::<_, Option<String>>(endpoints)?);
            values["last_record_timestamp"] = json!(row.get::<_, Option<String>>(endpoints + 1)?);
        } else if basis == "local" {
            values["source_id"] = json!(source);
        }
        result[basis] = values;
    }
    Ok(result)
}

pub(crate) fn indexed_source_bounds(conn: &Connection, sources: &[i64]) -> Result<Vec<Value>> {
    if sources.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; sources.len()].join(",");
    let filter = format!("source_id IN ({placeholders})");
    let sql = clock_bounds_sql(&filter, true);
    let mut statement = conn.prepare(&format!("{sql} ORDER BY single_source"))?;
    Ok(statement
        .query_map(params_from_iter(sources.iter()), |row| {
            let mut result = read_clock_bounds(row, true)?;
            result["source_id"] = json!(row.get::<_, i64>(3)?);
            result["records"] = json!(row.get::<_, i64>(0)?);
            flag_clock_edges(&mut result);
            if result.get("file_order_warnings").is_some() {
                // Both clocks share physical endpoints, including undated records.
                result["first_record_ref"] = json!(format!("E{}", row.get::<_, i64>(16)?));
                result["last_record_ref"] = json!(format!("E{}", row.get::<_, i64>(17)?));
            }
            Ok(result)
        })?
        .collect::<duckdb::Result<Vec<_>>>()?)
}

pub(crate) fn count_records(conn: &Connection, search: &Search) -> Result<Value> {
    count_with_literals(conn, search, None)
}

pub(crate) fn count_literal_patterns(
    conn: &Connection,
    search: &Search,
    patterns: &[String],
) -> Result<Value> {
    reference::validate_literal_patterns(patterns)?;
    count_with_literals(conn, search, Some(patterns))
}

fn count_with_literals(
    conn: &Connection,
    search: &Search,
    patterns: Option<&[String]>,
) -> Result<Value> {
    let mut params = Vec::new();
    let metadata = search.metadata_predicate(&mut params, false)?;
    let filter = search.with_content_predicate(&mut params, metadata, false)?;
    let sql = if let Some(patterns) = patterns {
        let mut mask = Vec::new();
        let mut aggregates = Vec::new();
        let mut pattern_params = Vec::new();
        for (index, pattern) in patterns.iter().enumerate() {
            let flag = 1_i64 << index;
            mask.push(format!("CASE WHEN contains(lower(records.raw_message), lower(?)) THEN {flag}::BIGINT ELSE 0::BIGINT END"));
            aggregates.push(format!("count(*) FILTER (WHERE (mask & {flag}) <> 0), min(id) FILTER (WHERE (mask & {flag}) <> 0)"));
            pattern_params.push(Param::Text(pattern.clone()));
        }
        pattern_params.push(Param::Text(serde_json::to_string(patterns)?));
        pattern_params.extend(params);
        params = pattern_params;
        // Keep only metadata and a bit mask per row in the scored relation.
        // Every returned pattern reads this same mask without revisiting the record.
        format!(
            "WITH scored AS MATERIALIZED (
                 SELECT records.id, normalized_timestamp, local_timestamp, records.truncated,
                     CASE WHEN records.truncated THEN NULL
                          WHEN records.raw_message IS NOT NULL THEN {}
                          ELSE lia_reference_literal_mask({REFERENCE_ARGS}, ?)
                     END AS mask
                 FROM {RECORDS_FROM} WHERE {filter}
             )
             SELECT count(*), count(normalized_timestamp), count(local_timestamp), {},
                    count(*) FILTER (WHERE mask IS NULL AND truncated),
                    count(*) FILTER (WHERE mask IS NULL AND NOT truncated)
             FROM scored",
            mask.join(" | "),
            aggregates.join(", ")
        )
    } else {
        clock_bounds_sql(&filter, false)
    };
    let (page, pattern_truncated, pattern_unavailable) = conn.query_row(
        &sql,
        params_from_iter(params),
        |row| {
            let count = row.get::<_, i64>(0)?;
            let utc = row.get::<_, i64>(1)?;
            let local = row.get::<_, i64>(2)?;
            let mut result = json!({"records":count,
                "with_utc_timestamp":utc,"without_utc_timestamp":count-utc,
                "with_local_timestamp":local,"without_local_timestamp":count-local});
            let mut omissions = (0_i64, 0_i64);
            if let Some(patterns) = patterns {
                let mut column = 3;
                let mut items = Vec::with_capacity(patterns.len());
                for pattern in patterns {
                    let id: Option<i64> = row.get(column + 1)?;
                    let mut item = json!({"pattern":pattern, "records":row.get::<_, i64>(column)?, "representative_id":id});
                    if let Some(id) = id {
                        item["ref"] = json!(format!("E{id}"));
                    }
                    items.push(item);
                    column += 2;
                }
                result["patterns"] = json!(items);
                omissions = (row.get(column)?, row.get(column + 1)?);
            } else {
                let bounds = read_clock_bounds(row, false)?;
                if bounds != json!({}) {
                    result["time_bounds"] = bounds;
                }
                // Unlike a field sample, these IDs satisfy the entire
                // selector, including time bounds and compound predicates.
                if count <= COUNT_REF_LIMIT {
                    let ids = row.get::<_, Option<String>>(12)?.unwrap_or_default();
                    result["matching_refs"] = json!(ids.split_terminator(',').map(|id| format!("E{id}")).collect::<Vec<_>>());
                }
            }
            Ok((result, omissions.0, omissions.1))
        },
    )?;
    let truncated = if search.uses_content() {
        search.truncated_candidates(conn, RecordOrder::Id)?
    } else {
        0
    };
    let unparsed = if search.uses_fields() {
        search.unparsed_candidates(conn, RecordOrder::Id)?
    } else {
        0
    };
    let mut result = with_completeness(
        conn,
        search,
        page,
        Omissions {
            truncated,
            unparsed,
            unavailable: search.unavailable_candidates(conn, RecordOrder::Id, None)?,
            unknown_timestamps: search.unknown_timestamps(conn, false)?,
            unknown_local_timestamps: search.unknown_local_timestamps(conn, false)?,
        },
    )?;
    if pattern_truncated != 0 || pattern_unavailable != 0 {
        result["complete"] = json!(false);
        result["indexed_scope_complete"] = json!(false);
        result["omitted"]["pattern_truncated_records"] = json!(pattern_truncated);
        result["omitted"]["pattern_unavailable_records"] = json!(pattern_unavailable);
    }
    Ok(result)
}

pub fn groups(
    conn: &Connection,
    search: &Search,
    mode: &GroupMode,
    limit: usize,
    offset: usize,
) -> Result<Value> {
    groups_with_status_counts(
        conn,
        search,
        mode,
        limit,
        offset,
        GroupReviewCounts::Unavailable,
    )
}

#[derive(Clone, Copy)]
pub(crate) enum GroupReviewCounts {
    Unavailable,
    NoReviewedRecords,
    Staged,
}

pub(crate) fn groups_with_status_counts(
    conn: &Connection,
    search: &Search,
    mode: &GroupMode,
    limit: usize,
    offset: usize,
    review_counts: GroupReviewCounts,
) -> Result<Value> {
    let ranked = ranked_groups(conn, search, mode, limit, offset, review_counts, false)?;
    let coverage = ranked.coverage(conn, search, mode)?;
    group_page(conn, mode, ranked.rows, limit, offset, coverage)
}

pub(crate) struct RankedGroups {
    pub(crate) rows: Vec<Value>,
    pub(crate) tail: Vec<Value>,
    counts: GroupCounts,
}

struct GroupCounts {
    matching_records: i64,
    grouped_records: i64,
    total_groups: i64,
}

impl RankedGroups {
    pub(crate) fn coverage(
        &self,
        conn: &Connection,
        search: &Search,
        mode: &GroupMode,
    ) -> Result<Value> {
        let mut result = group_coverage(conn, search, mode)?;
        let counts = &self.counts;
        result["matching_records"] = json!(counts.matching_records);
        result["grouped_records"] = json!(counts.grouped_records);
        result["excluded_records"] = json!(counts.matching_records - counts.grouped_records);
        result["total_groups"] = json!(counts.total_groups);
        if mode.uses_fields() && counts.total_groups == 0 {
            result["empty_reason"] = json!(if counts.matching_records > 0 {
                "group_fields_unavailable"
            } else {
                "no_matching_records"
            });
        }
        Ok(result)
    }
}

pub(crate) fn ranked_groups(
    conn: &Connection,
    search: &Search,
    mode: &GroupMode,
    limit: usize,
    offset: usize,
    review_counts: GroupReviewCounts,
    preview_tail: bool,
) -> Result<RankedGroups> {
    check_page(limit, offset)?;
    let mut params = Vec::new();
    let local = search.group_uses_local_clock(mode)?;
    let (key, output_key, order) = match mode.time_bucket() {
        Some((interval, local)) => (
            interval.label(local),
            interval.digest("group_key", local),
            "group_key",
        ),
        None => (
            mode.digest(&mut params, false)?,
            "group_key".into(),
            "tally DESC, sample",
        ),
    };
    // Only unbounded, non-time groups may fall back to a source's local clock.
    // Keep the two clocks separate until each bucket's membership is known.
    let allow_fallback =
        !local && !search.uses_utc_chronology(matches!(mode, GroupMode::Time { .. }));
    // Undated records without a time filter still match the selector. The
    // null-key aggregate counts them as excluded from the time buckets.
    let metadata = search.metadata_for_order(&mut params, RecordOrder::Id)?;
    let filter = search.with_content_predicate(&mut params, metadata, false)?;
    let first_utc = clock_label("first_utc[1]", "first_utc[2]", false);
    let last_utc = clock_label("last_utc[1]", "last_utc[2]", false);
    let first_local = clock_label("first_local[2]", "first_local[3]", true);
    let last_local = clock_label("last_local[2]", "last_local[3]", true);
    let (join, unreviewed) = match review_counts {
        GroupReviewCounts::Unavailable => ("", "NULL::BIGINT"),
        GroupReviewCounts::NoReviewedRecords => ("", "count(*)"),
        GroupReviewCounts::Staged => (
            "ASOF LEFT JOIN temp.main.lia_timeline_status AS c ON members.id >= c.first_id",
            "count(*) FILTER (WHERE c.last_id IS NULL OR members.id > c.last_id OR c.status = 3)",
        ),
    };
    // The second bounded ranking reads only the same materialized aggregates.
    // Reverse both sort keys so a tie spanning the capture boundary is unambiguous.
    let tail_sql = if preview_tail
        && offset == 0
        && (matches!(mode, GroupMode::Field { .. })
            || matches!(mode, GroupMode::FieldPaths { paths } if paths.len() == 1))
    {
        "UNION ALL SELECT *, true AS is_tail FROM (
            SELECT * FROM grouped WHERE group_key IS NOT NULL ORDER BY tally, sample DESC LIMIT 32
         )"
    } else {
        ""
    };
    let mut statement = conn.prepare(&format!(
        "WITH members AS MATERIALIZED (
           SELECT {key} AS group_key, records.id, source_id,
                  CASE WHEN NOT {local} AND normalized_timestamp IS NOT NULL
                      THEN row(normalized_timestamp, normalized_submicro_ns) END AS utc_clock,
                  CASE WHEN ({local} OR ({allow_fallback} AND normalized_timestamp IS NULL))
                            AND local_timestamp IS NOT NULL
                      THEN row(source_id, local_timestamp, local_submicro_ns) END AS local_clock
           FROM {RECORDS_FROM} WHERE {filter}
         ), grouped AS MATERIALIZED (
           SELECT group_key, count(*) AS tally, min(id) AS sample,
                  count(utc_clock) AS utc_known, min(utc_clock) AS first_utc, max(utc_clock) AS last_utc,
                  count(local_clock) AS local_known, min(local_clock) AS first_local, max(local_clock) AS last_local,
                  count(DISTINCT source_id) AS source_count,
                  {unreviewed} AS unreviewed
           FROM members {join} GROUP BY group_key
         ), summary AS (
           SELECT count(group_key) AS total_groups,
                  coalesce(sum(tally), 0)::BIGINT AS matching_records,
                  coalesce(sum(tally) FILTER (WHERE group_key IS NOT NULL), 0)::BIGINT AS grouped_records
           FROM grouped
         ), page AS (
           SELECT * FROM grouped WHERE group_key IS NOT NULL ORDER BY {order} LIMIT {} OFFSET {offset}
         )
         SELECT {output_key}, tally, sample, {first_utc}, {last_utc}, source_count,
                utc_known, unreviewed, matching_records, grouped_records, total_groups, is_tail,
                {first_local}, {last_local}, local_known, first_local[1]
         FROM summary LEFT JOIN (
            SELECT *, false AS is_tail FROM page {tail_sql}
         ) ON true ORDER BY is_tail, {order}",
        limit + 1
    ))?;
    let mut tail = Vec::new();
    // One null page row retains exact accounting when the requested page is empty.
    let mut results = statement.query_map(params_from_iter(params), |row| {
        let counts = GroupCounts {
            matching_records: row.get(8)?,
            grouped_records: row.get(9)?,
            total_groups: row.get(10)?,
        };
        let group = if let Some(key) = row.get::<_, Option<String>>(0)? {
            let tally = row.get::<_, i64>(1)?;
            let sources = row.get::<_, i64>(5)?;
            let utc_known = row.get::<_, i64>(6)?;
            let local_known = row.get::<_, i64>(14)?;
            let use_local = sources == 1 && utc_known == 0 && local_known > 0;
            let (first, known) = if use_local {
                (12, local_known)
            } else {
                (3, utc_known)
            };
            let mut group = json!({
                "key_sha256": key,
                "count": tally,
                "representative_id": row.get::<_, i64>(2)?,
                "time_basis": if use_local { "source_local" } else { "utc" },
                "first_seen": row.get::<_, Option<String>>(first)?,
                "last_seen": row.get::<_, Option<String>>(first + 1)?,
                "source_count": sources,
                "undated_records": tally - known,
            });
            if use_local {
                group["source_id"] = json!(row.get::<_, i64>(15)?);
            } else if local_known > 0 {
                group["local_only_records"] = json!(local_known);
            }
            if let Some(unreviewed) = row.get::<_, Option<i64>>(7)? {
                group["unreviewed"] = json!(unreviewed);
            }
            if row.get::<_, bool>(11)? {
                tail.push(group);
                None
            } else {
                Some(group)
            }
        } else {
            None
        };
        Ok((counts, group))
    })?;
    let (counts, first) = results
        .next()
        .context("Group accounting did not return totals")??;
    let mut rows = Vec::with_capacity(limit + 1);
    rows.extend(first);
    for result in results {
        rows.extend(result?.1);
    }
    tail.reverse();
    tail.truncate((counts.total_groups as usize).saturating_sub(limit));
    // If every count is identical, the selection would be arbitrary.
    if let (Some(top), Some(bottom)) = (rows.first(), tail.first())
        && top["count"] == bottom["count"]
    {
        tail.clear();
    }
    Ok(RankedGroups { rows, tail, counts })
}

pub(crate) fn group_page(
    conn: &Connection,
    mode: &GroupMode,
    mut rows: Vec<Value>,
    limit: usize,
    offset: usize,
    mut coverage: Value,
) -> Result<Value> {
    // Aggregate compact keys first and resolve labels for just the returned buckets.
    let representatives: Vec<i64> = rows
        .iter()
        .take(limit)
        .filter_map(|row| row["representative_id"].as_i64())
        .collect();
    let mut previews = group_previews(conn, mode, &representatives)?;
    for row in rows.iter_mut().take(limit) {
        let preview = row["representative_id"]
            .as_i64()
            .and_then(|id| previews.remove(&id))
            .unwrap_or_default();
        row["key_available"] = json!(preview.label.is_some());
        row["key"] = json!(preview.label);
        row["key_truncated"] = json!(preview.truncated);
        if matches!(mode, GroupMode::Field { .. }) {
            row["key_type"] = json!(preview.field_type);
        }
        if matches!(
            mode,
            GroupMode::Fields { .. } | GroupMode::FieldPaths { .. }
        ) {
            row["key_fields"] = json!(preview.fields);
        }
        if let Some((interval, local)) = mode.time_bucket() {
            row["bucket_start"] = row["key"].clone();
            row["bucket_end"] = if local {
                json!(
                    row["key"]
                        .as_str()
                        .and_then(|start| parse_local_bound(start).ok())
                        .and_then(|start| start.checked_add_signed(interval.width()))
                        .map(|end| end.format("%Y-%m-%dT%H:%M:%S%.6f").to_string())
                )
            } else {
                json!(
                    row["key"]
                        .as_str()
                        .and_then(|start| start.parse::<DateTime<Utc>>().ok())
                        .and_then(|start| start.checked_add_signed(interval.width()))
                )
            };
        }
    }
    let Value::Object(pagination) = page(&mut rows, limit, offset) else {
        unreachable!("group pagination is a JSON object");
    };
    coverage
        .as_object_mut()
        .expect("group coverage is a JSON object")
        .extend(pagination);
    coverage["preview_coverage"] = preview_coverage(&rows, "key_available");
    Ok(coverage)
}

pub(crate) fn group_coverage(
    conn: &Connection,
    search: &Search,
    mode: &GroupMode,
) -> Result<Value> {
    let local = search.group_uses_local_clock(mode)?;
    let sort = if local {
        RecordOrder::Local
    } else {
        RecordOrder::Id
    };
    let truncated = if search.uses_content() || mode.uses_payload() {
        search.truncated_candidates(conn, sort)?
    } else {
        0
    };
    let unparsed = if search.uses_fields() || mode.uses_fields() {
        search.unparsed_candidates(conn, sort)?
    } else {
        0
    };
    let mut result = with_completeness(
        conn,
        search,
        json!({}),
        Omissions {
            truncated,
            unparsed,
            unavailable: search.unavailable_candidates(conn, sort, Some(mode))?,
            unknown_timestamps: search
                .unknown_timestamps(conn, matches!(mode, GroupMode::Time { .. }))?,
            unknown_local_timestamps: search.unknown_local_timestamps(conn, local)?,
        },
    )?;
    result["grouping"] = serde_json::to_value(mode)?;
    // Replaying a key also requires the source, text, and dates used to form it.
    // A nested group additionally requires the existing group predicate.
    let scope = search.audit_scope()?;
    let mut bucket = json!({"scope":scope,"grouping":mode});
    if let Some(canonical) = bucket["scope"]
        .as_object_mut()
        .and_then(|scope| scope.remove("canonical_where"))
    {
        bucket["canonical_where"] = canonical;
    }
    result["scope"] = scope;
    result["bucket_scope"] = bucket;
    result["membership_replayable"] = json!(search.can_add_bucket());
    Ok(result)
}

pub(crate) fn group_capture_range(start: u64, captured: u64, total: Option<u64>) -> Value {
    let end = start.saturating_add(captured);
    json!({"start_offset":start,"end_offset":end,"captured_buckets":captured,
        "groups_before":total.map(|total| start.min(total)),
        "groups_after":total.map(|total| total.saturating_sub(end))})
}

#[derive(Default)]
struct GroupPreview {
    label: Option<String>,
    truncated: bool,
    field_type: Option<String>,
    fields: Option<Vec<reference::TupleFieldPreview>>,
}

fn group_previews(
    conn: &Connection,
    mode: &GroupMode,
    ids: &[i64],
) -> Result<HashMap<i64, GroupPreview>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut params = Vec::new();
    let display = mode.preview_expression(&mut params)?;
    let placeholders: Vec<_> = ids.iter().map(|_| "?").collect();
    params.extend(ids.iter().copied().map(Param::BigInt));
    let label = if mode.uses_fields() {
        "preview_value"
    } else {
        "LEFT(preview_value, 513)"
    };
    let mut statement = conn.prepare(&format!(
        "WITH previews AS MATERIALIZED (
           SELECT records.id, {display} AS preview_value, records.byte_length
           FROM {RECORDS_FROM} WHERE records.id IN ({})
         )
         SELECT id, {label}, byte_length FROM previews ORDER BY id",
        placeholders.join(", ")
    ))?;
    let data = statement.query_map(params_from_iter(params), |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let mut previews = HashMap::new();
    for row in data {
        let (id, label, byte_length) = row?;
        let preview = match (mode, label) {
            (GroupMode::Field { .. }, Some(label)) => {
                let field: reference::FieldPreview = serde_json::from_str(&label)?;
                GroupPreview {
                    label: Some(field.label),
                    truncated: field.truncated,
                    field_type: Some(field.field_type),
                    ..Default::default()
                }
            }
            (GroupMode::Fields { .. } | GroupMode::FieldPaths { .. }, Some(label)) => {
                let fields: Vec<reference::TupleFieldPreview> = serde_json::from_str(&label)?;
                let label = fields
                    .iter()
                    .map(|field| format!("{}={}", field.field, field.value.label))
                    .collect::<Vec<_>>()
                    .join(" / ");
                let (display, clipped) = bounded(Some(label), 512);
                GroupPreview {
                    label: display,
                    truncated: clipped || fields.iter().any(|field| field.value.truncated),
                    fields: Some(fields),
                    ..Default::default()
                }
            }
            (mode, label) => {
                let (label, clipped) = bounded(label, 512);
                let prefix_only = matches!(mode, GroupMode::Normalized) && byte_length > 520;
                GroupPreview {
                    label,
                    truncated: clipped || prefix_only,
                    ..Default::default()
                }
            }
        };
        previews.insert(id, preview);
    }
    Ok(previews)
}

fn preview_coverage(items: &[Value], available_key: &str) -> Value {
    let available = items
        .iter()
        .filter(|item| item[available_key] == true)
        .count();
    let unavailable = items.len() - available;
    json!({"complete": unavailable == 0, "available": available, "unavailable": unavailable})
}

fn bounded(text: Option<String>, max_chars: usize) -> (Option<String>, bool) {
    let Some(mut text) = text else {
        return (None, false);
    };
    if let Some((end, _)) = text.char_indices().nth(max_chars) {
        text.truncate(end);
        return (Some(text), true);
    }
    (Some(text), false)
}

struct Omissions {
    truncated: i64,
    unparsed: i64,
    unavailable: i64,
    unknown_timestamps: i64,
    unknown_local_timestamps: Option<i64>,
}

fn with_completeness(
    conn: &Connection,
    search: &Search,
    mut response: Value,
    omissions: Omissions,
) -> Result<Value> {
    let source_scope = source_scope(conn, search)?;
    if let Some(id) = search.id
        && source_scope["sources"] == 0
    {
        // A guessed ID must not become a citable zero. A real ID can still be
        // outside the requested source, independent of the other predicates.
        validate_evidence(conn, &[id]).with_context(|| {
            format!("Unknown evidence E{id}. Copy the record ID from a query result.")
        })?;
        response["empty_reason"] = json!("record_outside_source");
    }
    let indexed_scope_complete = omissions.truncated == 0
        && omissions.unparsed == 0
        && omissions.unavailable == 0
        && omissions.unknown_timestamps == 0
        && omissions.unknown_local_timestamps.unwrap_or(0) == 0;
    response["indexed_scope_complete"] = json!(indexed_scope_complete);
    response["complete"] =
        json!(indexed_scope_complete && (search.id.is_some() || source_scope["complete"] == true));
    response["source_scope"] = source_scope;
    response["omitted"] = json!({
        "truncated_candidates": omissions.truncated,
        "unparsed_candidates": omissions.unparsed,
        "unavailable_records": omissions.unavailable,
        "unknown_timestamps": omissions.unknown_timestamps,
    });
    if let Some(unknown) = omissions.unknown_local_timestamps {
        response["time_basis"] = json!("source_local");
        response["omitted"]["unknown_local_timestamps"] = json!(unknown);
    }
    Ok(response)
}

/// Describe the portions of the relevant source revisions that were excluded
/// during ingestion. Time and content filters cannot recover those records.
pub(crate) fn source_scope(conn: &Connection, search: &Search) -> Result<Value> {
    let mut params = Vec::new();
    let mut filters = Vec::new();
    if search.id.is_none() && search.source.is_none() {
        filters.push(CURRENT_SOURCE);
    }
    if let Some(source) = search.source {
        filters.push("sources.id = ?");
        params.push(source);
    }
    if let Some(record) = search.id {
        filters
            .push("EXISTS (SELECT 1 FROM records WHERE source_id = sources.id AND records.id = ?)");
        params.push(record);
    }
    let filter = filters.join(" AND ");
    Ok(conn.query_row(
        &format!(
            "SELECT count(*), count(*) FILTER (WHERE filtered > 0), coalesce(sum(filtered), 0)::BIGINT
             FROM sources WHERE {filter}"
        ),
        params_from_iter(params),
        |row| {
            let filtered_records: i64 = row.get(2)?;
            Ok(json!({
                "complete": filtered_records == 0,
                "sources": row.get::<_, i64>(0)?,
                "filtered_sources": row.get::<_, i64>(1)?,
                "filtered_records": filtered_records,
            }))
        },
    )?)
}

pub fn sources(conn: &Connection, limit: usize, offset: usize) -> Result<Value> {
    check_page(limit, offset)?;
    let mut statement = conn.prepare(&format!(
        "SELECT id, path, format, sha256, compressed, byte_size, records, batch_id,
                filtered, parse_failures, unknown_timestamps, oversized_records, materialized,
                cached_records,
                active, archived
         FROM sources
         ORDER BY sources.id LIMIT {} OFFSET {offset}",
        limit + 1
    ))?;
    let mut rows = statement
        .query_map([], |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "path": row.get::<_, String>(1)?,
                "format": row.get::<_, String>(2)?,
                "sha256": row.get::<_, String>(3)?,
                "compressed": row.get::<_, bool>(4)?,
                "bytes": row.get::<_, i64>(5)?,
                "records": row.get::<_, i64>(6)?,
                "batch_id": row.get::<_, i64>(7)?,
                "filtered": row.get::<_, i64>(8)?,
                "parse_failures": row.get::<_, i64>(9)?,
                "unknown_timestamps": row.get::<_, i64>(10)?,
                "oversized_records": row.get::<_, i64>(11)?,
                "materialized": row.get::<_, bool>(12)?,
                "cached_records": row.get::<_, i64>(13)?,
                "active": row.get::<_, bool>(14)?,
                "archived": row.get::<_, bool>(15)?,
            }))
        })?
        .collect::<duckdb::Result<Vec<_>>>()?;
    Ok(page(&mut rows, limit, offset))
}

fn flag_clock_edges(row: &mut Value) {
    for basis in ["local", "utc"] {
        for (edge, bound) in [
            ("first_record_timestamp", "min"),
            ("last_record_timestamp", "max"),
        ] {
            let clock = &row[basis];
            if clock[bound].is_string() && clock[edge] != clock[bound] {
                row["file_order_warnings"][basis][edge] = json!(if clock[edge].is_null() {
                    "undated"
                } else if bound == "min" {
                    "earlier_records_exist"
                } else {
                    "later_records_exist"
                });
            }
        }
    }
}

pub(crate) fn source_clock_stats(conn: &Connection, source: i64) -> Result<Value> {
    ensure!(source > 0, "source must be positive");
    let clock_labels = |clock: &str, local| {
        ["min", "max", "first", "last", "first_record", "last_record"]
            .map(|stat| {
                clock_label(
                    &format!("{clock}_{stat}[1]"),
                    &format!("{clock}_{stat}[2]"),
                    local,
                )
            })
            .join(", ")
    };
    let utc_labels = clock_labels("utc", false);
    let local_labels = clock_labels("local", true);
    conn.query_row(
        &format!("WITH clocks AS (
            SELECT id, byte_offset,
                   CASE WHEN normalized_timestamp IS NOT NULL THEN
                       row(normalized_timestamp, normalized_submicro_ns) END AS utc_clock,
                   CASE WHEN local_timestamp IS NOT NULL THEN
                       row(local_timestamp, local_submicro_ns) END AS local_clock
            FROM records WHERE source_id = ?
        ), adjacent AS (
            SELECT *, lag(utc_clock IGNORE NULLS) OVER file_order AS previous_utc,
                      lag(local_clock IGNORE NULLS) OVER file_order AS previous_local
            FROM clocks WINDOW file_order AS (ORDER BY byte_offset, id)
        ), measures AS (
            SELECT count(*) AS records,
                   count(utc_clock) AS utc_known, min(utc_clock) AS utc_min, max(utc_clock) AS utc_max,
                   first(utc_clock ORDER BY byte_offset, id) FILTER (WHERE utc_clock IS NOT NULL) AS utc_first,
                   last(utc_clock ORDER BY byte_offset, id) FILTER (WHERE utc_clock IS NOT NULL) AS utc_last,
                   first(utc_clock ORDER BY byte_offset, id) AS utc_first_record,
                   last(utc_clock ORDER BY byte_offset, id) AS utc_last_record,
                   count(*) FILTER (WHERE utc_clock IS NOT NULL AND previous_utc IS NOT NULL
                       AND utc_clock < previous_utc) AS utc_inversions,
                   count(local_clock) AS local_known, min(local_clock) AS local_min, max(local_clock) AS local_max,
                   first(local_clock ORDER BY byte_offset, id) FILTER (WHERE local_clock IS NOT NULL) AS local_first,
                   last(local_clock ORDER BY byte_offset, id) FILTER (WHERE local_clock IS NOT NULL) AS local_last,
                   first(local_clock ORDER BY byte_offset, id) AS local_first_record,
                   last(local_clock ORDER BY byte_offset, id) AS local_last_record,
                   count(*) FILTER (WHERE local_clock IS NOT NULL AND previous_local IS NOT NULL
                       AND local_clock < previous_local) AS local_inversions
            FROM adjacent
        ) SELECT records, utc_known, {utc_labels}, utc_inversions,
                          local_known, {local_labels}, local_inversions
          FROM measures WHERE EXISTS (SELECT 1 FROM sources WHERE id = ?)"),
        [source, source],
        |row| {
            let records = row.get::<_, i64>(0)?;
            let read_clock = |column| -> duckdb::Result<Value> {
                let known = row.get::<_, i64>(column)?;
                Ok(json!({
                    "known":known, "unknown":records-known,
                    "min":row.get::<_, Option<String>>(column + 1)?,
                    "max":row.get::<_, Option<String>>(column + 2)?,
                    "first_known":row.get::<_, Option<String>>(column + 3)?,
                    "last_known":row.get::<_, Option<String>>(column + 4)?,
                    "first_record_timestamp":row.get::<_, Option<String>>(column + 5)?,
                    "last_record_timestamp":row.get::<_, Option<String>>(column + 6)?,
                    "adjacent_inversions":row.get::<_,i64>(column + 7)?,
                }))
            };
            let utc = read_clock(1)?;
            let local = read_clock(9)?;
            let mut result = json!({"source_id":source, "records":records, "record_order":"source_byte_offset",
                "scope_basis":"indexed_source", "utc":utc,"local":local});
            flag_clock_edges(&mut result);
            Ok(result)
        },
    ).optional()?.with_context(|| format!("Unknown indexed source {source}"))
}

pub fn overview(conn: &Connection) -> Result<Value> {
    Ok(conn.query_row(
        &format!("SELECT coalesce(sum(records), 0)::BIGINT, count(*),
                (SELECT count(DISTINCT revision.batch_id)
                 FROM source_revisions revision JOIN sources ON sources.id = revision.source_id
                 WHERE {CURRENT_SOURCE}),
                coalesce(sum(filtered), 0)::BIGINT, coalesce(sum(parse_failures), 0)::BIGINT,
                coalesce(sum(unknown_timestamps), 0)::BIGINT, coalesce(sum(oversized_records), 0)::BIGINT
         FROM sources WHERE {CURRENT_SOURCE}"),
        [],
        |row| Ok(json!({
            "records": row.get::<_, i64>(0)?,
            "sources": row.get::<_, i64>(1)?,
            "batches": row.get::<_, i64>(2)?,
            "filtered": row.get::<_, i64>(3)?,
            "parse_failures": row.get::<_, i64>(4)?,
            "unknown_timestamps": row.get::<_, i64>(5)?,
            "oversized_records": row.get::<_, i64>(6)?,
        }))
    )?)
}

/// Inclusive, sorted, disjoint runs of record IDs.
pub type Membership = Vec<(i64, i64)>;

#[derive(Debug)]
pub struct ClassificationSelection {
    pub max_batch_id: i64,
    pub records: i64,
    pub members: Membership,
    pub coverage: Value,
}

#[derive(Debug)]
pub(crate) struct EmptyClassificationScope(pub(crate) Value);

impl std::fmt::Display for EmptyClassificationScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0["complete"] == true {
            formatter.write_str("classification scope matches no records")
        } else {
            formatter.write_str("No indexed records could be classified in this incomplete scope; use the same filters with query to see the omissions")
        }
    }
}

impl std::error::Error for EmptyClassificationScope {}

pub fn classification_scope(
    conn: &Connection,
    search: &Search,
    allow_all: bool,
) -> Result<ClassificationSelection> {
    ensure!(
        !search.is_empty() || allow_all,
        "Specify a filter or set all to true"
    );
    if search.uses_content() {
        ensure!(
            search.truncated_candidates(conn, RecordOrder::Id)? == 0,
            "Content-based classification cannot establish membership for truncated records; narrow the scope or select explicit record IDs"
        );
    }
    if search.uses_fields() {
        ensure!(
            search.unparsed_candidates(conn, RecordOrder::Id)? == 0,
            "Field-based classification cannot establish membership for unparsed records; narrow the scope or select explicit record IDs"
        );
    }
    let max_batch_id = conn.query_row(
        "SELECT coalesce(max(id), 0) FROM import_batches",
        [],
        |row| row.get(0),
    )?;
    let (records, members) = matching_members(conn, search, max_batch_id)?;
    let mut coverage = with_completeness(
        conn,
        search,
        json!({}),
        Omissions {
            truncated: 0,
            unparsed: 0,
            unavailable: 0,
            unknown_timestamps: search.unknown_timestamps(conn, false)?,
            unknown_local_timestamps: search.unknown_local_timestamps(conn, false)?,
        },
    )?;
    if search.id.is_none() {
        let inventory_scope = crate::inventory::coverage(conn, search.source)?;
        let stale_indexes = inventory_scope["stale_or_unavailable_current_indexes"]
            .as_i64()
            .context("Inventory coverage is missing its current-index status")?;
        ensure!(
            stale_indexes == 0,
            "Classification scope contains {stale_indexes} current indexes with changed, missing, or unavailable originals; refresh their indexes or select explicit record IDs"
        );
        coverage["complete"] =
            json!(coverage["complete"] == true && inventory_scope["complete"] == true);
        coverage["inventory_scope"] = inventory_scope;
    }
    if records == 0 {
        return Err(EmptyClassificationScope(coverage).into());
    }
    Ok(ClassificationSelection {
        max_batch_id,
        records,
        members,
        coverage,
    })
}

fn matching_members(conn: &Connection, search: &Search, batch: i64) -> Result<(i64, Membership)> {
    let mut params = Vec::new();
    let predicate = search.predicate(&mut params, false, true)?;
    params.insert(0, Param::BigInt(batch));
    let mut statement = conn.prepare(&format!(
        "WITH ordered AS (
           SELECT records.id, records.id - row_number() OVER (ORDER BY records.id) AS span
           FROM {RECORDS_FROM}
           WHERE CASE WHEN records.batch_id <= ? THEN ({predicate}) ELSE false END
         )
         SELECT min(id), max(id) FROM ordered GROUP BY span ORDER BY min(id)
         LIMIT {}",
        MAX_MEMBERSHIP_RANGES + 1
    ))?;
    let members = statement
        .query_map(params_from_iter(params), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<duckdb::Result<Membership>>()?;
    ensure!(
        members.len() <= MAX_MEMBERSHIP_RANGES,
        "The classification has too many disjoint record ranges; narrow its scope"
    );
    let count = members.iter().map(|(first, last)| last - first + 1).sum();
    Ok((count, members))
}

/// Nearest indexed neighbors from the same source, in original byte order.
pub fn neighbor_ids(conn: &Connection, id: i64, radius: i64) -> Result<Vec<i64>> {
    let mut statement = conn.prepare(
        "WITH anchor AS MATERIALIZED (
            SELECT id, source_id, byte_offset FROM records WHERE id = ?
          ),
          adjacent AS (
            SELECT id, byte_offset FROM (
              SELECT r.id, r.byte_offset FROM records r JOIN anchor a USING (source_id)
              WHERE (r.byte_offset, r.id) < (a.byte_offset, a.id)
              ORDER BY r.byte_offset DESC, r.id DESC LIMIT ?
            )
            UNION ALL
            SELECT id, byte_offset FROM (
              SELECT r.id, r.byte_offset FROM records r JOIN anchor a USING (source_id)
              WHERE (r.byte_offset, r.id) > (a.byte_offset, a.id)
              ORDER BY r.byte_offset, r.id LIMIT ?
            )
          )
          SELECT id FROM adjacent ORDER BY byte_offset, id",
    )?;
    Ok(statement
        .query_map([id, radius, radius], |row| row.get(0))?
        .collect::<duckdb::Result<Vec<_>>>()?)
}

pub fn validate_evidence(conn: &Connection, ids: &[i64]) -> Result<()> {
    ensure!(ids.len() <= 100, "at most 100 evidence IDs may be provided");
    let mut statement = conn.prepare("SELECT count(*) FROM records WHERE id = ?")?;
    for id in ids {
        let count: i64 = statement.query_row([id], |row| row.get(0))?;
        ensure!(count == 1, "evidence record {id} does not exist");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ingest, reference};
    use std::{fs, path::Path, sync::atomic::AtomicBool};

    fn import(path: &Path, options: ingest::ImportOptions) -> Result<Connection> {
        let mut conn = Connection::open_in_memory()?;
        ingest::init(&conn)?;
        reference::register(&conn)?;
        ingest::import_with_cancel(
            &mut conn,
            &[path.to_path_buf()],
            &options,
            &AtomicBool::new(false),
        )?;
        Ok(conn)
    }

    #[test]
    fn typed_slash_selectors_show_both_samples_but_count_the_selected_records() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("shapes.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"a\":{\"b\":8},\"ok\":true}\n",
                "{\"a\":{\"b\":\"8\"},\"ok\":true}\n",
                "{\"/a/b\":8,\"ok\":true}\n",
                "{\"/a/b\":8,\"ok\":false}\n",
            ),
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        for (kind, value, matching) in [
            ("field", json!(8), json!(["E3"])),
            ("path", json!(8), json!(["E1"])),
            ("path", json!("8"), json!(["E2"])),
            ("field", json!("8"), json!([])),
        ] {
            let search: Search = serde_json::from_value(json!({
                "where":{"op":"and","terms":[
                    {"op":"field", (kind):"/a/b","value":value},
                    {"op":"field","field":"ok","value":true}
                ]}
            }))?;
            let count = count_records(&conn, &search)?;
            assert_eq!(count["matching_refs"], matching);
            let sample = field_diagnostics(&conn, &search, None, RecordOrder::Id, false)?.unwrap();
            let item = &sample["items"][0];
            assert_eq!(item["selector"][kind], "/a/b");
            if kind == "field" && value == 8 {
                assert_eq!(item["sampled_matching_refs"], json!(["E3", "E4"]));
                assert_eq!(item["alternative"]["selector"]["path"], "/a/b");
                assert_eq!(
                    item["alternative"]["observed_types"],
                    json!(["integer", "string"])
                );
                assert_eq!(item["alternative"]["sampled_matching_refs"], json!(["E1"]));
            }
        }
        Ok(())
    }

    #[test]
    fn variable_field_diagnostics_leave_late_fields_and_types_unknown() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("variable.jsonl");
        let raw =
            "{\"outcome\":\"7\"}\n".repeat(DIAGNOSTIC_RECORDS) + "{\"outcome\":7,\"late\":true}\n";
        fs::write(&source, raw)?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let search: Search = serde_json::from_value(json!({
            "where":{"op":"or","terms":[
                {"op":"field","field":"outcome","value":7},
                {"op":"field","field":"late","value":true}
            ]}
        }))?;
        assert_eq!(count_records(&conn, &search)?["records"], 1);
        let diagnostics = field_diagnostics(&conn, &search, None, RecordOrder::Id, false)?.unwrap();
        assert_eq!(
            diagnostics["sources"][0]["sampled_records"],
            DIAGNOSTIC_RECORDS
        );
        assert_eq!(diagnostics["sources"][0]["more_records"], true);
        assert_eq!(diagnostics["items"][0]["observed_types"], json!(["string"]));
        assert_eq!(diagnostics["items"][0]["status"], "schema_unknown");
        assert_eq!(diagnostics["items"][1]["status"], "schema_unknown");
        assert_eq!(diagnostics["items"][1]["term"], "/where/terms/1");
        assert_eq!(
            diagnostics["sources"][0]["inspect_schema"]["arguments"],
            json!({"source":1,"schema":true})
        );
        Ok(())
    }

    #[test]
    fn diagnostics_distinguish_parse_failure_from_unavailable_original_and_respect_source()
    -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let broken = fixture.path().join("broken.jsonl");
        let missing = fixture.path().join("missing.jsonl");
        fs::write(&broken, b"{\"actual\":1}\nnot a json record\n")?;
        fs::write(&missing, b"{\"actual\":1}\n")?;
        let mut conn = import(&broken, ingest::ImportOptions::default())?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&missing),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        fs::remove_file(missing)?;
        for (id, expected_parse, expected_unavailable) in [(1, 1, 0), (2, 0, 1)] {
            let search: Search = serde_json::from_value(json!({
                "source":id,"where":{"op":"field","field":"unknown","value":"sample"}
            }))?;
            let diagnostics =
                field_diagnostics(&conn, &search, None, RecordOrder::Id, false)?.unwrap();
            assert_eq!(
                diagnostics["items"][0]["status"], "evaluation_unavailable",
                "{diagnostics}"
            );
            assert_eq!(diagnostics["sources"][0]["source_id"], id);
            assert_eq!(
                diagnostics["sources"][0]["parse_failed_records"],
                expected_parse
            );
            assert_eq!(
                diagnostics["sources"][0]["original_unavailable_records"],
                expected_unavailable
            );
        }
        Ok(())
    }

    #[test]
    fn declared_parser_fields_are_exact_literal_names_and_string_types() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("declared.log");
        fs::write(&source, "7|fixture\n".repeat(DIAGNOSTIC_RECORDS + 2))?;
        let options = serde_json::from_value(json!({"parser":{
            "type":"delimited","delimiter":"|","fields":["code","literal.path"]
        }}))?;
        let conn = import(&source, options)?;
        let search: Search = serde_json::from_value(json!({
            "where":{"op":"and","terms":[
                {"op":"field","field":"code","value":7},
                {"op":"field","field":"Code","value":"7"}
            ]}
        }))?;
        let grouping = GroupMode::FieldPaths {
            paths: vec!["/literal.path".into(), "/literal/path".into()],
        };
        let diagnostics =
            field_diagnostics(&conn, &search, Some(&grouping), RecordOrder::Id, false)?.unwrap();
        let items = diagnostics["items"].as_array().unwrap();
        assert_eq!(items[0]["status"], "type_mismatch");
        assert_eq!(items[1]["status"], "field_missing");
        assert_eq!(items[2]["status"], "field_present");
        assert_eq!(items[3]["status"], "field_missing");
        assert!(items[3]["field_path"].as_bool().unwrap());
        assert_eq!(diagnostics["sources"][0]["more_records"], true);
        Ok(())
    }

    #[test]
    fn compounds_share_typed_fields_regex_and_boolean_selection_across_query_paths() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("auth.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"action\":\"login_failed\",\"target\":\"edge\",\"code\":1,\"message\":\"AUTH denied\"}\n",
                "{\"action\":\"login_failed\",\"target\":\"edge\",\"code\":\"1\",\"message\":\"AUTH denied\"}\n",
                "{\"action\":\"login_failed\",\"target\":\"edge\",\"code\":1,\"message\":\"remote timeout\"}\n",
                "{\"action\":\"login_failed\",\"target\":\"edge\",\"code\":1,\"message\":\"AUTH denied synthetic HEALTHCHECK\"}\n",
                "{\"action\":\"login_ok\",\"target\":\"edge\",\"code\":1,\"message\":\"AUTH denied synthetic sample\"}\n",
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let search: Search = serde_json::from_value(json!({"where":{"op":"and","terms":[
            {"op":"field","field":"action","value":"login_failed"},
            {"op":"field","field":"code","value":1},
            {"op":"or","terms":[{"op":"regex","pattern":"AUTH d[a-z]+"},{"op":"text","text":"REMOTE TIMEOUT"}]},
            {"op":"not","term":{"op":"text","text":"healthcheck"}}
        ]}}))?;
        let first = records_page(&conn, &search, 1, 0, false, None)?;
        assert_eq!(first["items"][0]["id"], 1);
        assert_eq!(first["next_after_id"], 1);
        let next = records_page(&conn, &search, 1, 0, false, Some(1))?;
        assert_eq!(next["items"][0]["id"], 3);
        assert_eq!(next["next_after_id"], Value::Null);
        assert_eq!(count_records(&conn, &search)?["records"], 2);
        let groups = groups(
            &conn,
            &search,
            &GroupMode::Field {
                field: "target".into(),
            },
            10,
            0,
        )?;
        assert_eq!(groups["items"][0]["key"], "edge");
        assert_eq!(groups["items"][0]["count"], 2);
        assert_eq!(
            classification_scope(&conn, &search, false)?.members,
            vec![(1, 1), (3, 3)]
        );
        assert!(
            serde_json::to_value(Search::default())?
                .get("where")
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn negation_does_not_convert_incomplete_payloads_or_failed_parses_to_hits() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.jsonl");
        fs::write(
            &source,
            format!(
                "{{\"flag\":null}}\n{{\"message\":\"independent hit\"}}\nparser failure with independent hit\n{{\"message\":\"{}\"}}\n",
                "x".repeat(500)
            ),
        )?;
        let conn = import(
            &source,
            ingest::ImportOptions {
                max_record_bytes: 128,
                ..Default::default()
            },
        )?;
        let search: Search = serde_json::from_value(
            json!({"where":{"op":"not","term":{"op":"field","field":"flag","value":null}}}),
        )?;
        let list = records(&conn, &search, 10, 0, false)?;
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        assert_eq!(list["items"][0]["id"], 2);
        assert_eq!(list["complete"], false);
        assert_eq!(list["omitted"]["truncated_candidates"], 1);
        assert_eq!(list["omitted"]["unparsed_candidates"], 1);
        assert!(classification_scope(&conn, &search, false).is_err());
        let or: Search = serde_json::from_value(json!({"where":{"op":"or","terms":[
            {"op":"field","field":"flag","value":null},
            {"op":"text","text":"independent hit"}
        ]}}))?;
        assert_eq!(count_records(&conn, &or)?["records"], 3);

        // A cache hit still cannot establish a field predicate on a failed parse.
        conn.execute(
            "UPDATE records SET raw_message='parser failure with independent hit' WHERE id=3",
            [],
        )?;
        assert_eq!(count_records(&conn, &or)?["records"], 3);
        assert_eq!(count_records(&conn, &search)?["records"], 1);
        fs::remove_file(&source)?;
        let missing = records(&conn, &search, 10, 0, false)?;
        assert_eq!(missing["items"], json!([]));
        assert_eq!(missing["complete"], false);
        assert_eq!(missing["omitted"]["unavailable_records"], 2);
        Ok(())
    }

    #[test]
    fn literal_pattern_counts_share_rows_and_report_unavailable_content() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.log");
        let first = "Alpha Key with overlap";
        fs::write(
            &source,
            format!("{first}\nalpha other\nunrelated\n{}\n", "x".repeat(200)),
        )?;
        let conn = import(
            &source,
            ingest::ImportOptions {
                max_record_bytes: 128,
                ..Default::default()
            },
        )?;
        let patterns = ["alpha", "KEY", "overlap", "[absent]"].map(str::to_owned);
        let search = Search {
            source: Some(1),
            ..Default::default()
        };
        let result = count_literal_patterns(&conn, &search, &patterns)?;
        assert_eq!(result["records"], 4);
        assert_eq!(
            result["patterns"],
            json!([
                {"pattern":"alpha","records":2,"representative_id":1,"ref":"E1"},
                {"pattern":"KEY","records":1,"representative_id":1,"ref":"E1"},
                {"pattern":"overlap","records":1,"representative_id":1,"ref":"E1"},
                {"pattern":"[absent]","records":0,"representative_id":null},
            ])
        );
        assert_eq!(result["omitted"]["pattern_truncated_records"], 1);
        assert_eq!(result["complete"], false);
        assert!(count_literal_patterns(&conn, &search, &[]).is_err());
        let subset = Search {
            id: Some(2),
            ..Default::default()
        };
        assert_eq!(
            count_literal_patterns(&conn, &subset, &patterns)?["patterns"][0]["representative_id"],
            2
        );

        conn.execute("UPDATE records SET raw_message=? WHERE id=1", [first])?;
        assert_eq!(count_literal_patterns(&conn, &search, &patterns)?, result);
        fs::remove_file(&source)?;
        let missing = count_literal_patterns(&conn, &search, &patterns)?;
        assert_eq!(missing["patterns"][0]["records"], 1);
        assert_eq!(missing["omitted"]["pattern_unavailable_records"], 2);
        assert_eq!(missing["omitted"]["pattern_truncated_records"], 1);
        assert_eq!(missing["indexed_scope_complete"], false);
        Ok(())
    }

    #[test]
    fn compound_field_comparison_is_stable_between_reference_and_cached_values() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("sample.jsonl");
        let message = "{\"latency\":2.948412878275928e-227,\"message\":\"İnteractive Key\"}";
        fs::write(&source, format!("{message}\n"))?;
        let conn = import(&source, Default::default())?;
        let parsed: Value = serde_json::from_str(message)?;
        let search: Search = serde_json::from_value(json!({"where":{"op":"and","terms":[
            {"op":"field","field":"latency","value":parsed["latency"]},
            {"op":"text","text":"interactive key"}
        ]}}))?;
        assert_eq!(count_records(&conn, &search)?["records"], 1);
        conn.execute("UPDATE records SET raw_message=? WHERE id=1", [message])?;
        assert_eq!(count_records(&conn, &search)?["records"], 1);
        Ok(())
    }

    #[test]
    fn json_field_operand_keeps_64_bit_types_across_replay_and_cache() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("identifiers.jsonl");
        let matching =
            r#"{"token":{"ids":[18446744073709551615,-9223372036854775808]},"result":"first"}"#;
        fs::write(
            &source,
            format!(
                "{matching}\n{}",
                concat!(
                    "{\"token\":{\"ids\":[18446744073709551614,-9223372036854775808]},\"result\":\"second\"}\n",
                    "{\"token\":{\"ids\":[\"18446744073709551615\",-9223372036854775808]},\"result\":\"third\"}\n",
                    "{\"token\":null,\"result\":\"fourth\"}\n",
                )
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let operand = r#" { "ids": [18446744073709551615,-9223372036854775808] } "#;
        let search: Search = serde_json::from_value(json!({"where":{
            "op":"field","field":"token","value_json":operand
        }}))?;
        assert_eq!(records(&conn, &search, 10, 0, false)?["items"][0]["id"], 1);
        assert_eq!(count_records(&conn, &search)?["records"], 1);
        let grouped = groups(
            &conn,
            &search,
            &GroupMode::Field {
                field: "result".into(),
            },
            10,
            0,
        )?;
        let mut bucket = grouped["bucket_scope"].clone();
        assert_eq!(
            bucket["canonical_where"]["value"],
            operand.trim().replace(' ', "")
        );
        bucket["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
        let replay = serde_json::from_value::<BucketSelection>(bucket)?.selector(None)?;
        assert_eq!(
            classification_scope(&conn, &replay, false)?.members,
            vec![(1, 1)]
        );

        let typed: Search = serde_json::from_value(json!({"where":{
            "op":"field","field":"token","value":serde_json::from_str::<Value>(operand)?
        }}))?;
        assert!(typed.audit_scope()?.get("canonical_where").is_some());
        conn.execute("UPDATE records SET raw_message=? WHERE id=1", [matching])?;
        assert_eq!(count_records(&conn, &replay)?["records"], 1);

        let null: Search = serde_json::from_value(json!({"where":{
            "op":"field","field":"token","value":null
        }}))?;
        assert_eq!(records(&conn, &null, 10, 0, false)?["items"][0]["id"], 4);
        for where_clause in [
            json!({"op":"field","field":"token"}),
            json!({"op":"field","field":"token","value":null,"value_json":"null"}),
        ] {
            let invalid: Search = serde_json::from_value(json!({"where":where_clause}))?;
            let error = count_records(&conn, &invalid).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("exactly one of value or value_json")
            );
        }
        let invalid: Search = serde_json::from_value(json!({"where":{
            "op":"field","field":"token","value_json":"null null"
        }}))?;
        assert!(
            count_records(&conn, &invalid)
                .unwrap_err()
                .to_string()
                .contains("must contain valid JSON")
        );
        Ok(())
    }

    #[test]
    fn pointer_predicates_keep_types_and_literal_keys_across_cache_and_audit() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("paths.jsonl");
        let records_json = [
            r#"{"event":{"~a/b":[18446744073709551615]}}"#,
            r#"{"event":{"~a/b":[18446744073709551614]}}"#,
            r#"{"event":{"~a/b":["18446744073709551615"]}}"#,
            r#"{"event":{"~a/b":[null]}}"#,
            r#"{"event":{},"/event/~0a~1b/0":"literal slash","event.action":"literal dot"}"#,
            r#"[{"item":true}]"#,
        ];
        fs::write(&source, records_json.join("\n") + "\n")?;
        let conn = import(
            &source,
            ingest::ImportOptions {
                format: Some(ingest::LogFormat::Jsonl),
                ..Default::default()
            },
        )?;
        let path = "/event/~0a~1b/0";
        let exact = json!({"op":"field","path":path,"value_json":"18446744073709551615"});
        let scope: Search = serde_json::from_value(json!({"where":exact.clone()}))?;
        let audit = scope.audit_scope()?;
        assert_eq!(
            audit["canonical_where"],
            json!({"op":"field","path":path,"value":"18446744073709551615"})
        );
        let unsafe_int_string = json!({"op":"field","path":path,"value":"18446744073709551615"});
        let explicit_null = json!({"op":"field","path":path,"value":null});
        let literal_slash = json!({"op":"field","field":path,"value":"literal slash"});
        let literal_dot = json!({"op":"field","field":"event.action","value":"literal dot"});
        let array_root = json!({"op":"field","path":"/0/item","value":true});
        let missing = json!({"op":"not","term":explicit_null});
        for cached in [false, true] {
            if cached {
                for (index, raw) in records_json.iter().enumerate() {
                    conn.execute(
                        "UPDATE records SET raw_message=? WHERE id=?",
                        duckdb::params![raw, index as i64 + 1],
                    )?;
                }
            }
            for (condition, ids) in [
                (&exact, vec![1]),
                (&unsafe_int_string, vec![3]),
                (&explicit_null, vec![4]),
                (&literal_slash, vec![5]),
                (&literal_dot, vec![5]),
                (&array_root, vec![6]),
                (&missing, vec![1, 2, 3, 5, 6]),
            ] {
                let search: Search = serde_json::from_value(json!({"where":condition}))?;
                let result = records(&conn, &search, 10, 0, false)?;
                let actual: Vec<_> = result["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["id"].as_i64().unwrap())
                    .collect();
                assert_eq!(actual, ids, "{condition}, cached={cached}");
            }
            assert_eq!(count_records(&conn, &scope)?["records"], 1);
            assert_eq!(
                classification_scope(&conn, &scope, false)?.members,
                vec![(1, 1)]
            );
            let diagnostics =
                field_diagnostics(&conn, &scope, None, RecordOrder::Id, false)?.unwrap();
            assert_eq!(diagnostics["items"][0]["field"], path);
            assert_eq!(diagnostics["items"][0]["field_path"], true);
            assert_eq!(diagnostics["items"][0]["status"], "value_observed");
        }
        fs::remove_file(&source)?;
        assert_eq!(count_records(&conn, &scope)?["records"], 1);
        for (condition, error) in [
            (
                json!({"op":"field","field":"literal","path":path,"value":null}),
                "exactly one of field or path",
            ),
            (
                json!({"op":"field","value":null}),
                "exactly one of field or path",
            ),
            (
                json!({"op":"field","path":"event.action","value":null}),
                "JSON Pointers starting with /",
            ),
            (
                json!({"op":"field","path":"/event/~2a","value":null}),
                "Use ~0 for ~ and ~1 for /",
            ),
        ] {
            let invalid: Search = serde_json::from_value(json!({"where":condition}))?;
            assert!(
                count_records(&conn, &invalid)
                    .unwrap_err()
                    .to_string()
                    .contains(error)
            );
        }
        Ok(())
    }

    #[test]
    fn empty_field_groups_distinguish_missing_group_keys_from_no_matching_records() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("security.jsonl");
        fs::write(&source, "{\"EventId\":4624}\n")?;
        let conn = import(&source, Default::default())?;
        let mode = GroupMode::Field {
            field: "LogonType".into(),
        };
        let no_keys = groups(&conn, &Search::default(), &mode, 10, 0)?;
        assert_eq!(no_keys["items"], json!([]));
        assert_eq!(no_keys["empty_reason"], "group_fields_unavailable");
        let no_matches = groups(
            &conn,
            &Search {
                text: Some("does not occur".into()),
                ..Default::default()
            },
            &mode,
            10,
            0,
        )?;
        assert_eq!(no_matches["items"], json!([]));
        assert_eq!(no_matches["empty_reason"], "no_matching_records");
        Ok(())
    }

    #[test]
    fn field_tuples_keep_typed_keys_and_cached_reference_parity() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("tuple.jsonl");
        let floating = "{\"x\":2.948412878275928e-227,\"y\":null}";
        fs::write(
            &source,
            format!(
                "{floating}\n{floating}\n{{\"x\":\"2.948412878275928e-227\",\"y\":null}}\n{{\"x\":2.948412878275928e-227}}\n"
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let mode = GroupMode::Fields {
            fields: vec!["x".into(), "y".into()],
        };
        let scope = Search::default();
        let before = groups(&conn, &scope, &mode, 10, 0)?;
        assert_eq!(before["items"].as_array().unwrap().len(), 2);
        assert_eq!(before["items"][0]["count"], 2);
        assert_eq!(before["items"][0]["key_fields"][0]["field_type"], "DOUBLE");
        assert_eq!(before["items"][0]["key_fields"][1]["field_type"], "NULL");
        assert_eq!(before["items"][1]["key_fields"][0]["field_type"], "VARCHAR");
        conn.execute("UPDATE records SET raw_message=? WHERE id=1", [floating])?;
        let after = groups(&conn, &scope, &mode, 10, 0)?;
        assert_eq!(before, after);
        let select = scope.within_bucket(GroupScope {
            mode,
            key_sha256: before["items"][0]["key_sha256"].as_str().unwrap().into(),
        })?;
        assert_eq!(count_records(&conn, &select)?["records"], 2);
        Ok(())
    }

    #[test]
    fn field_paths_group_nested_windows_events_and_replay_exact_typed_buckets() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("windows.jsonl");
        let login = r#"{"winlog":{"channel":"Security","event_id":4625,"a/b":[null]},"winlog.event_id":"literal"}"#;
        fs::write(
            &source,
            format!(
                "{login}\n{login}\n{{\"winlog\":{{\"channel\":\"Security\",\"event_id\":\"4625\",\"a/b\":[null]}}}}\n{{\"winlog\":{{\"channel\":\"System\",\"event_id\":7045}}}}\n"
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let scope = Search::default();
        let mode = GroupMode::FieldPaths {
            paths: vec![
                "/winlog/channel".into(),
                "/winlog/event_id".into(),
                "/winlog/a~1b/0".into(),
            ],
        };
        let result = groups(&conn, &scope, &mode, 10, 0)?;
        let buckets = result["items"].as_array().unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0]["count"], 2);
        assert_eq!(buckets[0]["key_fields"][0]["label"], "Security");
        assert_eq!(buckets[0]["key_fields"][1]["label"], "4625");
        assert_eq!(buckets[0]["key_fields"][1]["field_type"], "UBIGINT");
        assert_eq!(buckets[0]["key_fields"][2]["field_type"], "NULL");
        assert_eq!(buckets[1]["key_fields"][1]["field_type"], "VARCHAR");
        assert_ne!(buckets[0]["key_sha256"], buckets[1]["key_sha256"]);

        conn.execute_batch(
            "CREATE TEMP TABLE lia_timeline_status (first_id BIGINT, last_id BIGINT, status TINYINT);
             INSERT INTO lia_timeline_status VALUES (1,1,0), (3,3,2);",
        )?;
        let reviewed =
            groups_with_status_counts(&conn, &scope, &mode, 10, 0, GroupReviewCounts::Staged)?;
        assert_eq!(reviewed["items"][0]["unreviewed"], 1);
        assert_eq!(reviewed["items"][1]["unreviewed"], 0);
        assert!(buckets[0].get("unreviewed").is_none());
        let pending = groups_with_status_counts(
            &conn,
            &scope,
            &mode,
            10,
            0,
            GroupReviewCounts::NoReviewedRecords,
        )?;
        assert_eq!(pending["items"][0]["unreviewed"], 2);

        let mut capsule = result["bucket_scope"].clone();
        capsule["key_sha256"] = buckets[0]["key_sha256"].clone();
        let replay = serde_json::from_value::<BucketSelection>(capsule)?.selector(None)?;
        assert_eq!(
            classification_scope(&conn, &replay, false)?.members,
            [(1, 2)]
        );

        conn.execute("UPDATE records SET raw_message=? WHERE id=1", [login])?;
        conn.execute("UPDATE records SET raw_message=? WHERE id=2", [login])?;
        assert_eq!(groups(&conn, &scope, &mode, 10, 0)?, result);

        let literal = GroupMode::Field {
            field: "winlog.event_id".into(),
        };
        let literal = groups(&conn, &scope, &literal, 10, 0)?;
        assert_eq!(literal["items"][0]["key"], "literal");
        assert_eq!(literal["items"][0]["count"], 2);
        for invalid in ["winlog.event_id", "/winlog/~2event_id"] {
            let mode = GroupMode::FieldPaths {
                paths: vec![invalid.into()],
            };
            assert!(groups(&conn, &scope, &mode, 10, 0).is_err());
        }
        Ok(())
    }

    #[test]
    fn bucket_scope_replays_nested_exact_fields_without_rounding() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("replay.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"measurement\":{\"values\":[2.948412878275928e-227]},\"result\":\"matched\",\"origin\":\"alpha\"}\n",
                "{\"measurement\":{\"values\":[2.948412878275928e-227]},\"result\":\"matched\",\"origin\":\"beta\"}\n",
                "{\"measurement\":{\"values\":[0]},\"result\":\"matched\",\"origin\":\"alpha\"}\n",
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let search: Search = serde_json::from_str(
            r#"{"where":{"op":"and","terms":[
            {"op":"text","text":"matched"},
            {"op":"or","terms":[
                {"op":"field","field":"measurement","value":{"values":[2.948412878275928e-227]}},
                {"op":"field","field":"origin","value":"inapplicable"}
            ]}
        ]}}"#,
        )?;
        let grouped = groups(
            &conn,
            &search,
            &GroupMode::Field {
                field: "result".into(),
            },
            10,
            0,
        )?;
        assert_eq!(grouped["items"][0]["count"], 2);
        let mut initial = grouped["bucket_scope"].clone();
        assert!(initial.get("canonical_where").is_some());
        assert!(initial["scope"].get("where").is_none());
        initial["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
        let wire = serde_json::to_string(&initial)?;
        let select = serde_json::from_str::<BucketSelection>(&wire)?.selector(None)?;
        assert_eq!(count_records(&conn, &select)?["records"], 2);

        let nested = groups(
            &conn,
            &select,
            &GroupMode::Field {
                field: "origin".into(),
            },
            10,
            0,
        )?;
        let mut next = nested["bucket_scope"].clone();
        assert!(next.get("canonical_where").is_some());
        next["key_sha256"] = nested["items"][0]["key_sha256"].clone();
        let extra: Predicate =
            serde_json::from_str(r#"{"op":"not","term":{"op":"text","text":"beta"}}"#)?;
        let selected = serde_json::from_str::<BucketSelection>(&serde_json::to_string(&next)?)?
            .selector(Some(extra))?;
        assert_eq!(
            records(&conn, &selected, 10, 0, false)?["items"][0]["id"],
            1
        );
        assert_eq!(
            classification_scope(&conn, &selected, false)?.members,
            vec![(1, 1)]
        );
        let audited = selected.audit_scope()?;
        assert!(audited.get("canonical_where").is_some());
        assert!(audited.get("where").is_none());
        let ordinary: Search =
            serde_json::from_str(r#"{"where":{"op":"field","field":"origin","value":"alpha"}}"#)?;
        let ordinary = groups(
            &conn,
            &ordinary,
            &GroupMode::Field {
                field: "result".into(),
            },
            10,
            0,
        )?;
        assert!(ordinary["bucket_scope"].get("canonical_where").is_none());
        assert_eq!(ordinary["bucket_scope"]["scope"]["where"]["value"], "alpha");
        Ok(())
    }

    #[test]
    fn field_group_keys_distinguish_json_types() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("typed.jsonl");
        fs::write(
            &source,
            "{\"field\":1}\n{\"field\":\"1\"}\n{\"field\":null}\n{}\n",
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let mode = GroupMode::Field {
            field: "field".into(),
        };
        let grouped = groups(&conn, &Search::default(), &mode, 10, 0)?;
        let items = grouped["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["key"], "1");
        assert_eq!(items[1]["key"], "1");
        assert_ne!(items[0]["key_type"], items[1]["key_type"]);
        assert_ne!(items[0]["key_sha256"], items[1]["key_sha256"]);
        assert_eq!(items[2]["key_type"], "NULL");

        let typed = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: items[0]["key_sha256"].as_str().unwrap().to_owned(),
            }),
            ..Default::default()
        };
        assert_eq!(
            classification_scope(&conn, &typed, false)?.members,
            vec![(1, 1)]
        );
        Ok(())
    }

    #[test]
    fn wide_field_groups_keep_labels_and_per_record_memory() -> Result<()> {
        use std::io::Write;

        let dir = tempfile::tempdir()?;
        let source = dir.path().join("wide.jsonl");
        let mut file = fs::File::create(&source)?;
        let padding = "x".repeat(10 * 1024 * 1024);
        for _ in 0..7 {
            writeln!(file, r#"{{"action":"opened","padding":"{padding}"}}"#)?;
        }
        drop(file);
        let options = ingest::ImportOptions {
            max_record_bytes: ingest::MAX_RECORD_BYTES,
            ..Default::default()
        };
        let conn = import(&source, options)?;
        let mode = GroupMode::Field {
            field: "action".into(),
        };
        let grouped = groups(&conn, &Search::default(), &mode, 1, 0)?;
        let item = &grouped["items"][0];
        assert_eq!(grouped["complete"], true);
        assert_eq!(grouped["preview_coverage"]["complete"], true);
        assert_eq!(item["count"], 7);
        assert_eq!(item["representative_id"], 1);
        assert_eq!(item["key"], "opened");
        assert_eq!(item["key_type"], "VARCHAR");
        assert_eq!(item["key_truncated"], false);
        let selected = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: item["key_sha256"].as_str().unwrap().to_owned(),
            }),
            ..Default::default()
        };
        assert_eq!(
            classification_scope(&conn, &selected, false)?.members,
            vec![(1, 7)]
        );
        Ok(())
    }

    #[test]
    fn literal_field_keys_and_float_groups_survive_partial_materialization() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("values.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"timestamp\":\"2026-12-10T00:00:00Z\",\"a\\tb\":2.948412878275928e-227}\n",
                "{\"timestamp\":\"2026-12-11T00:00:00Z\",\"a\\tb\":2.948412878275928e-227}\n",
                "{}\n",
            ),
        )?;
        let mut conn = import(&source, ingest::ImportOptions::default())?;
        let mode = GroupMode::Field {
            field: "a\tb".into(),
        };
        let search = Search::default();
        let before = groups(&conn, &search, &mode, 5, 0)?;
        assert_eq!(before["items"].as_array().unwrap().len(), 1);
        assert_eq!(before["items"][0]["count"], 2);
        assert_eq!(before["items"][0]["key_type"], "DOUBLE");
        assert_eq!(before["items"][0]["key"], "2.9484128782759277e-227");

        let cached = crate::materialize::materialize(
            &mut conn,
            1,
            "2026-12-10T00:00:00Z".parse()?,
            "2026-12-11T00:00:00Z".parse()?,
            4096,
            4096,
            &AtomicBool::new(false),
        )?;
        assert_eq!(cached["cached_now"], 1);
        assert_eq!(groups(&conn, &search, &mode, 5, 0)?, before);

        let selected = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: before["items"][0]["key_sha256"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            }),
            ..Default::default()
        };
        assert_eq!(
            classification_scope(&conn, &selected, false)?.members,
            vec![(1, 2)]
        );
        fs::remove_file(source)?;
        let partial = records(&conn, &selected, 5, 0, false)?;
        assert_eq!(partial["items"][0]["id"], 1);
        assert_eq!(partial["omitted"]["unavailable_records"], 2);
        assert_eq!(partial["complete"], false);
        let missing = classification_scope(&conn, &selected, false).unwrap_err();
        assert!(missing.to_string().contains(CONTENT_UNAVAILABLE));
        Ok(())
    }

    #[test]
    fn unrenderable_text_keeps_page_metadata_and_reports_preview_coverage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("original.log");
        fs::write(&source, "First row\n")?;
        let options = ingest::ImportOptions {
            group_index: true,
            ..Default::default()
        };
        let conn = import(&source, options)?;
        let explicit = Search {
            id: Some(1),
            ..Default::default()
        };
        fs::write(source, "Other row\n")?;

        let query = records(&conn, &explicit, 5, 0, false)?;
        assert_eq!(query["complete"], true);
        assert_eq!(query["items"][0]["raw_available"], false);
        assert_eq!(
            query["preview_coverage"],
            json!({"complete":false,"available":0,"unavailable":1})
        );

        let grouped = groups(&conn, &explicit, &GroupMode::Normalized, 5, 0)?;
        assert_eq!(grouped["complete"], true);
        assert_eq!(grouped["items"][0]["count"], 1);
        assert_eq!(grouped["items"][0]["key_available"], false);
        assert_eq!(grouped["preview_coverage"], query["preview_coverage"]);
        Ok(())
    }

    #[test]
    fn nanosecond_bounds_timeline_and_groups_use_full_timestamp_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(
            &source,
            "2026-12-10T03:00:00.000000900Z sample\n2026-12-10T03:00:00.000000500Z sample\n",
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let query = Search {
            from: Some("2026-12-10T03:00:00.000000500Z".into()),
            to: Some("2026-12-10T03:00:00.000000900Z".into()),
            ..Default::default()
        };

        let page = records(&conn, &query, 10, 0, true)?;
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["id"], 2);
        assert_eq!(
            page["items"][0]["timestamp"],
            "2026-12-10T03:00:00.000000500Z"
        );
        assert_eq!(
            classification_scope(&conn, &query, false)?.members,
            vec![(2, 2)]
        );
        let timeline = records(&conn, &Search::default(), 10, 0, true)?;
        assert_eq!(timeline["items"][0]["id"], 2);
        assert_eq!(timeline["items"][1]["id"], 1);

        let grouped = groups(&conn, &Search::default(), &GroupMode::Normalized, 10, 0)?;
        assert_eq!(
            grouped["items"][0]["first_seen"],
            "2026-12-10T03:00:00.000000500Z"
        );
        assert_eq!(
            grouped["items"][0]["last_seen"],
            "2026-12-10T03:00:00.000000900Z"
        );
        assert!(
            conn.execute(
                "UPDATE records SET normalized_submicro_ns = NULL WHERE id = 2",
                [],
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn text_pages_keep_timeline_order_and_count_missing_sources_outside_the_page() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(
            &source,
            concat!(
                "2026-12-10T03:00:00.000000900Z needle first\n",
                "2026-12-10T03:00:00.000000600Z unrelated\n",
                "2026-12-10T03:00:00.000000700Z needle third\n",
                "2026-12-10T03:00:00.000000500Z needle fourth\n",
                "2026-12-10T03:00:00.000000200Z needle before range\n",
                "2026-12-10T03:00:00.000001000Z needle after range\n",
            ),
        )?;
        let mut conn = import(&source, ingest::ImportOptions::default())?;
        let missing = dir.path().join("missing.log");
        fs::write(&missing, "2026-12-10T03:00:00.000000950Z needle missing\n")?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&missing),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        fs::remove_file(missing)?;

        let query = Search {
            text: Some("needle".into()),
            from: Some("2026-12-10T03:00:00.000000500Z".into()),
            to: Some("2026-12-10T03:00:00.000001000Z".into()),
            ..Search::default()
        };
        let first = records(&conn, &query, 1, 0, true)?;
        assert_eq!(first["items"][0]["id"], 4);
        assert_eq!(first["next_after_id"], 4);
        assert_eq!(first["omitted"]["unavailable_records"], 1);
        assert_eq!(first["complete"], false);

        let offset = records(&conn, &query, 1, 1, true)?;
        let keyset = records_page(&conn, &query, 1, 0, true, Some(4))?;
        assert_eq!(offset["items"], keyset["items"]);
        assert_eq!(keyset["items"][0]["id"], 3);
        assert_eq!(keyset["next_after_id"], 3);
        assert_eq!(keyset["omitted"], first["omitted"]);
        let final_page = records_page(&conn, &query, 1, 0, true, Some(3))?;
        assert_eq!(final_page["items"][0]["id"], 1);
        assert_eq!(final_page["next_after_id"], Value::Null);
        assert_eq!(final_page["omitted"], first["omitted"]);
        Ok(())
    }

    #[test]
    fn sparse_text_match_after_probe_budget_keeps_offset_and_cursor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("sparse.log");
        let filler = EARLY_TEXT_CANDIDATES + 1;
        fs::write(
            &source,
            format!(
                concat!(
                    "2026-12-10T03:00:00.000000500Z first hit\n",
                    "{}",
                    "2026-12-10T03:00:00.000000700Z second hit\n",
                    "2026-12-10T03:00:00.000000900Z third hit\n"
                ),
                "2026-12-10T03:00:00.000000500Z unrelated filler\n".repeat(filler)
            ),
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let query = Search {
            text: Some("hit".into()),
            ..Search::default()
        };
        let first = records(&conn, &query, 1, 0, false)?;
        assert_eq!(first["items"][0]["id"], 1);
        assert_eq!(first["next_after_id"], 1);

        let offset = records(&conn, &query, 1, 1, false)?;
        let keyset = records_page(&conn, &query, 1, 0, false, Some(1))?;
        assert_eq!(offset["items"], keyset["items"]);
        let timeline = records_page(&conn, &query, 1, 0, true, Some(1))?;
        assert_eq!(timeline["items"], keyset["items"]);
        assert_eq!(offset["items"][0]["id"], filler + 2);
        assert_eq!(offset["next_after_id"], filler + 2);
        assert_eq!(offset["complete"], true);
        let last = records(&conn, &query, 1, 2, false)?;
        assert_eq!(last["items"][0]["id"], filler + 3);
        assert_eq!(last["next_after_id"], Value::Null);
        Ok(())
    }

    #[test]
    fn neighbors_keep_source_membership_across_noncontiguous_ids() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE records (id BIGINT, source_id BIGINT, byte_offset BIGINT);
             INSERT INTO records VALUES (1, 1, 30), (2, 2, 10), (3, 1, 20), (4, 2, 40), (5, 1, 0);",
        )?;
        assert_eq!(neighbor_ids(&conn, 3, 1)?, vec![5, 1]);
        assert!(neighbor_ids(&conn, 100, 1)?.is_empty());
        Ok(())
    }

    #[test]
    fn available_text_and_groups_survive_a_missing_original() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let present = dir.path().join("present.jsonl");
        let missing = dir.path().join("missing.jsonl");
        fs::write(
            &present,
            "{\"actor\":\"apple\",\"message\":\"sample event\"}\n",
        )?;
        fs::write(
            &missing,
            "{\"actor\":\"pear\",\"message\":\"sample event\"}\n",
        )?;
        let mut conn = import(&present, ingest::ImportOptions::default())?;
        ingest::import_with_cancel(
            &mut conn,
            std::slice::from_ref(&missing),
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        fs::remove_file(&missing)?;

        let search = Search {
            text: Some("sample event".into()),
            ..Default::default()
        };
        let page = records(&conn, &search, 10, 0, false)?;
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["id"], 1);
        assert_eq!(page["complete"], false);
        assert_eq!(page["omitted"]["unavailable_records"], 1);

        for mode in [
            GroupMode::Normalized,
            GroupMode::Exact,
            GroupMode::Field {
                field: "actor".into(),
            },
            GroupMode::Pattern {
                pattern: "sample event".into(),
            },
        ] {
            let grouped = groups(&conn, &Search::default(), &mode, 10, 0)?;
            assert_eq!(grouped["items"].as_array().unwrap().len(), 1);
            assert_eq!(grouped["items"][0]["count"], 1);
            assert_eq!(grouped["complete"], false);
            assert_eq!(grouped["omitted"]["unavailable_records"], 1);
        }

        let group = groups(&conn, &Search::default(), &GroupMode::Normalized, 10, 0)?;
        let selector = Search {
            group: Some(GroupScope {
                mode: GroupMode::Normalized,
                key_sha256: group["items"][0]["key_sha256"].as_str().unwrap().to_owned(),
            }),
            ..Default::default()
        };
        let selected = records(&conn, &selector, 10, 0, false)?;
        assert_eq!(selected["items"].as_array().unwrap().len(), 1);
        assert_eq!(selected["omitted"]["unavailable_records"], 1);
        for strict in [&search, &selector] {
            assert!(
                classification_scope(&conn, strict, false)
                    .unwrap_err()
                    .to_string()
                    .contains(CONTENT_UNAVAILABLE)
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_dates_disclose_undated_metadata_candidates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "2026-12-10T03:00:00Z dated event\nundated event\n")?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let query = Search {
            from: Some("2026-12-10T00:00:00Z".into()),
            ..Default::default()
        };

        for page in [
            records(&conn, &query, 10, 0, false)?,
            records(&conn, &Search::default(), 10, 0, true)?,
            groups(&conn, &query, &GroupMode::Normalized, 10, 0)?,
        ] {
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            assert_eq!(page["complete"], false);
            assert_eq!(page["omitted"]["unknown_timestamps"], 1);
        }
        let all = records(&conn, &Search::default(), 10, 0, false)?;
        assert_eq!(all["items"].as_array().unwrap().len(), 2);
        assert_eq!(all["complete"], true);

        let selection = classification_scope(&conn, &query, false)?;
        assert_eq!(selection.members, vec![(1, 1)]);
        assert_eq!(selection.coverage["complete"], false);
        assert_eq!(selection.coverage["indexed_scope_complete"], false);
        assert_eq!(selection.coverage["omitted"]["unknown_timestamps"], 1);
        Ok(())
    }

    #[test]
    fn groups_report_their_scope_and_incomplete_timestamp_ranges() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "2026-12-10T03:00:00Z sample\nsample\n")?;
        let conn = import(&source, ingest::ImportOptions::default())?;
        let scope = Search {
            source: Some(1),
            text: Some("sample".into()),
            ..Default::default()
        };
        let mode = GroupMode::Pattern {
            pattern: "sample".into(),
        };
        let grouped = groups(&conn, &scope, &mode, 10, 0)?;
        let bucket = &grouped["items"][0];
        assert_eq!(bucket["count"], 2);
        assert_eq!(bucket["undated_records"], 1);
        assert_eq!(grouped["scope"], serde_json::to_value(&scope)?);
        assert_eq!(grouped["membership_replayable"], true);

        let nested = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: bucket["key_sha256"].as_str().unwrap().into(),
            }),
            ..serde_json::from_value(grouped["scope"].clone())?
        };
        let selection = classification_scope(&conn, &nested, false)?;
        assert_eq!(selection.records, 2);
        assert_eq!(selection.members, vec![(1, 2)]);
        let grouped = groups(&conn, &nested, &GroupMode::Exact, 10, 0)?;
        assert_eq!(grouped["scope"], serde_json::to_value(&nested)?);
        assert_eq!(grouped["membership_replayable"], true);
        let mut capsule = grouped["bucket_scope"].clone();
        capsule["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
        let selected = serde_json::from_value::<BucketSelection>(capsule)?.selector(None)?;
        assert_eq!(count_records(&conn, &selected)?["records"], 1);
        Ok(())
    }

    #[test]
    fn group_counts_cover_all_ranks_and_ungrouped_matches_even_on_an_empty_page() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("mixed.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"bucket\":\"red\",\"message\":\"scope\"}\n",
                "{\"bucket\":\"red\",\"message\":\"scope\"}\n",
                "{\"bucket\":\"blue\",\"message\":\"scope\"}\n",
                "{\"message\":\"scope\"}\n",
                "{\"bucket\":\"black\",\"message\":\"filtered\"}\n",
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let search = Search {
            text: Some("scope".into()),
            ..Search::default()
        };
        let mode = GroupMode::Field {
            field: "bucket".into(),
        };
        let first = groups(&conn, &search, &mode, 1, 0)?;
        let second = groups(&conn, &search, &mode, 1, 1)?;
        let past_end = groups(&conn, &search, &mode, 1, 4)?;
        for page in [&first, &second, &past_end] {
            assert_eq!(page["matching_records"], 4);
            assert_eq!(page["grouped_records"], 3);
            assert_eq!(page["excluded_records"], 1);
            assert_eq!(page["total_groups"], 2);
            assert!(page.get("empty_reason").is_none());
        }
        assert_eq!(first["items"][0]["key"], "red");
        assert_eq!(second["items"][0]["key"], "blue");
        assert_eq!(past_end["items"], json!([]));
        assert!(past_end["next_offset"].is_null());

        let missing = groups(
            &conn,
            &search,
            &GroupMode::Field {
                field: "missing".into(),
            },
            1,
            0,
        )?;
        assert_eq!(missing["total_groups"], 0);
        assert_eq!(missing["matching_records"], 4);
        assert_eq!(missing["excluded_records"], 4);
        assert_eq!(missing["empty_reason"], "group_fields_unavailable");
        let empty = groups(
            &conn,
            &Search {
                text: Some("absent".into()),
                ..Search::default()
            },
            &mode,
            1,
            0,
        )?;
        assert_eq!(empty["total_groups"], 0);
        assert_eq!(empty["matching_records"], 0);
        assert_eq!(empty["excluded_records"], 0);
        assert_eq!(empty["empty_reason"], "no_matching_records");
        Ok(())
    }

    #[test]
    fn utc_buckets_stay_chronological_and_replay_without_original_text() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("clock.log");
        fs::write(
            &source,
            concat!(
                "2026-10-01T02:00:00.000000001Z third chronological event\n",
                "2026-10-01T02:59:59.999999999+01:00 first chronological event\n",
                "2026-10-01T02:00:00Z second chronological event\n",
                "event without a timestamp\n",
            ),
        )?;
        let conn = import(&source, Default::default())?;
        fs::remove_file(&source)?;
        let mode = GroupMode::Time {
            interval: TimeInterval::Hour,
        };
        let scope = Search::default();
        let grouped = groups(&conn, &scope, &mode, 10, 0)?;
        assert_eq!(
            grouped["items"][0]["bucket_start"],
            "2026-10-01T01:00:00.000000Z"
        );
        assert_eq!(grouped["items"][0]["count"], 1);
        assert_eq!(
            grouped["items"][1]["bucket_start"],
            "2026-10-01T02:00:00.000000Z"
        );
        assert_eq!(grouped["items"][1]["bucket_end"], "2026-10-01T03:00:00Z");
        assert_eq!(grouped["matching_records"], 4);
        assert_eq!(grouped["excluded_records"], 1);
        assert_eq!(grouped["total_groups"], 2);
        assert_eq!(grouped["items"][1]["count"], 2);
        assert_eq!(grouped["omitted"]["unknown_timestamps"], 1);
        assert_eq!(grouped["omitted"]["unavailable_records"], 0);
        assert_eq!(grouped["complete"], false);
        let mut capsule = grouped["bucket_scope"].clone();
        capsule["key_sha256"] = grouped["items"][1]["key_sha256"].clone();
        let selection = serde_json::from_value::<BucketSelection>(capsule)?.selector(None)?;
        let selected = count_records(&conn, &selection)?;
        assert_eq!(selected["records"], 2);
        assert_eq!(selected["omitted"]["unknown_timestamps"], 1);
        assert_eq!(selected["omitted"]["unavailable_records"], 0);
        Ok(())
    }

    #[test]
    fn group_clocks_follow_each_buckets_membership_without_combining_sources() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let first = fixture.path().join("first.csv");
        fs::write(
            &first,
            concat!(
                "timestamp,unit\n",
                "2026-04-12T09:10:00.000000900,A\n",
                "2026-04-12T09:10:00.000000001,A\n",
                "unknown,A\n",
                "2026-04-12T12:00:00,B\n",
                "2026-04-12T14:00:00+02:00,C\n",
                "unknown,D\n",
            ),
        )?;
        let mut conn = import(&first, Default::default())?;
        let second = fixture.path().join("second.csv");
        fs::write(&second, "timestamp,unit\n2026-04-12T10:00:00,B\n")?;
        ingest::import(&mut conn, &[second], &Default::default())?;
        let mode = GroupMode::Field {
            field: "unit".into(),
        };
        let result = groups(&conn, &Search::default(), &mode, 10, 0)?;
        assert_eq!(result["complete"], true);
        assert_eq!(result["grouped_records"], 7);
        assert_eq!(result["excluded_records"], 0);
        let items = &result["items"];
        let local = &items[0];
        assert_eq!(local["key"], "A");
        assert_eq!(local["time_basis"], "source_local");
        assert_eq!(local["source_id"], 1);
        assert_eq!(local["first_seen"], "2026-04-12T09:10:00.000000001");
        assert_eq!(local["last_seen"], "2026-04-12T09:10:00.000000900");
        assert_eq!(local["undated_records"], 1);

        let shared = &items[1];
        assert_eq!(shared["key"], "B");
        assert_eq!(shared["source_count"], 2);
        assert_eq!(shared["time_basis"], "utc");
        assert!(shared.get("source_id").is_none());
        assert!(shared["first_seen"].is_null() && shared["last_seen"].is_null());
        assert_eq!(shared["undated_records"], 2);
        assert_eq!(shared["local_only_records"], 2);

        let utc = &items[2];
        assert_eq!(utc["key"], "C");
        assert_eq!(utc["time_basis"], "utc");
        assert_eq!(utc["first_seen"], "2026-04-12T12:00:00.000000Z");
        assert_eq!(utc["undated_records"], 0);
        assert!(utc.get("local_only_records").is_none());
        let unknown = &items[3];
        assert_eq!(unknown["key"], "D");
        assert_eq!(unknown["undated_records"], 1);
        assert!(unknown.get("local_only_records").is_none());
        assert!(unknown["first_seen"].is_null() && unknown["last_seen"].is_null());

        let single = Search {
            source: Some(2),
            ..Default::default()
        };
        let scoped = groups(&conn, &single, &mode, 10, 0)?;
        assert_eq!(scoped["items"][0]["source_id"], 2);
        assert_eq!(scoped["items"][0]["time_basis"], "source_local");
        assert_eq!(scoped["items"][0]["undated_records"], 0);
        let utc_hour = GroupMode::Time {
            interval: TimeInterval::Hour,
        };
        let buckets = groups(&conn, &single, &utc_hour, 10, 0)?;
        assert_eq!(buckets["total_groups"], 0);
        assert_eq!(buckets["excluded_records"], 1);
        assert_eq!(buckets["omitted"]["unknown_timestamps"], 1);
        let bounded = Search {
            from: Some("2026-04-12T00:00:00Z".into()),
            ..single
        };
        let filtered = groups(&conn, &bounded, &mode, 10, 0)?;
        assert_eq!(filtered["matching_records"], 0);
        assert_eq!(filtered["omitted"]["unknown_timestamps"], 1);
        Ok(())
    }

    #[test]
    fn field_groups_use_the_local_clock_of_their_range_and_replayed_bucket() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("measurements.jsonl");
        fs::write(
            &source,
            concat!(
                r#"{"timestamp":"2026-04-12T09:45:00+03:00","sensor":{"unit":"A"}}"#,
                "\n",
                r#"{"timestamp":"2026-04-12T09:10:00.000000001","sensor":{"unit":"A"}}"#,
                "\n",
            ),
        )?;
        let conn = import(&source, Default::default())?;
        let all = Search {
            source: Some(1),
            ..Default::default()
        };
        let local = Search {
            local_from: Some("2026-04-12T09:00:00".into()),
            local_to: Some("2026-04-12T10:00:00".into()),
            ..all.clone()
        };
        let hour = GroupMode::LocalTime {
            interval: TimeInterval::Hour,
        };
        let buckets = groups(&conn, &all, &hour, 10, 0)?;
        let mut bucket = buckets["bucket_scope"].clone();
        bucket["key_sha256"] = buckets["items"][0]["key_sha256"].clone();
        let replay = serde_json::from_value::<BucketSelection>(bucket)?.selector(None)?;
        let mode = GroupMode::FieldPaths {
            paths: vec!["/sensor/unit".into()],
        };
        for scope in [&local, &replay] {
            let result = groups(&conn, scope, &mode, 10, 0)?;
            let row = &result["items"][0];
            assert_eq!(result["time_basis"], "source_local");
            assert_eq!(row["time_basis"], "source_local");
            assert_eq!(row["source_id"], 1);
            assert_eq!(row["count"], 2);
            assert_eq!(row["undated_records"], 0);
            assert_eq!(row["first_seen"], "2026-04-12T09:10:00.000000001");
            assert_eq!(row["last_seen"], "2026-04-12T09:45:00.000000");
        }
        let utc = groups(&conn, &all, &mode, 10, 0)?;
        assert_eq!(utc["items"][0]["time_basis"], "utc");
        assert_eq!(utc["items"][0]["local_only_records"], 1);
        assert_eq!(utc["items"][0]["undated_records"], 1);
        assert_eq!(utc["items"][0]["first_seen"], "2026-04-12T06:45:00.000000Z");
        Ok(())
    }

    #[test]
    fn indexed_bounds_use_source_order_including_undated_endpoints() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("readings.csv");
        fs::write(
            &original,
            concat!(
                "timestamp,value\n",
                "2026-01-01T04:05:06.000000025,first\n",
                "2026-01-01T04:05:06.000000003,early\n",
                "unknown,last\n",
            ),
        )?;
        let mut conn = import(&original, Default::default())?;
        let other = fixture.path().join("other.jsonl");
        fs::write(
            &other,
            concat!(
                "{\"unit\":\"undated\"}\n",
                "{\"timestamp\":\"2026-04-01T01:00:00.000000010+01:00\"}\n",
            ),
        )?;
        ingest::import(&mut conn, &[other], &Default::default())?;
        // Archived evidence still needs review after the original moves offline.
        conn.execute(
            "UPDATE sources SET active=false, archived=true WHERE id=1",
            [],
        )?;
        // An additive import can assign a higher ID at an earlier offset.
        conn.execute("UPDATE records SET id=7 WHERE id=1", [])?;
        fs::remove_file(original)?;
        assert!(indexed_source_bounds(&conn, &[])?.is_empty());
        let bounds = indexed_source_bounds(&conn, &[2, 1])?;
        assert_eq!(bounds.len(), 2);
        assert_eq!(
            bounds[0],
            json!({
                "source_id":1, "records":3,
                "first_record_ref":"E7","last_record_ref":"E3",
                "file_order_warnings":{"local":{"first_record_timestamp":"earlier_records_exist","last_record_timestamp":"undated"}},
                "local":{"known":2,
                    "min":"2026-01-01T04:05:06.000000003", "min_ref":"E2",
                    "max":"2026-01-01T04:05:06.000000025", "max_ref":"E7",
                    "first_record_timestamp":"2026-01-01T04:05:06.000000025",
                    "last_record_timestamp":null}
            })
        );
        assert_eq!(bounds[1]["source_id"], 2);
        assert_eq!(bounds[1]["records"], 2);
        assert_eq!(bounds[1]["first_record_ref"], "E4");
        assert_eq!(bounds[1]["last_record_ref"], "E5");
        assert_eq!(bounds[1]["utc"]["known"], 1);
        assert_eq!(bounds[1]["utc"]["first_record_timestamp"], Value::Null);
        assert_eq!(
            bounds[1]["utc"]["last_record_timestamp"],
            "2026-04-01T00:00:00.000000010Z"
        );
        assert_eq!(bounds[1]["utc"]["max_ref"], "E5");
        assert_eq!(indexed_source_bounds(&conn, &[1])?, [bounds[0].clone()]);
        Ok(())
    }

    #[test]
    fn count_bounds_follow_dated_matches_and_preserve_each_clock() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("readings.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"timestamp\":\"2026-03-01T13:00:00.000000009+02:00\",\"unit\":\"alpha\"}\n",
                "{\"timestamp\":\"2026-03-01T13:00:00.000000001+01:00\",\"unit\":\"alpha\"}\n",
                "{\"timestamp\":\"2026-03-01T13:00:00.000000009\",\"unit\":\"alpha\"}\n",
                "{\"unit\":\"alpha\",\"label\":\"undated\"}\n",
                "{\"timestamp\":\"2026-04-01T00:00:00Z\",\"unit\":\"beta\"}\n"
            ),
        )?;
        let mut conn = import(&source, Default::default())?;
        let other = fixture.path().join("other.jsonl");
        fs::write(&other, "{\"timestamp\":\"2026-06-01T00:00:00Z\"}\n")?;
        ingest::import(&mut conn, &[other], &Default::default())?;
        let scoped = Search {
            text: Some("alpha".into()),
            ..Default::default()
        };
        let count = count_records(&conn, &scoped)?;
        assert_eq!(count["records"], 4);
        let field: Search = serde_json::from_value(json!({
            "where":{"op":"field","field":"unit","value":"alpha"}
        }))?;
        assert_eq!(
            count_records(&conn, &field)?["time_bounds"],
            count["time_bounds"]
        );
        // Switching a matching row from an original reference to cached text
        // must preserve the clock and evidence ID selected by either filter.
        let raw = fs::read_to_string(&source)?;
        conn.execute(
            "UPDATE records SET raw_message=? WHERE id=1",
            [raw.lines().next().unwrap()],
        )?;
        for search in [&scoped, &field] {
            assert_eq!(
                count_records(&conn, search)?["time_bounds"],
                count["time_bounds"]
            );
        }
        assert_eq!(
            count["time_bounds"],
            json!({
                "utc":{"known":2,"min":"2026-03-01T11:00:00.000000009Z",
                    "max":"2026-03-01T12:00:00.000000001Z","min_ref":"E1","max_ref":"E2"},
                "local":{"source_id":1,"known":3,"min":"2026-03-01T13:00:00.000000001",
                    "max":"2026-03-01T13:00:00.000000009","min_ref":"E2","max_ref":"E3"}
            })
        );
        let all = count_records(&conn, &Search::default())?;
        assert_eq!(all["time_bounds"]["utc"]["max_ref"], "E6");
        assert!(all["time_bounds"].get("local").is_none());
        for (text, hits) in [("undated", 1), ("absent", 0)] {
            let count = count_records(
                &conn,
                &Search {
                    text: Some(text.into()),
                    ..Default::default()
                },
            )?;
            assert_eq!(count["records"], hits);
            assert!(count.get("time_bounds").is_none());
        }
        // The top-level pattern count is a search population, not a hit set.
        let pattern = count_literal_patterns(&conn, &scoped, &["alpha".into()])?;
        assert!(pattern.get("time_bounds").is_none());
        Ok(())
    }

    #[test]
    fn utc_sort_suggests_a_separate_local_query_only_for_usable_clocks() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("events.jsonl");
        fs::write(
            &source,
            concat!(
                "{\"timestamp\":\"2026-01-01T12:15:00\",\"unit\":\"alpha\"}\n",
                "{\"timestamp\":\"2026-01-01T12:10:00\",\"unit\":\"beta\"}\n",
                "{\"unit\":\"alpha\"}\n",
            ),
        )?;
        let mut conn = import(&source, Default::default())?;
        let other = fixture.path().join("undated.log");
        fs::write(&other, "no recorded clock\n")?;
        ingest::import(&mut conn, &[other], &Default::default())?;

        let search = Search {
            source: Some(1),
            text: Some("alpha".into()),
            ..Default::default()
        };
        let utc = records_page(&conn, &search, 10, 0, true, None)?;
        assert_eq!(utc["items"], json!([]));
        assert_eq!(utc["complete"], false);
        assert_eq!(utc["omitted"]["unknown_timestamps"], 3);
        let hint = utc["timeline_guidance"].as_str().unwrap();
        assert!(hint.contains("2 before time and content filters"));
        assert!(hint.contains("source=1") && hint.contains("sort=local_timestamp"));
        let local = records_page_projected(&conn, &search, 10, 0, RecordOrder::Local, None, None)?;
        assert_eq!(local["items"][0]["id"], 1);
        assert_eq!(local["items"][0]["timestamp"], Value::Null);
        assert!(local.get("timeline_guidance").is_none());

        let all = records_page(&conn, &Search::default(), 10, 0, true, None)?;
        assert!(
            all["timeline_guidance"]
                .as_str()
                .unwrap()
                .contains("one explicit source")
        );
        let undated = Search {
            source: Some(2),
            ..Default::default()
        };
        let page = records_page(&conn, &undated, 10, 0, true, None)?;
        assert_eq!(page["omitted"]["unknown_timestamps"], 1);
        assert!(page.get("timeline_guidance").is_none());
        Ok(())
    }

    #[test]
    fn local_clock_ranges_sort_and_group_with_one_indexed_source() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let original = fixture.path().join("source.csv");
        fs::write(
            &original,
            concat!(
                "TimeCreated,EventId,Note\n",
                "2026-10-01T02:10:00.000000003,4624,match\n",
                "2026-10-01T02:10:00.000000001,4624,match\n",
                "2026-10-01T03:20:00+01:00,4634,match\n",
                "unparseable,4624,match\n",
                "2026-10-01T02:10:00.000000003,4648,match\n"
            ),
        )?;
        let mut conn = import(&original, Default::default())?;
        let unrelated = fixture.path().join("other.log");
        fs::write(&unrelated, "2026-10-01T02:10:00.000000002 other source\n")?;
        ingest::import(&mut conn, &[unrelated], &Default::default())?;
        let window = Search {
            source: Some(1),
            text: Some("match".into()),
            local_from: Some("2026-10-01T02:10:00.000000001".into()),
            local_to: Some("2026-10-01T03:00:00".into()),
            ..Default::default()
        };
        let first = records_page_projected(&conn, &window, 2, 0, RecordOrder::Local, None, None)?;
        assert_eq!(first["items"][0]["id"], 2);
        assert_eq!(first["items"][1]["id"], 1);
        assert_eq!(
            first["items"][0]["local_timestamp"],
            "2026-10-01T02:10:00.000000001"
        );
        assert_eq!(first["items"][0]["timestamp"], Value::Null);
        assert_eq!(first["time_basis"], "source_local");
        assert_eq!(first["omitted"]["unknown_local_timestamps"], 1);
        assert_eq!(first["omitted"]["unknown_timestamps"], 0);
        let all = Search {
            source: Some(1),
            ..Default::default()
        };
        for count in [
            count_records(&conn, &all)?,
            count_literal_patterns(&conn, &all, &["match".into()])?,
        ] {
            assert_eq!(count["with_utc_timestamp"], 1);
            assert_eq!(count["without_utc_timestamp"], 4);
            assert_eq!(count["with_local_timestamp"], 4);
            assert_eq!(count["without_local_timestamp"], 1);
        }
        assert_eq!(first["complete"], false);
        let resumed =
            records_page_projected(&conn, &window, 2, 0, RecordOrder::Local, Some(1), None)?;
        assert_eq!(resumed["items"][0]["id"], 5);
        assert_eq!(resumed["items"].as_array().unwrap().len(), 1);
        assert!(
            records_page_projected(&conn, &window, 2, 0, RecordOrder::Local, Some(6), None)
                .is_err()
        );
        let in_window = count_records(&conn, &window)?;
        assert_eq!(in_window["records"], 3);
        assert_eq!(in_window["complete"], false);
        assert_eq!(in_window["omitted"]["unknown_local_timestamps"], 1);
        assert_eq!(in_window["time_bounds"]["local"]["known"], 3);
        assert_eq!(in_window["time_bounds"]["local"]["min_ref"], "E2");
        assert_eq!(in_window["time_bounds"]["local"]["max_ref"], "E5");
        assert!(in_window["time_bounds"].get("utc").is_none());
        let exclusive = Search {
            local_to: Some("2026-10-01T02:10:00.000000003".into()),
            ..window.clone()
        };
        assert_eq!(count_records(&conn, &exclusive)?["records"], 1);

        fs::remove_file(&original)?;
        let scope = Search {
            source: Some(1),
            ..Default::default()
        };
        let mode = GroupMode::LocalTime {
            interval: TimeInterval::Hour,
        };
        let grouped = groups(&conn, &scope, &mode, 10, 0)?;
        assert_eq!(
            grouped["items"][0]["bucket_start"],
            "2026-10-01T02:00:00.000000"
        );
        assert_eq!(
            grouped["items"][0]["bucket_end"],
            "2026-10-01T03:00:00.000000"
        );
        assert_eq!(grouped["items"][0]["count"], 3);
        assert_eq!(
            grouped["items"][1]["first_seen"],
            "2026-10-01T03:20:00.000000"
        );
        assert_eq!(grouped["items"][1]["count"], 1);
        assert_eq!(grouped["omitted"]["unknown_local_timestamps"], 1);
        let mut capsule = grouped["bucket_scope"].clone();
        capsule["key_sha256"] = grouped["items"][0]["key_sha256"].clone();
        let replay = serde_json::from_value::<BucketSelection>(capsule)?.selector(None)?;
        assert_eq!(count_records(&conn, &replay)?["records"], 3);

        let utc = records_page(&conn, &scope, 10, 0, true, None)?;
        assert_eq!(utc["items"][0]["id"], 3);
        assert_eq!(utc["items"][0]["timestamp"], "2026-10-01T02:20:00.000000Z");
        assert_eq!(utc["omitted"]["unknown_timestamps"], 4);
        let wrong = Search {
            local_from: Some("2026-10-01T02:00:00+01:00".into()),
            ..scope.clone()
        };
        assert!(
            count_records(&conn, &wrong)
                .unwrap_err()
                .to_string()
                .contains("offsetless")
        );
        let mixed = Search {
            from: Some("2026-10-01T02:00:00Z".into()),
            ..window
        };
        assert!(
            count_records(&conn, &mixed)
                .unwrap_err()
                .to_string()
                .contains("UTC time")
        );
        assert!(
            groups(&conn, &Search::default(), &mode, 1, 0)
                .unwrap_err()
                .to_string()
                .contains("explicit indexed source")
        );

        // An additive import can give an earlier source offset a later ID.
        conn.execute("UPDATE records SET id=20 WHERE id=2", [])?;
        conn.execute(
            "UPDATE records SET normalized_timestamp = TIMESTAMP '2026-10-01 04:00:00',
             normalized_submicro_ns = CASE WHEN id=1 THEN 17 ELSE 0 END WHERE id IN (1,20)",
            [],
        )?;
        let stats = source_clock_stats(&conn, 1)?;
        assert_eq!(stats["records"], 5);
        assert_eq!(
            stats["local"],
            json!({"known":4,"unknown":1,"adjacent_inversions":2,
            "min":"2026-10-01T02:10:00.000000001","max":"2026-10-01T03:20:00.000000",
            "first_known":"2026-10-01T02:10:00.000000003","last_known":"2026-10-01T02:10:00.000000003",
            "first_record_timestamp":"2026-10-01T02:10:00.000000003","last_record_timestamp":"2026-10-01T02:10:00.000000003"})
        );
        assert_eq!(
            stats["utc"],
            json!({"known":3,"unknown":2,"adjacent_inversions":2,
            "min":"2026-10-01T02:20:00.000000Z","max":"2026-10-01T04:00:00.000000017Z",
            "first_known":"2026-10-01T04:00:00.000000017Z","last_known":"2026-10-01T02:20:00.000000Z",
            "first_record_timestamp":"2026-10-01T04:00:00.000000017Z","last_record_timestamp":null})
        );
        conn.execute(
            "UPDATE records SET local_timestamp=NULL, local_submicro_ns=NULL WHERE id=1",
            [],
        )?;
        let no_local_start = source_clock_stats(&conn, 1)?;
        assert_eq!(
            no_local_start["local"]["first_record_timestamp"],
            Value::Null
        );
        assert_eq!(
            no_local_start["local"]["first_known"],
            "2026-10-01T02:10:00.000000001"
        );
        assert!(
            source_clock_stats(&conn, 999)
                .unwrap_err()
                .to_string()
                .contains("Unknown indexed source")
        );
        Ok(())
    }

    #[test]
    fn classification_rejects_stale_current_indexes_but_preserves_historical_selection()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "sample event\n")?;
        let mut conn = import(
            &source,
            ingest::ImportOptions {
                group_index: true,
                ..Default::default()
            },
        )?;
        let healthy = dir.path().join("healthy.log");
        fs::write(&healthy, "another healthy original\n")?;
        ingest::import_with_cancel(
            &mut conn,
            &[healthy],
            &ingest::ImportOptions::default(),
            &AtomicBool::new(false),
        )?;
        let scope = Search {
            source: Some(1),
            ..Default::default()
        };
        let groups = groups(&conn, &scope, &GroupMode::Normalized, 10, 0)?;
        let mut grouped = Search {
            group: Some(GroupScope {
                mode: GroupMode::Normalized,
                key_sha256: groups["items"][0]["key_sha256"].as_str().unwrap().into(),
            }),
            ..scope.clone()
        };

        fs::write(&source, "sample event\nadditional event\n")?;
        for selector in [&Search::default(), &scope, &grouped] {
            let error = classification_scope(&conn, selector, true).unwrap_err();
            assert!(error.to_string().contains("current indexes with changed"));
        }
        fs::remove_file(&source)?;
        let error = classification_scope(&conn, &grouped, false).unwrap_err();
        assert!(error.to_string().contains("current indexes with changed"));
        let other = Search {
            source: Some(2),
            ..Default::default()
        };
        let selection = classification_scope(&conn, &other, false)?;
        assert_eq!(selection.members, vec![(2, 2)]);
        assert_eq!(selection.coverage["complete"], true);

        let explicit = Search {
            id: Some(1),
            ..scope
        };
        let record = classification_scope(&conn, &explicit, false)?;
        assert_eq!(record.members, vec![(1, 1)]);
        assert_eq!(record.coverage["complete"], true);

        ingest::archive_source(&conn, 1)?;
        let history = classification_scope(&conn, &grouped, false)?;
        assert_eq!(history.members, vec![(1, 1)]);
        assert_eq!(history.coverage["inventory_scope"]["historical"], true);
        assert_eq!(
            history.coverage["inventory_scope"]["original_status"],
            "missing"
        );
        grouped.source = None;
        assert!(classification_scope(&conn, &grouped, false).is_err());
        Ok(())
    }

    #[test]
    fn invalid_record_scope_is_not_a_complete_zero_match() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("first.log");
        fs::write(&source, "alpha\n")?;
        let mut conn = import(&source, Default::default())?;
        let other = dir.path().join("second.log");
        fs::write(&other, "beta\n")?;
        ingest::import(&mut conn, &[other], &Default::default())?;

        let search = Search {
            source: Some(1),
            id: Some(1),
            text: Some("beta".into()),
            ..Default::default()
        };
        let valid = count_records(&conn, &search)?;
        assert_eq!(valid["records"], 0);
        assert_eq!(valid["complete"], true);
        let other_source = Search {
            source: Some(2),
            ..search.clone()
        };
        let mismatch = count_records(&conn, &other_source)?;
        assert_eq!(mismatch["records"], 0);
        assert_eq!(mismatch["empty_reason"], "record_outside_source");
        for source in [None, Some(2)] {
            let invalid = Search {
                source,
                id: Some(3),
                ..search.clone()
            };
            let count = count_records(&conn, &invalid).unwrap_err();
            let query = records(&conn, &invalid, 10, 0, false).unwrap_err();
            for error in [count, query] {
                assert!(error.to_string().contains("E3"), "{error}");
            }
        }
        Ok(())
    }

    #[test]
    fn filtered_index_reports_partial_source_scope_even_on_zero_hits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.log");
        fs::write(&source, "alpha event\nbeta event\n")?;
        let conn = import(
            &source,
            ingest::ImportOptions {
                contains: Some("alpha".into()),
                ..Default::default()
            },
        )?;

        let search = Search {
            text: Some("beta".into()),
            ..Default::default()
        };
        let result = records(&conn, &search, 10, 0, false)?;
        assert_eq!(result["items"], json!([]));
        assert_eq!(result["complete"], false);
        assert_eq!(result["indexed_scope_complete"], true);
        assert_eq!(result["source_scope"]["filtered_sources"], 1);
        assert_eq!(result["source_scope"]["filtered_records"], 1);

        let error = classification_scope(&conn, &search, false).unwrap_err();
        assert!(error.to_string().contains("incomplete scope"));
        let selection = classification_scope(&conn, &Search::default(), true)?;
        assert_eq!(selection.records, 1);
        assert_eq!(selection.coverage["complete"], false);
        assert_eq!(selection.coverage["indexed_scope_complete"], true);
        assert_eq!(selection.coverage["source_scope"]["filtered_records"], 1);

        let explicit = Search {
            id: Some(1),
            ..Default::default()
        };
        assert_eq!(records(&conn, &explicit, 10, 0, false)?["complete"], true);
        assert_eq!(overview(&conn)?["batches"], 1);
        Ok(())
    }

    #[test]
    fn field_candidates_distinguish_missing_keys_from_failed_parses() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("events.jsonl");
        fs::write(
            &source,
            "{\"actor\":\"apple\"}\n{\"actor\":\"banana\"\n{}\n",
        )?;
        let conn = import(&source, ingest::ImportOptions::default())?;

        let mode = GroupMode::Field {
            field: "actor".into(),
        };
        let result = groups(&conn, &Search::default(), &mode, 10, 0)?;
        assert_eq!(result["items"][0]["key"], "apple");
        assert_eq!(result["complete"], false);
        assert_eq!(result["indexed_scope_complete"], false);
        assert_eq!(result["omitted"]["unparsed_candidates"], 1);

        let key = result["items"][0]["key_sha256"].as_str().unwrap();
        let scope = Search {
            group: Some(GroupScope {
                mode,
                key_sha256: key.into(),
            }),
            ..Default::default()
        };
        assert_eq!(
            records(&conn, &scope, 10, 0, false)?["omitted"]["unparsed_candidates"],
            1
        );
        assert!(classification_scope(&conn, &scope, false).is_err());

        let body = Search {
            text: Some("banana".into()),
            ..Default::default()
        };
        let result = records(&conn, &body, 10, 0, false)?;
        assert_eq!(result["complete"], true);
        assert_eq!(result["items"][0]["parse_failed"], true);
        assert_eq!(result["items"][0]["parsed_fields"], Value::Null);
        Ok(())
    }
}
