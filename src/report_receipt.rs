use std::collections::{BTreeMap, VecDeque};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use crate::report_review::{EvidenceState, MAX_ADD_CHECKS, Request};

const MAX_REVIEWS: usize = 8;
const MAX_TOTAL_CHECKS: usize = 16;

#[derive(Default)]
pub(crate) struct Reviews {
    captures: VecDeque<Capture>,
}

struct Capture {
    session: String,
    token: String,
    request: Request,
    draft_sha256: String,
    scope_sha256: String,
    reviewed_markdown_sha256: String,
    next_offset: Option<usize>,
    last_offset: usize,
    page: Value,
    unresolved_citations: u64,
    unpassed_checks: u64,
    evidence: BTreeMap<i64, EvidenceState>,
    checks: Vec<Value>,
    completed_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub(crate) struct Receipt<'a> {
    draft_sha256: &'a str,
    scope_sha256: &'a str,
    reviewed_markdown_sha256: &'a str,
    completed_at: DateTime<Utc>,
    check_count: usize,
    checks: &'a [Value],
    decode_json: &'a [String],
    unverified_at_review: usize,
    narrative_assessed_by_core: bool,
    #[serde(skip)]
    evidence: &'a BTreeMap<i64, EvidenceState>,
}

impl Receipt<'_> {
    pub(crate) fn reviewed_original(&self, id: i64) -> Result<&EvidenceState> {
        self.evidence.get(&id).with_context(|| {
            format!("Original state for [E{id}] is missing from review. Review the draft again.")
        })
    }
}

impl Reviews {
    pub(crate) fn page(
        &mut self,
        session: &str,
        mut request: Request,
        draft_sha256: &str,
        rendered_sha256: &str,
        read: impl FnOnce(Request) -> Result<Value>,
    ) -> Result<Value> {
        let offset = request.offset.unwrap_or_default();
        if let Some(token) = request.snapshot.take() {
            let capture = self.captures.iter_mut().find(|item| {
                item.token == token && item.session == session && item.request.path == request.path
            }).context("Report review snapshot is unavailable. Restart from offset zero without snapshot.")?;
            ensure!(
                capture.draft_sha256 == draft_sha256,
                "The report draft changed since review. Restart report_review from offset zero."
            );
            ensure!(
                capture.reviewed_markdown_sha256 == rendered_sha256,
                "The rendered Markdown changed since review. Restart report_review from offset zero."
            );
            if request.add_checks {
                ensure!(
                    capture.completed_at.is_some(),
                    "Add checks after completing report_review with its snapshot."
                );
                ensure!(
                    (1..=MAX_ADD_CHECKS).contains(&request.checks.len()),
                    "Add 1–{MAX_ADD_CHECKS} checks per request."
                );
                ensure!(
                    capture.checks.len() + request.checks.len() <= MAX_TOTAL_CHECKS,
                    "A completed review can contain at most {MAX_TOTAL_CHECKS} checks."
                );
                let decode_json = request.decode_json.clone();
                return capture.add_checks(read(request)?, decode_json);
            }
            if offset == capture.last_offset {
                return Ok(capture.page.clone());
            }
            ensure!(
                capture.next_offset == Some(offset),
                "Continue report_review at its returned next_offset or restart from offset zero."
            );
            let mut page_request = capture.request.clone();
            page_request.offset = Some(offset);
            capture.accept(offset, read(page_request)?)?;
            return Ok(capture.page.clone());
        }
        ensure!(
            !request.add_checks,
            "Provide the completed review snapshot when adding checks."
        );
        ensure!(
            offset == 0,
            "Start report_review at offset zero, then continue with its snapshot and next_offset."
        );
        let page = read(request.clone())?;
        let scope_sha256 = page["review_scope_sha256"]
            .as_str()
            .context("Missing report review scope")?
            .to_owned();
        let mut capture = Capture {
            session: session.to_owned(),
            token: crate::core::secret()?,
            request,
            draft_sha256: draft_sha256.to_owned(),
            scope_sha256,
            reviewed_markdown_sha256: rendered_sha256.to_owned(),
            next_offset: None,
            last_offset: 0,
            page: Value::Null,
            unresolved_citations: 0,
            unpassed_checks: 0,
            evidence: BTreeMap::new(),
            checks: Vec::new(),
            completed_at: None,
        };
        capture.accept(offset, page)?;
        self.captures
            .retain(|old| !(old.session == session && old.request.path == capture.request.path));
        if self.captures.len() == MAX_REVIEWS {
            self.captures.pop_front();
        }
        let page = capture.page.clone();
        self.captures.push_back(capture);
        Ok(page)
    }

    pub(crate) fn changed(&mut self, path: &str, draft_sha256: &str) {
        self.captures
            .retain(|item| item.request.path != path || item.draft_sha256 == draft_sha256);
    }

    pub(crate) fn completed(
        &self,
        session: &str,
        path: &str,
        token: &str,
        draft_sha256: &str,
        scope_sha256: &str,
        rendered_sha256: &str,
    ) -> Result<Receipt<'_>> {
        let capture = self.captures.iter().find(|item| {
            item.session == session && item.request.path == path && item.token == token
        }).context("Complete report_review for the current draft and pass its review_token before publishing.")?;
        ensure!(
            capture.draft_sha256 == draft_sha256 && capture.scope_sha256 == scope_sha256,
            "The report draft or its cited Findings changed since review. Review it again before publishing."
        );
        ensure!(
            capture.reviewed_markdown_sha256 == rendered_sha256,
            "The rendered Markdown changed since review. Review it again before publishing."
        );
        let completed_at = capture.completed_at.context("Report review is incomplete or has unresolved citations or checks. Resolve them and use a completed review_token.")?;
        Ok(Receipt {
            draft_sha256: &capture.draft_sha256,
            scope_sha256: &capture.scope_sha256,
            reviewed_markdown_sha256: &capture.reviewed_markdown_sha256,
            completed_at,
            check_count: capture.checks.len(),
            checks: &capture.checks,
            decode_json: &capture.request.decode_json,
            unverified_at_review: capture.unverified_at_review(),
            narrative_assessed_by_core: false,
            evidence: &capture.evidence,
        })
    }
}

impl Capture {
    fn validate_page(&self, page: &Value) -> Result<()> {
        ensure!(
            page["draft_sha256"] == self.draft_sha256
                && page["review_scope_sha256"] == self.scope_sha256,
            "Cited Findings changed during review. Restart report_review from offset zero."
        );
        ensure!(
            page["reviewed_markdown_sha256"] == self.reviewed_markdown_sha256,
            "The rendered Markdown changed during review. Restart report_review from offset zero."
        );
        Ok(())
    }

    fn accept(&mut self, offset: usize, mut page: Value) -> Result<()> {
        self.validate_page(&page)?;
        let next_offset = page["next_offset"]
            .as_u64()
            .map(usize::try_from)
            .transpose()?;
        ensure!(
            next_offset.is_none_or(|next| next > offset),
            "Invalid report review continuation"
        );
        let unresolved = page["unresolved_citations"]
            .as_u64()
            .context("Missing citation review counts")?;
        let unpassed = page["unpassed_checks"]
            .as_u64()
            .context("Missing field check counts")?;
        for (id, original, item) in reviewed_records(&page)? {
            self.evidence.insert(id, original);
            self.checks.extend(record_checks(id, item));
        }
        self.next_offset = next_offset;
        self.unresolved_citations += unresolved;
        self.unpassed_checks += unpassed;
        self.last_offset = offset;
        if next_offset.is_none() && self.unresolved_citations == 0 && self.unpassed_checks == 0 {
            self.completed_at = Some(Utc::now());
        }
        self.decorate(&mut page);
        self.page = page;
        Ok(())
    }

    fn add_checks(&mut self, mut page: Value, decode_json: Vec<String>) -> Result<Value> {
        self.validate_page(&page)?;
        let originals = reviewed_records(&page)?;
        let changed = originals
            .iter()
            .find(|(id, record, _)| self.evidence.get(id) != Some(record));
        if let Some((id, _, _)) = changed {
            let id = *id;
            self.completed_at = None;
            self.refresh_cached_progress();
            bail!(
                "Evidence [E{id}] changed since review. Restart report_review to check the current state."
            );
        }
        if page["unresolved_citations"] != 0 {
            self.completed_at = None;
            self.refresh_cached_progress();
            bail!("A cited record is no longer available in the index. Restart report_review.");
        }
        let prior = self.checks.len();
        for (id, _, item) in originals {
            for check in record_checks(id, item) {
                if !self.checks.contains(&check) {
                    self.checks.push(check);
                }
            }
        }
        for path in decode_json {
            if !self.request.decode_json.contains(&path) {
                self.request.decode_json.push(path);
            }
        }
        self.unpassed_checks = self
            .checks
            .iter()
            .filter(|check| check["status"] != "match")
            .count() as u64;
        if self.unpassed_checks != 0 {
            self.completed_at = None;
        } else if self.checks.len() != prior {
            self.completed_at = Some(Utc::now());
        }
        self.refresh_cached_progress();
        page["added_checks"] = json!(self.checks.len() - prior);
        page["path"] = json!(self.request.path);
        self.decorate(&mut page);
        Ok(page)
    }

    fn progress(&self) -> Value {
        json!({"unresolved_citations":self.unresolved_citations,"unpassed_checks":self.unpassed_checks,
            "check_count":self.checks.len(), "unverified_at_review":self.unverified_at_review(),
            "all_pages_read":self.next_offset.is_none()})
    }

    fn decorate(&self, page: &mut Value) {
        page["snapshot"] = json!(self.token);
        page["review_progress"] = self.progress();
        if self.completed_at.is_some() {
            page["review_token"] = json!(self.token);
        }
    }

    fn refresh_cached_progress(&mut self) {
        self.page["review_progress"] = self.progress();
        if self.completed_at.is_none() {
            self.page
                .as_object_mut()
                .expect("review page is an object")
                .remove("review_token");
        }
    }

    fn unverified_at_review(&self) -> usize {
        self.evidence
            .values()
            .filter(|record| !record.is_verified())
            .count()
    }
}

fn reviewed_records(page: &Value) -> Result<Vec<(i64, EvidenceState, &Value)>> {
    page["items"]
        .as_array()
        .context("Missing report review items")?
        .iter()
        .filter_map(|item| item["record_id"].as_i64().map(|id| (id, item)))
        .map(|(id, item)| Ok((id, serde_json::from_value(item.clone())?, item)))
        .collect()
}

fn record_checks(id: i64, item: &Value) -> impl Iterator<Item = Value> + '_ {
    item["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .map(move |mut check| {
            check["record_id"] = json!(id);
            check["content_origin"] = item["content_origin"].clone();
            check
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_requires_ordered_pages_for_same_session_scope_and_draft() -> Result<()> {
        let mut reviews = Reviews::default();
        let request = |snapshot: Option<&Value>, offset| -> Result<Request> {
            let mut data = json!({"path":"capture.md","offset":offset});
            if let Some(snapshot) = snapshot {
                data["snapshot"] = snapshot.clone();
            }
            Ok(serde_json::from_value(data)?)
        };
        let page = |next, unpassed, items| {
            json!({"draft_sha256":"abc", "review_scope_sha256":"scope", "next_offset":next,
                "reviewed_markdown_sha256":"rendered",
                "unresolved_citations":0, "unpassed_checks":unpassed, "items":items})
        };
        let record = |id, status, verified_sha256, origin| {
            json!({"record_id":id, "original_status":status,"indexed_sha256":"digest",
                "verified_sha256":verified_sha256,"materialized":origin == "cached_excerpt",
                "content_origin":origin,"checks":[{"field":"status","expected":200,"actual":200,"status":"match"}]})
        };
        let first = reviews.page("session-a", request(None, 0)?, "abc", "rendered", |_| {
            Ok(page(
                Some(2),
                0,
                json!([record(1, "verified", Some("digest"), "verified_original"),
                {"citation":"E1","review_item":"occurrence"}]),
            ))
        })?;
        let snapshot = &first["snapshot"];
        let token = snapshot.as_str().context("First page has no snapshot")?;
        assert!(first["review_token"].is_null());
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "scope", "rendered")
                .is_err()
        );
        for (session, offset, digest) in [
            ("session-b", 2, "abc"),
            ("session-a", 3, "abc"),
            ("session-a", 2, "changed"),
        ] {
            assert!(
                reviews
                    .page(
                        session,
                        request(Some(snapshot), offset)?,
                        digest,
                        "rendered",
                        |_| { panic!("Rejected continuation must not read the next page") }
                    )
                    .is_err()
            );
        }
        assert_eq!(
            reviews.page(
                "session-a",
                request(Some(snapshot), 0)?,
                "abc",
                "rendered",
                |_| { panic!("A retry must replay the previous page") }
            )?,
            first
        );
        let last = reviews.page(
            "session-a",
            request(Some(snapshot), 2)?,
            "abc",
            "rendered",
            |_| {
                Ok(page(
                    None,
                    0,
                    json!([record(2, "missing", None, "cached_excerpt")]),
                ))
            },
        )?;
        assert_eq!(last["review_token"], *snapshot);
        let complete =
            reviews.completed("session-a", "capture.md", token, "abc", "scope", "rendered")?;
        assert!(!complete.reviewed_original(2)?.is_verified());
        let audit = serde_json::to_value(complete)?;
        assert_eq!(audit["check_count"], 2);
        assert_eq!(audit["unverified_at_review"], 1);
        assert_eq!(audit["checks"][0]["record_id"], 1);
        assert_eq!(audit["checks"][1]["record_id"], 2);
        assert_eq!(audit["checks"][1]["content_origin"], "cached_excerpt");
        assert!(
            reviews
                .completed(
                    "session-a",
                    "capture.md",
                    token,
                    "abc",
                    "revised",
                    "rendered"
                )
                .is_err()
        );
        reviews.changed("capture.md", "changed");
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "scope", "rendered")
                .is_err()
        );

        let blocked = reviews.page("session-a", request(None, 0)?, "abc", "rendered", |_| {
            Ok(page(None, 1, json!([])))
        })?;
        assert_eq!(blocked["review_progress"]["all_pages_read"], true);
        assert_eq!(blocked["review_progress"]["unpassed_checks"], 1);
        assert!(blocked["review_token"].is_null());
        Ok(())
    }

    #[test]
    fn supplemental_checks_keep_prior_audit_and_invalidate_on_failure_or_evidence_change()
    -> Result<()> {
        let start = || serde_json::from_value::<Request>(json!({"path":"review.md"}));
        let added = |token: &str| {
            serde_json::from_value::<Request>(json!({
                "path":"review.md","snapshot":token,"add_checks":true,"decode_json":["/entry"],
                "checks":[{"evidence_id":2,"field":"/entry/count","equals":9}]
            }))
        };
        let card = |id| {
            json!({"record_id":id,"original_status":"verified","indexed_sha256":"source",
            "verified_sha256":"source","materialized":false,"content_origin":"verified_original"})
        };
        let page = |items: Vec<Value>| {
            json!({"draft_sha256":"draft","review_scope_sha256":"scope",
            "reviewed_markdown_sha256":"rendered","next_offset":null,"items":items,
            "unresolved_citations":0,"unpassed_checks":0})
        };
        let mut reviews = Reviews::default();
        let mut first_card = card(1);
        first_card["checks"] =
            json!([{"field":"route","expected":"root","actual":"root","status":"match"}]);
        let first = reviews.page("session", start()?, "draft", "rendered", |_| {
            Ok(page(vec![first_card.clone(), card(2)]))
        })?;
        let token = first["review_token"].as_str().unwrap();
        assert!(
            reviews
                .page("session", added(token)?, "draft", "different", |_| panic!(
                    "Refuse stale rendered hash before rereading"
                ))
                .is_err()
        );
        assert!(
            reviews
                .completed("session", "review.md", token, "draft", "scope", "different")
                .is_err()
        );
        assert!(
            reviews
                .page(
                    "session",
                    added(token)?,
                    "draft",
                    "rendered",
                    |_| anyhow::bail!("Invalid check field")
                )
                .is_err()
        );
        assert!(
            reviews
                .completed("session", "review.md", token, "draft", "scope", "rendered")
                .is_ok()
        );

        let mut next_card = card(2);
        next_card["checks"] =
            json!([{"field":"/entry/count","expected":9,"actual":9,"status":"match"}]);
        let success = reviews.page("session", added(token)?, "draft", "rendered", |_| {
            Ok(page(vec![next_card.clone()]))
        })?;
        assert_eq!(success["review_token"], token);
        assert_eq!(success["added_checks"], 1);
        let repeat = reviews.page("session", added(token)?, "draft", "rendered", |_| {
            Ok(page(vec![next_card.clone()]))
        })?;
        assert_eq!(repeat["added_checks"], 0);
        let audit = serde_json::to_value(reviews.completed(
            "session",
            "review.md",
            token,
            "draft",
            "scope",
            "rendered",
        )?)?;
        assert_eq!(audit["check_count"], 2);
        assert_eq!(audit["decode_json"], json!(["/entry"]));
        assert_eq!(audit["reviewed_markdown_sha256"], "rendered");

        next_card["checks"][0]["status"] = json!("mismatch");
        next_card["checks"][0]["actual"] = json!(8);
        let failed = reviews.page("session", added(token)?, "draft", "rendered", |_| {
            Ok(page(vec![next_card]))
        })?;
        assert!(failed["review_token"].is_null());
        assert_eq!(failed["review_progress"]["unpassed_checks"], 1);
        assert!(
            reviews
                .completed("session", "review.md", token, "draft", "scope", "rendered")
                .is_err()
        );

        let first = reviews.page("session", start()?, "draft", "rendered", |_| {
            Ok(page(vec![card(2)]))
        })?;
        let token = first["review_token"].as_str().unwrap();
        let mut changed = card(2);
        changed["original_status"] = json!("missing");
        changed["verified_sha256"] = Value::Null;
        let error = reviews
            .page("session", added(token)?, "draft", "rendered", |_| {
                Ok(page(vec![changed]))
            })
            .unwrap_err();
        assert!(error.to_string().contains("Evidence [E2] changed"));
        assert!(
            reviews
                .completed("session", "review.md", token, "draft", "scope", "rendered")
                .is_err()
        );
        let old_page =
            serde_json::from_value(json!({"path":"review.md","snapshot":token,"offset":0}))?;
        assert!(
            reviews.page("session", old_page, "draft", "rendered", |_| panic!(
                "Replay last page"
            ))?["review_token"]
                .is_null()
        );
        Ok(())
    }
}
