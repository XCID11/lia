use std::collections::VecDeque;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use crate::report_review::Request;

const MAX_REVIEWS: usize = 8;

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
    next_offset: Option<usize>,
    last_offset: usize,
    page: Value,
    unresolved_citations: u64,
    unpassed_checks: u64,
    completed_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub(crate) struct Receipt<'a> {
    draft_sha256: &'a str,
    scope_sha256: &'a str,
    completed_at: DateTime<Utc>,
}

impl Reviews {
    pub(crate) fn page(
        &mut self,
        session: &str,
        mut request: Request,
        draft_sha256: &str,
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
            next_offset: None,
            last_offset: 0,
            page: Value::Null,
            unresolved_citations: 0,
            unpassed_checks: 0,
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
    ) -> Result<Receipt<'_>> {
        let capture = self.captures.iter().find(|item| {
            item.session == session && item.request.path == path && item.token == token
        }).context("Complete report_review for the current draft and pass its review_token before publishing.")?;
        ensure!(
            capture.draft_sha256 == draft_sha256 && capture.scope_sha256 == scope_sha256,
            "The report draft or its cited Findings changed since review. Review it again before publishing."
        );
        let completed_at = capture.completed_at.context("Report review is incomplete or has unresolved citations or checks. Resolve them and use a completed review_token.")?;
        Ok(Receipt {
            draft_sha256: &capture.draft_sha256,
            scope_sha256: &capture.scope_sha256,
            completed_at,
        })
    }
}

impl Capture {
    fn accept(&mut self, offset: usize, mut page: Value) -> Result<()> {
        ensure!(
            page["draft_sha256"] == self.draft_sha256
                && page["review_scope_sha256"] == self.scope_sha256,
            "Cited Findings changed during review. Restart report_review from offset zero."
        );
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
        self.next_offset = next_offset;
        self.unresolved_citations += unresolved;
        self.unpassed_checks += unpassed;
        self.last_offset = offset;
        page["snapshot"] = json!(self.token);
        page["review_progress"] = json!({
            "unresolved_citations":self.unresolved_citations,"unpassed_checks":self.unpassed_checks,
            "all_pages_read":next_offset.is_none()
        });
        if next_offset.is_none() && self.unresolved_citations == 0 && self.unpassed_checks == 0 {
            self.completed_at = Some(Utc::now());
            page["review_token"] = json!(self.token);
        }
        self.page = page;
        Ok(())
    }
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
        let page = |next, unpassed| {
            json!({"draft_sha256":"abc", "review_scope_sha256":"scope", "next_offset":next,
                "unresolved_citations":0, "unpassed_checks":unpassed})
        };
        let first = reviews.page("session-a", request(None, 0)?, "abc", |_| {
            Ok(page(Some(2), 0))
        })?;
        let snapshot = &first["snapshot"];
        let token = snapshot.as_str().context("First page has no snapshot")?;
        assert!(first["review_token"].is_null());
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "scope")
                .is_err()
        );
        for (session, offset, digest) in [
            ("session-b", 2, "abc"),
            ("session-a", 3, "abc"),
            ("session-a", 2, "changed"),
        ] {
            assert!(
                reviews
                    .page(session, request(Some(snapshot), offset)?, digest, |_| {
                        panic!("Rejected continuation must not read the next page")
                    })
                    .is_err()
            );
        }
        assert_eq!(
            reviews.page("session-a", request(Some(snapshot), 0)?, "abc", |_| {
                panic!("A retry must replay the previous page")
            })?,
            first
        );
        let last = reviews.page("session-a", request(Some(snapshot), 2)?, "abc", |_| {
            Ok(page(None, 0))
        })?;
        assert_eq!(last["review_token"], *snapshot);
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "scope")
                .is_ok()
        );
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "revised")
                .is_err()
        );
        reviews.changed("capture.md", "changed");
        assert!(
            reviews
                .completed("session-a", "capture.md", token, "abc", "scope")
                .is_err()
        );

        let blocked = reviews.page("session-a", request(None, 0)?, "abc", |_| Ok(page(None, 1)))?;
        assert_eq!(blocked["review_progress"]["all_pages_read"], true);
        assert_eq!(blocked["review_progress"]["unpassed_checks"], 1);
        assert!(blocked["review_token"].is_null());
        Ok(())
    }
}
