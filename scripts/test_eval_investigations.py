"""Offline regressions for evidence scoring. No provider or case database required."""

from pathlib import Path
import runpy
import unittest


runner = runpy.run_path(str(Path(__file__).with_name("eval-investigations.py")))


class EvaluationTests(unittest.TestCase):
    def test_literal_keys_and_pointer_segments(self):
        term = runner["equality_term"]
        self.assertEqual(term("field", "key", 1), term("path", "/key", 1))
        self.assertEqual(term("field", "a/b~c", 1), term("path", "/a~1b~0c", 1))
        for literal in ("a/b", "/a/b", "a.b"):
            self.assertNotEqual(term("field", literal, 1), term("path", "/a/b", 1))
        self.assertNotEqual(term("field", "0", 1), term("path", "/0", 1))
        for value in ("1", True, 1.0):
            self.assertNotEqual(term("field", "key", 1), term("path", "/key", value))

    def test_only_a_direct_count_with_exact_scope_matches(self):
        term = {"op": "field", "path": "/key", "value": 1}
        query = {"query_id": 1, "kind": "count", "selector": {"source": 2, "where": term},
                 "omitted": {"unparsed": 0}, "complete": True, "result_count": 0}
        details = {"queries": [query], "direct_queries": [1]}
        claim = {"path": "fixture", "equals": {"key": 1}, "records": 0}

        def score():
            return runner["count_claim_score"](claim, details, {"fixture": {2}})["status"]

        self.assertEqual(score(), "match")
        query["selector"]["where"] = {"op": "and", "terms": [term, dict(term, path="/other")]}
        self.assertEqual(score(), "mismatch")
        query["selector"]["where"] = term
        query["kind"] = "query"
        self.assertEqual(score(), "missing")
        query["kind"] = "count"
        details["direct_queries"] = []
        self.assertEqual(score(), "missing")

    def test_review_requires_verified_publication_and_rendered_revision(self):
        check = dict(record_id=1, status="match", checked_current_revision=True,
                     checked_current_original_at_publication=True, content_origin="verified_original",
                     checked_draft_sha256="before-whitespace-edit")
        audit = {"draft_sha256": "after-whitespace-edit", "checks": [
            check, dict(check, checked_current_revision=False),
            dict(check, checked_current_original_at_publication=False),
            dict(check, content_origin="cached_excerpt"),
        ]}
        score = runner["mechanical_review_score"](audit, {1})
        self.assertEqual(score["matched_current_draft"], 1)
        self.assertEqual(score["historical_or_stale_checks"], 1)
        self.assertEqual(score["unverified_checks"], 2)

    def test_verdict_alone_cannot_pass_incorrect_persisted_state(self):
        report = {"verdict_correct": True, "missing_evidence": [], "citation_verification_rate": 1,
                  "saved_count_claims": {}}
        checks = runner["quality_checks"]
        self.assertFalse(checks(dict(case="unknown-format", report=report, parser_correct=False))["parser"])
        mass = dict(case="mass-classification", report=report)
        self.assertFalse(checks(mass)["effective_labels"])
        mass["classification"] = {"correct_binary_labels": runner["MASS_RECORDS"]}
        self.assertTrue(all(checks(mass).values()))
        resume = {"same_session": True, "previous_findings": [1], "reused_findings": []}
        self.assertFalse(checks(dict(case="resume", report=report, resume=resume))["prior_finding_reused"])


if __name__ == "__main__":
    unittest.main()
