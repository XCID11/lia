// The Core stores read-only arguments directly and wraps persisted operations in input.
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeActivity } from "../web/activity.js";

test("grouping distinguishes source-local and UTC buckets from message groups", () => {
  const group = input => describeActivity({ tool: "group", arguments: { input } }).summary;
  assert.equal(group({ source: 3, local_interval: "hour" }), "Group source #3 by source-local hour");
  assert.equal(group({ interval: "day" }), "Group indexed records by UTC day");
  assert.equal(group({ paths: ["/a/b", "/a~1b"] }), "Group indexed records by paths /a/b, /a~1b");
  assert.equal(group({ fields: ["a.b", "c"] }), "Group indexed records by a.b, c");
  assert.equal(group({ exact: true }), "Group indexed records by exact message");
  assert.equal(group({}), "Group indexed records by normalized message");
  assert.equal(group({ snapshot: "page", offset: 10 }), "Continue grouped results");
});

test("a path predicate and both local time bounds survive the activity summary", () => {
  const input = {
    source: 2, local_from: "2026-01-01T10:00:00", local_to: "2026-01-01T11:00:00",
    where: { op: "and", terms: [
      { op: "field", path: "/entries/0/kind", value: "accepted" },
      { op: "field", field: "entries.kind", value: false },
    ] },
  };
  const detail = describeActivity({ tool: "query", arguments: input, result_count: 3 });
  assert.match(detail.summary, /path \/entries\/0\/kind = "accepted" AND entries\.kind = false/);
  assert.ok(detail.summary.includes("from " + input.local_from + " (source-local)"));
  assert.ok(detail.summary.includes("before " + input.local_to + " (source-local)"));
  assert.equal(detail.resultLabel, "3 records returned");
  assert.ok(detail.totalMissing);
});

test("a selected group retains its original source, time and exact predicate", () => {
  const input = {
    within: {
      scope: { source: 5, local_to: "2026-01-01T11:00:00" },
      canonical_where: { op: "field", path: "/session/id", value: "9007199254740993" },
      grouping: { mode: "exact" }, key_sha256: "f".repeat(64),
    },
    where: { op: "field", field: "active", value: true },
    patterns: ["first", "second"],
  };
  const detail = describeActivity({ tool: "count", arguments: { input }, result_count: 5 });
  assert.match(detail.summary, /source #5.*selected group.*9007199254740993.*source-local.*active = true/);
  assert.equal(detail.resultLabel, "5 records in scope");
});

test("published reports use the persisted result ID, never an attempted input ID", () => {
  const entry = { tool: "finalize_report", arguments: { input: { title: "Summary", path: "report.md" } } };
  assert.equal(describeActivity(entry).report, null);
  const saved = describeActivity({ ...entry, result: { report_id: 9 } });
  assert.equal(saved.report, 9);
  assert.equal(saved.summary, "Summary");
});

test("previews and compact audit entries cannot imply classification decisions", () => {
  const detail = describeActivity({ tool: "classify", result_count: 2,
    arguments: { input: { action: "preview", selector: { source: 7 } } } });
  assert.equal(detail.summary, "Preview classification · source #7");
  assert.equal(detail.resultLabel, "2 records in scope");
  assert.equal(describeActivity({ tool: "classify", result_count: 1 }).summary, "");
  const selector = { omitted: true, bytes: 100000 };
  assert.equal(describeActivity({ tool: "classify", arguments: { input: { action: "set", selector } } }).summary, "");
  assert.equal(describeActivity({ tool: "group", arguments: { input: { source: 3 }, omitted_fields: 1 } }).summary, "");
  assert.equal(describeActivity({ tool: "read", arguments: { ids: [3, "E5"] } }).summary, "Read 2 records");
});
