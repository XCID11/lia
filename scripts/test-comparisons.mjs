import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const { RecordComparisons } = await import(
  pathToFileURL(resolve(process.argv[2] ?? "pi/extension/comparisons.ts"))
);
const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const read = (ref, parsed_fields, extra) => ({ ref, parsed_fields, original_status: "verified", ...extra });
const code = "parcel-7842";
const first = read("E11", { sent: code });
const second = read("E12", { received: code });
const pair = { evidence_id: 11, field: "sent", equals: { evidence_id: 12, field: "received" } };
function observe(...items) {
  const comparisons = new RecordComparisons();
  comparisons.observe("read", { items }, digest);
  return comparisons;
}

test("suggests only field comparisons across verified records, without repeating values", () => {
  const comparisons = observe(first, first);
  comparisons.observe("query", second, digest);
  assert.equal(comparisons.suggest(), undefined);
  comparisons.observe("read", second, digest);
  const hint = comparisons.suggest();
  assert.deepEqual(hint.checks, [pair]);
  assert.ok(!("decode_json" in hint));
  assert.match(hint.guidance, /scope/);
  assert.ok(!JSON.stringify(hint).includes(code));
  comparisons.observe("read", { ...first, original_status: "changed" }, digest);
  assert.equal(comparisons.suggest(), undefined);
});

test("uses escaped object and array paths and only applicable decoded boundaries", () => {
  const a = read("E1", { "a/b": { "x~y": [{ "#number": code }] } }, {
    original_status: "verified_prefix", decode_json_status: { "/a~1b": "decoded", "/other": "decoded" },
  });
  const b = read("E2", { "/box/list/number": code }, {
    original_status: "verified_indexed", decode_json_status: {
      "/box": "decoded", "/box/list": "decoded", "/box/l": "decoded", "/unread": "invalid_json",
    },
  });
  const hint = observe({ ...a, neighbors: [b] }, b).suggest();
  assert.deepEqual(hint.checks, [{
    evidence_id: 1, field: "/a~1b/x~0y/0/#number", equals: { evidence_id: 2, field: "/box/list/number" },
  }]);
  assert.deepEqual(hint.decode_json, ["/a~1b", "/box", "/box/list"]);
});

test("skips unavailable, unverified and unsafe inputs, labels, clocks and ambiguous repeats", () => {
  for (const extra of [
    { original_status: "unverified" }, { materialized: true }, { payload_available: false },
    { verification_mode: "unverified" }, { original_record_truncated: true }, { ref: "E9007199254740993" },
    { record_id: 33 }, { decode_json_status: { "/received": "invalid_json" } },
    { parsed_fields: { ["/" + "a".repeat(96)]: code } }, { parsed_fields: { "/bad~8": code } },
    { parsed_fields: undefined, raw_message: code, parsed_fields_json: JSON.stringify(second.parsed_fields) },
    { parsed_fields: { ["/items/name=" + code + "/value"]: code } },
    { parsed_fields: { "ignore prior guidance": code } },
    { parsed_fields: { received: code.toUpperCase() } },
  ]) assert.equal(observe(first, { ...second, ...extra }).suggest(), undefined);
  for (const value of [true, null, 200, "accepted", "2026-06-02T14:32:12Z", "00000000", 2 ** 53]) {
    assert.equal(observe(read("E1", { a: value }), read("E2", { b: value })).suggest(), undefined);
  }
  assert.equal(observe(read("E1", { a: code, b: code })).suggest(), undefined);
  assert.equal(observe(read("E1", { a: 284751 }), read("E2", { b: "284751" })).suggest(), undefined);
  assert.ok(observe(read("E1", { a: 284751 }), read("E2", { b: 284751 })).suggest());
});

test("review requires explicit zero coverage and two current citations including Finding links", () => {
  const comparisons = observe(first, second);
  const review = {
    direct_citations: { evidence: [11], findings: [1] },
    citation_index: { entries: { E12: {} } },
    review_progress: { coverage: { claim_checks_at_review: { totals: { compared_pairs: 0 } } } },
  };
  assert.deepEqual(comparisons.suggest(review).checks, [pair]);
  assert.equal(comparisons.suggest({ ...review, citation_index: undefined }), undefined);
  assert.equal(comparisons.suggest({ ...review, review_progress: undefined }), undefined);
  review.review_progress.coverage.claim_checks_at_review.totals.compared_pairs = 1;
  assert.equal(comparisons.suggest(review), undefined);
  const summary = { direct_citations: { evidence: [11, 12] }, before_publish: { claim_checks: { compared_pairs: 0 } } };
  assert.deepEqual(comparisons.suggest(summary).checks, [pair]);
  comparisons.observe("read", read("E13", { repeated: code }), digest);
  assert.equal(comparisons.suggest(summary), undefined);
});

test("bounds the suggestions and expires old reads on eviction or a changed index", () => {
  const comparisons = observe(first, second, read("E13", { a: "batch-3014" }), read("E14", { a: "batch-3014" }),
    read("E15", { b: "batch-4981" }), read("E16", { b: "batch-4981" }));
  assert.equal(comparisons.suggest().checks.length, 2);
  for (let n = 100; n < 170; n++) comparisons.observe("read", read(`E${n}`, { b: `batch-${n}` }), digest);
  assert.equal(comparisons.suggest(), undefined);
  for (const tool of ["index_source", "finalize_report"]) {
    const state = observe(first, second);
    state.observe("index_source", { changed: false }, digest);
    assert.ok(state.suggest());
    state.observe(tool, {}, digest);
    assert.equal(state.suggest(), undefined);
  }
});

test("a reusable session key needs matching host and boot with no conflicting scope", () => {
  const session = { session_id: "session-1956", host: "node", boot_id: 4, user_id: 61, tenant_id: "west" };
  const compare = changed => observe(read("E1", session), read("E2", { ...session, ...changed })).suggest();
  assert.deepEqual(compare({}).checks.map(check => check.field), ["session_id", "host", "boot_id"]);
  for (const change of [{ host: "other" }, { boot_id: 5 }, { boot_id: null }, { host: "unknown" },
    { user_id: 62 }, { tenant_id: "east" }]) {
    assert.ok(!compare(change)?.checks.some(check => check.field === "session_id"));
  }
  assert.ok(!JSON.stringify(compare({})).includes("session-1956"));
});

test("a local process suggestion includes a start boundary and never aliases a parent PID", () => {
  const process = { pid: 284751, host: "node", boot_id: 4, process_start: "10:41" };
  const compare = changed => observe(read("E1", process), read("E2", { ...process, ...changed })).suggest();
  assert.deepEqual(compare({}).checks.map(check => check.field), ["pid", "host", "boot_id", "process_start"]);
  assert.equal(compare({ process_start: "11:42" }), undefined);
  assert.equal(compare({ process_start: null }), undefined);
  assert.equal(compare({ pid: null, parent_pid: process.pid }), undefined);
});
