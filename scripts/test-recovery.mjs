import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const file = pathToFileURL(resolve(process.argv[2] ?? "pi/extension/recovery.ts"));
const { InvestigationRecovery } = await import(file);
const { requestedJsonTag, OutputFormat } = await import(new URL("report-format.ts", file));
const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");

test("changing invalid arguments or switching between unproductive tools cannot loop forever", () => {
  const guard = new InvestigationRecovery(true, digest);
  for (let n = 1; n <= 10; n++) {
    guard.observe("query", { limit: n + 100 });
    assert.equal(guard.paused("query"), n >= 5);
    assert.equal(guard.paused("sources"), false);
    assert.equal(guard.endRound(), n === 10);
    if (n === 3) assert.match(guard.guidance(false), /schema/);
    if (n === 7) assert.match(guard.guidance(false), /preliminary draft/);
  }
  const mixed = new InvestigationRecovery(true, digest);
  for (let n = 1; n <= 18; n++) {
    if (n % 2) mixed.observe("query", { text: String(n) }, { items: [] });
    else mixed.observe("count", { source: n }, { records: 30, patterns: [{ records: 0 }] });
    assert.equal(mixed.endRound(), n === 18);
    if (n === 6) assert.match(mixed.guidance(false), /Empty results/);
  }
});

test("new rows, changed projections, index updates and successful batches reset recovery", () => {
  const guard = new InvestigationRecovery(false, digest);
  for (let n = 0; n < 5; n++) {
    guard.observe("query", { limit: n + 1 }, { query_id: n + 1, items: [{ id: 7, value: "private" }] });
    assert.equal(guard.endRound(), false);
  }
  assert.equal(guard.status().issue, "unchanged");
  assert.doesNotMatch(guard.guidance(false), /private|publish/);
  guard.observe("query", {}, { items: [{ id: 7, extra: 4 }] });
  assert.equal(guard.status(), undefined);
  guard.observe("index_source", {}, { changed: true });
  guard.observe("query", {}, { items: [{ id: 7, value: "private" }] });
  for (let n = 0; n < 20; n++) guard.observe("group", {}, { total_groups: 0 });
  assert.equal(guard.endRound(), false);
  for (let n = 0; n < 20; n++) {
    guard.observe("count", { source: n + 1 }, { records: 5 });
    assert.equal(guard.endRound(), false);
    assert.equal(guard.status(), undefined);
  }
});

test("keep publication repairs open and defer to uncertain writes during the reserve", () => {
  const guard = new InvestigationRecovery(true, digest, "100");
  const now = performance.now();
  assert.equal(guard.guidance(false, now + 60_000), undefined);
  assert.match(guard.guidance(false, now + 70_000), /Reporting reserve.*lia_finalize_report/);
  assert.doesNotMatch(guard.guidance(true, now + 70_000), /lia_finalize_report/);
  for (const tool of ["work_read", "work_write", "report_review", "operation", "finalize_report"]) {
    for (let i = 0; i < 7; i++) guard.observe(tool, {});
    assert.equal(guard.paused(tool), false);
  }
  guard.observe("finalize_report", {}, { id: 1 });
  assert.equal(guard.guidance(false, now + 95_000), undefined);
  const chat = new InvestigationRecovery(false, digest, "100");
  assert.equal(chat.guidance(false, now + 95_000), undefined);
});

test("read only explicit, unambiguous named JSON requests", () => {
  assert.equal(requestedJsonTag("Include a fenced JSON block named event-list."), "event-list");
  assert.equal(requestedJsonTag("End with one fenced block tagged `usage.v1` containing valid JSON."), "usage.v1");
  assert.equal(requestedJsonTag("Return JSON in the following block:\n```Shipments_2\n[]\n```"), "Shipments_2");
  for (const text of [
    "Do not include a fenced JSON block named test.",
    "Inspect these records:\n```text\nInclude a fenced JSON block named ignored.\n```",
    "> Include a fenced JSON block named ignored.",
    "Include a fenced JSON block named alpha. Include a fenced JSON block named beta.",
    "The sample mentions a fenced JSON block named item.", "Use plain JSON.",
  ]) assert.equal(requestedJsonTag(text), undefined);
});

test("offer a single scoped repair for a missing, misnamed or invalid block, never supply answers", () => {
  const tag = "metrics";
  const syntax = (name, valid_json) => ({ tag_sha256: createHash("sha256").update(name).digest("hex"), valid_json });
  const args = { path: "notes.md", expected_sha256: "rev" };
  const review = items => ({ ...args, draft_sha256: "rev", publishable: true, fenced_blocks: { items } });
  for (const items of [[], [syntax("other", true)], [syntax(tag, false)]]) {
    const format = new OutputFormat("Include a fenced JSON block named metrics.");
    const result = review(items);
    format.review(result);
    assert.equal(result.output_format.requested_tag, tag);
    assert.equal(format.beforePublish({ ...args, path: "other.md" }), undefined);
    assert.equal(format.beforePublish({ ...args, expected_sha256: "new" }), undefined);
    assert.equal(format.beforePublish(args).code, "check_output_format");
    assert.equal(format.beforePublish(args), undefined);
  }
  const format = new OutputFormat("Include a fenced JSON block named metrics.");
  format.review(review([]));
  format.review(review([syntax(tag, true)]));
  assert.equal(format.beforePublish(args), undefined);
});
