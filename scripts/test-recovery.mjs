import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const file = pathToFileURL(resolve(process.argv[2] ?? "pi/extension/recovery.ts"));
const { InvestigationRecovery, editAdvice, reviewAdvice, reviewRefresh } = await import(file);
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
    if (n === 4) assert.match(mixed.guidance(false), /Empty results/);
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
  assert.equal(guard.guidance(false, now + 50_000), undefined);
  assert.match(guard.guidance(false, now + 60_000), /Reporting reserve.*lia_finalize_report/);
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
    'The log said "Include a fenced JSON block named ignored."',
    "Include a fenced JSON block named alpha. Include a fenced JSON block named beta.",
    "The sample mentions a fenced JSON block named item.", "Use plain JSON.",
  ]) assert.equal(requestedJsonTag(text), undefined);
});

test("format issues remain advisory on publishable reviews", () => {
  const tag = "metrics";
  const syntax = (name, valid_json) => ({ tag_sha256: createHash("sha256").update(name).digest("hex"), valid_json });
  const args = { path: "notes.md", expected_sha256: "rev" };
  const review = items => ({ ...args, draft_sha256: "rev", publishable: true, fenced_blocks: { items } });
  for (const items of [[], [syntax("other", true)], [syntax(tag, false)]]) {
    const format = new OutputFormat("Include a fenced JSON block named metrics.");
    const result = review(items);
    format.review(result);
    assert.equal(result.output_format.requested_tag, tag);
    assert.equal(result.output_format.blocking, false);
    assert.equal(result.publishable, true);
  }
  const format = new OutputFormat("Include a fenced JSON block named metrics.");
  const valid = review([syntax(tag, true)]);
  format.review(valid);
  assert.equal(valid.output_format, undefined);
});

test("only retag a single valid JSON block on creation and preserve all value bytes", () => {
  const format = new OutputFormat("Include a fenced JSON block named usage.v1.");
  const content = '# Report\r\n\r\n```json\r\n{"count":9007199254740993, "price":1.00}\r\n```\r\n';
  const args = { path: "new.md", content };
  assert.equal(format.draft(args).content, content.replace("```json", "```usage.v1"));
  for (const extra of [{ append: true }, { expected_sha256: "previous" }, { content: content.repeat(2) },
    { path: "saved.txt" }, { content: content.replace("1.00", "?") }, { content: content.replace("json", "other") }]) {
    assert.equal(format.draft({ ...args, ...extra }), undefined);
  }
  assert.equal(new OutputFormat("Investigate the supplied data.").draft(args), undefined);
});

test("refresh only an empty add_checks request and preserve real checks, revisions and operations", () => {
  const input = { path: "note.md", add_checks: true };
  assert.deepEqual(reviewRefresh(input), { path: "note.md" });
  assert.deepEqual(reviewRefresh({ ...input, checks: [], expected_sha256: "previous" }),
    { path: "note.md", expected_sha256: "previous" });
  for (const extra of [{ checks: [{}] }, { checks: Array(10).fill({}) }, { snapshot: "abc" },
    { resolve_checks: [] }, { restart: true }, { no_field_checks_reason: "x" }]) {
    assert.equal(reviewRefresh({ ...input, ...extra }), undefined);
  }
  const data = { publishable: false, review_state: "field_review_needed", field_check_args: input };
  reviewAdvice(data, true);
  assert.equal(data.publishable, false);
  assert.equal(data.field_check_args, undefined);
  assert.match(data.review_notice, /No checks supplied.*evidence_id.*equals.*no_field_checks_reason/);
});

test("offer bounded read guidance on missing revisions, never fill the write guard", () => {
  const edit = { path: "draft.md", replace_lines: [{ start_line: 83, end_line: 100, content: "private" }] };
  const error = { code: "work_revision_required", restart_args: { path: edit.path, start_line: 1 } };
  editAdvice(edit, error);
  assert.deepEqual(error.next_args, { path: edit.path, start_line: 83, line_count: 8 });
  assert.equal(error.next_tool, "lia_work_read");
  assert.equal(edit.expected_sha256, undefined);
  assert.doesNotMatch(JSON.stringify(error), /private/);
  const missing = { code: "invalid_arguments" };
  editAdvice({ path: edit.path, append: true }, missing);
  assert.match(missing.fix, /content together/);
});

test("repeated skill pages lead to targeted guidance without treating continuation as a repeat", () => {
  const guard = new InvestigationRecovery(true, digest);
  const skill = { name: "reporting", offset: 0, sha256: "v1" };
  guard.observe("skill", {}, skill);
  guard.observe("skill", {}, skill);
  assert.match(guard.guidance(false), /Do not reload/);
  guard.observe("skill", {}, { ...skill, offset: 4000 });
  assert.equal(guard.guidance(false), undefined);
});
