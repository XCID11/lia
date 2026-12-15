import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const { calculateClock, clockRequested, clockTool } = await import(
  pathToFileURL(resolve(process.argv[2] ?? "pi/extension/clock.ts"))
);
const read = (local, offset_s, radius_s) => ({ local, offset_s, radius_s });
const a = read("2028-01-01T00:00:02", 5, 2);
const b = read("2027-12-31T23:59:58", -7, 1);

test("only requests for clock arithmetic or the named tool select the calculator", () => {
  for (const prompt of [
    "Use lia_clock.", "Compare timestamp differences.", "Convert local times to UTC.",
    "Bound the clock skew.", "Report the UTC ranges under calibration uncertainty.",
  ]) assert.equal(clockRequested(prompt), true, prompt);
  for (const prompt of [
    "", "The offset of this clock is unknown.", "Count failures since 05:00 UTC.",
    "Identify differences in the accounts.", "List records and preserve timestamps.",
  ]) assert.equal(clockRequested(prompt), false, prompt);
});

test("subtracts local minus UTC, crosses year boundaries and reverses signed bounds", () => {
  const args = { a, b };
  assert.equal(clockTool.annotations.readOnlyHint, true);
  assert.equal(clockTool.prepareArguments(args), args);
  const result = calculateClock(args);
  assert.deepEqual(result.a, { ...a, earliest_utc: "2027-12-31T23:59:55Z", latest_utc: "2027-12-31T23:59:59Z" });
  assert.deepEqual(result.b, { ...b, earliest_utc: "2028-01-01T00:00:04Z", latest_utc: "2028-01-01T00:00:06Z" });
  const bounds = pair => {
    const { min_seconds, max_seconds, strict_order } = pair.a_minus_b;
    return [min_seconds, max_seconds, strict_order];
  };
  assert.deepEqual(bounds(result), [-11, -5, "a_before_b"]);
  assert.deepEqual(bounds(calculateClock({ a: b, b: a })), [5, 11, "b_before_a"]);
  assert.match(result.a_minus_b.assumption, /independent/i);
  assert.match(result.basis, /arithmetic only/i);
  assert.doesNotMatch(JSON.stringify(result), /evidence_id|\[E\d+\]|verified|priority/i);
});

test("intersecting ranges, an endpoint tie and identical instants never imply strict order", () => {
  const first = read("2015-06-02T14:00:00", 0, 2);
  for (const [radius, expected] of [[3, [-10, 0]], [4, [-11, 1]], [9, [-16, 6]]]) {
    const second = read("2015-06-02T14:00:05", 0, radius);
    const delta = calculateClock({ a: first, b: second }).a_minus_b;
    assert.equal(delta.strict_order, "unresolved");
    assert.deepEqual([delta.min_seconds, delta.max_seconds], expected);
    assert.equal(calculateClock({ a: second, b: first }).a_minus_b.strict_order, "unresolved");
  }
  const exact = { ...first, radius_s: 0 };
  const tie = calculateClock({ a: exact, b: exact }).a_minus_b;
  assert.deepEqual([tie.min_seconds, tie.max_seconds, tie.strict_order], [0, 0, "unresolved"]);
});

test("one reading needs no comparison and fractional timestamps retain their precision", () => {
  const a = read("2024-03-01T00:00:00.6", 1, 0);
  const result = calculateClock({ a });
  assert.deepEqual(Object.keys(result).sort(), ["a", "basis"]);
  assert.equal(result.a.earliest_utc, "2024-02-29T23:59:59.6Z");
  assert.equal(result.a.latest_utc, result.a.earliest_utc);
  const pair = calculateClock({ a, b: read("2024-02-29T23:59:59.001", 0, 0) });
  assert.equal(pair.a_minus_b.min_seconds, 0.599);
  assert.equal(pair.a_minus_b.max_seconds, 0.599);
});

test("rejects missing or coercible inputs before Pi can manufacture an offset or radius", () => {
  for (const args of [
    {}, { b }, { a, b: null }, { a: { local: a.local, offset_s: 1 } }, { a: { local: a.local, radius_s: 0 } },
    { a, evidence_id: 1 }, { a: { ...a, ref: "E574" } }, { a, b: { ...b, radius_s: -1 } },
    ...[null, true, false, 1.5, "3.5", "0", [2], Infinity, NaN].flatMap(value =>
      [{ a: { ...a, offset_s: value } }, { a, b: { ...b, radius_s: value } }]),
  ]) {
    assert.throws(() => clockTool.prepareArguments(args), /invalid_arguments/);
    const result = calculateClock(args);
    assert.equal(result.code, "invalid_arguments");
    assert.ok(!("a" in result) && !("a_minus_b" in result));
    assert.doesNotMatch(JSON.stringify(result), /E574/);
  }
});

test("rejects normalized dates, ambiguous zones, truncation and out-of-range results atomically", () => {
  for (const reading of [
    ...["2027-02-29T00:00:00", "2028-04-31T00:00:00", "2028-01-01T24:00:00", "2028-01-01T00:00:60",
      a.local + "Z", a.local + "+02:00", a.local + ".1234", "12:00:00", "0000-01-01T00:00:00"].map(local => ({ ...a, local })),
    read("0001-01-01T00:00:00", 1, 0), read("9999-12-31T23:59:59", 0, 1),
    { ...a, offset_s: 2 ** 53 }, { ...a, radius_s: 2 ** 53 },
  ]) {
    const result = calculateClock({ a, b: reading });
    assert.equal(result.code, "invalid_arguments");
    assert.ok(!("a" in result) && !("b" in result) && !("a_minus_b" in result));
  }
});
