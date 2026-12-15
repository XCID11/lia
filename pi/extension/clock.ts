import { Type, type Static } from "typebox";
import { Check } from "typebox/value";

// Offer arithmetic only for a relevant operator request. A UTC label or an
// unknown offset alone is common in investigations that need no conversion.
export function clockRequested(text: string) {
  return /\blia_clock\b/i.test(text)
    || (/\b(?:clocks?|utc|timestamps?|time\s*zones?|local\s+times?|calibrations?)\b/i.test(text)
      && /\b(?:skew|drift|uncertaint(?:y|ies)|bounds?|ranges?|differences?|deltas?|elapsed|align(?:ment)?|convert(?:ing)?|conversion|overlap|earlier|later)\b/i.test(text));
}

const reading = Type.Object({
  local: Type.String({ minLength: 19, maxLength: 23, description: "YYYY-MM-DDTHH:mm:ss[.sss] without zone" }),
  offset_s: Type.Integer({ description: "Local minus UTC in seconds, positive if fast" }),
  radius_s: Type.Integer({ minimum: 0, description: "Inclusive ± seconds, 0 only if exact" }),
}, { additionalProperties: false });
const parameters = Type.Object({ a: reading, b: Type.Optional(reading) }, { additionalProperties: false });
const invalid = {
  code: "invalid_arguments",
  error: "Supply a and optionally b. Each needs local (YYYY-MM-DDTHH:mm:ss with optional 1–3 fractional digits), integer offset_s (local minus UTC) and nonnegative integer radius_s. Never guess missing values.",
};

export const clockTool = {
  name: "lia_clock",
  label: "LIA clock",
  description: "Calculate inclusive UTC ranges and signed a minus b bounds for independent clock errors. UTC = local − offset_s ± radius_s. Put the first event of the requested subtraction in a. Verify the clock rule and applicable calibrations in originals.",
  parameters,
  annotations: { readOnlyHint: true },
  prepareArguments(args: unknown) {
    // Pi can coerce a fraction, boolean or null to an integer before validation.
    if (!Check(parameters, args)) throw new Error(JSON.stringify(invalid));
    return args;
  },
};

const first = Date.parse("0001-01-01T00:00:00Z");
const last = Date.parse("9999-12-31T23:59:59.999Z");

function interval(input: Static<typeof reading>) {
  const { local, offset_s, radius_s } = input;
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?$/.test(local)) return;
  // Use UTC calendar arithmetic on the wall-clock digits. Round-trip to reject
  // normalized dates (e.g. February 30) and keep the supplied precision.
  const format = (ms: number) => new Date(ms).toISOString().slice(0, local.length) + "Z";
  const wall = Date.parse(local + "Z");
  if (!(wall >= first && wall <= last) || format(wall) !== local + "Z") return;
  const center = wall - offset_s * 1000;
  const min = center - radius_s * 1000;
  const max = center + radius_s * 1000;
  if (min < first || max > last) return;
  return { min, max, range: { ...input, earliest_utc: format(min), latest_utc: format(max) } };
}

export function calculateClock(args: unknown) {
  if (!Check(parameters, args)) return invalid;
  const a = interval(args.a);
  const b = args.b && interval(args.b);
  if (!a || (args.b && !b)) return {
    code: "invalid_arguments",
    error: `Check ${!a ? "a" : "b"}. Use a valid local date without zone and keep all dates within years 0001–9999.`,
  };
  const basis = "Arithmetic only. Verify and cite the original events, clock rule and applicable calibrations.";
  if (!b) return { basis, a: a.range };
  const min_seconds = (a.min - b.max) / 1000;
  const max_seconds = (a.max - b.min) / 1000;
  return {
    basis, a: a.range, b: b.range,
    a_minus_b: {
      assumption: "Independent errors within inclusive bounds",
      min_seconds, max_seconds,
      strict_order: max_seconds < 0 ? "a_before_b" : min_seconds > 0 ? "b_before_a" : "unresolved",
    },
  };
}
