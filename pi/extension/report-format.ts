import { createHash } from "node:crypto";

type Fields = Record<string, unknown>;

// Consider positive output instructions in the current operator text only.
// Quoted messages, fenced examples and conflicting requests are not policy.
export function requestedJsonTag(prompt: string, finish = false) {
  const tags = new Set<string>();
  const excluded = new Set<string>();
  let fence: string | undefined;
  let preceding = "";
  for (const line of prompt.split(/\r?\n/)) {
    if (fence) {
      if (line.trim().startsWith(fence) && !line.trim().split(fence[0]).join("")) fence = undefined;
      continue;
    }
    const open = /^ {0,3}(`{3,}|~{3,})\s*([\w.+:-]{1,64})?/.exec(line);
    if (open) fence = open[1];
    if (/^\s*(?:>|\{|\[|<)/.test(line)) {
      preceding = "";
      continue;
    }
    const text = open || finish ? preceding + " " + line : line;
    preceding = open || !line.trim() ? "" : (finish ? text : line).slice(-360);
    for (const clause of text.split(/(?<=[.?!])\s+/)) {
      if (finish && /(?:^|\s)['`]\s*(?:please\s+)?(?:include|append|add|end|finish|return|output|provide|emit|give|put|write|produce|use|place)\b/i.test(clause)) continue;
      if (!/\b(?:include|append|add|end|finish|return|output|provide|emit|give|put|write|produce|use|place|must|required)\b/i.test(clause)
        || /(?:["“‘]|\b(?:said|says|contains|stated|message|logged|wrote)\s*:?)\s*(?:please\s+)?(?:include|append|add|end|finish|return|output|provide|emit|give|put|write|produce|use|place)\b/i.test(clause)
        || !/\bjson\b/i.test(clause)) continue;
      const avoid = /\b(?:no|not|never|optional|optionally|example|ignore|avoid|sample|instead|without|if|may|could|can)\b|n't\b/i.test(clause);
      if (avoid && !finish) continue;
      const literal = /(?:`{3,}|~{3,})([\w.+:-]{1,64})(?=\s|`|$)/g;
      const named = /\b(?:fenced?|fencing)\b.{0,75}?\b(?:named|called|labelled|labeled|tagged|label|tag|language|info string)\s*(?:as\s+|is\s+|[:=]\s*)?[`'"]?([\w.+:-]{1,64})/gi;
      const inline = /\bfenced\s+`([\w.+:-]{1,64})`\s+(?:json\s+)?(?:code\s+)?block\b/gi;
      const tagged = /\bblock\s+tagged\s+(?:as\s+)?[`'"]?([\w.+:-]{1,64})/gi;
      for (const pattern of finish ? [literal, named, inline, tagged] : [literal, named, inline]) {
        for (const match of clause.matchAll(pattern)) {
          const tag = match[1].replace(/[.:]$/, "");
          if (/^[A-Za-z0-9_][\w.+:-]*$/.test(tag)) (avoid ? excluded : tags).add(tag);
        }
      }
    }
  }
  const [tag] = tags;
  return tags.size === 1 && !excluded.has(tag) ? tag : undefined;
}

// The binding adapter builds one object. Ordinary formatting still supports
// arrays and uses requestedJsonTag directly.
export function requestedObjectTag(prompt: string) {
  const tag = requestedJsonTag(prompt, true);
  if (!tag || tag === "lia-answers") return;
  if (/\b(?:json\s+(?:top[- ]level\s+)?array|(?:return|output|emit|include|provide|containing|contain|contains|must be|as)\s+(?:(?:an?|one|single|valid|top[- ]level)\s+)*array)\b/i.test(prompt)) return;
  return tag;
}

function container(text: string) {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null;
  } catch { return false; }
}

// Identify a single complete JSON payload. Only the Markdown delimiters
// may change. Never repair a value, infer a key, or parse and reserialize.
function normalizeFence(content: string, tag: string, finish: boolean) {
  const fences = [...content.matchAll(/^[ \t]*(?:`{3,}|~{3,})[^\r\n]*/gm)];
  const newline = content.includes("\r\n") ? "\r\n" : "\n";
  const close = (text: string) => text + (text.endsWith("\n") ? "" : newline) + "```" + newline;
  if (!fences.length && finish && container(content)) return "```" + tag + newline + close(content);
  if (fences.length !== 2 && !(finish && fences.length === 1)) return;
  const [open, end] = fences;
  if (end && !/^```[ \t]*$/.test(end[0])) return;
  const match = /^```([\w.+:-]*)[ \t]*$/.exec(open[0]);
  if (!match) return;
  const name = match[1];
  if (name.toLowerCase() !== "json" && !(finish && (!name || name === tag))) return;
  const start = open.index + 3;
  if ((name === tag && end) || !container(content.slice(start + name.length, end?.index))) return;
  const updated = content.slice(0, start) + tag + content.slice(start + name.length);
  return end ? updated : close(updated);
}

export class OutputFormat {
  #tag?: string;
  #finish: boolean;
  #heading?: { path: string; revision: string; title: string };
  #reviewed?: { path: string; revision: string };

  constructor(operator: string, finish = false) {
    this.#finish = finish;
    this.#tag = requestedJsonTag(operator, finish);
  }

  // Only a complete Markdown draft with a single standalone JSON block.
  // Leave appends, retries, partial edits and ambiguous fences unchanged.
  // Validate syntax without reserializing numbers, strings or whitespace.
  draft(args: Fields) {
    const replacement = this.#finish && typeof args.expected_sha256 === "string" && /^[0-9a-f]{64}$/i.test(args.expected_sha256);
    if (!this.#tag || (!this.#finish && this.#tag === "json") || typeof args.path !== "string" || !args.path.endsWith(".md")
      || typeof args.content !== "string" || Buffer.byteLength(args.content) > 256 * 1024
      || Object.keys(args).some(k => k !== "path" && k !== "content" && !(replacement && k === "expected_sha256"))) return;
    const content = normalizeFence(args.content, this.#tag, this.#finish);
    if (content !== undefined && (!this.#finish || Buffer.byteLength(content) <= 256 * 1024)) return { ...args, content };
  }

  invalidate() {
    this.#reviewed = undefined;
  }

  // Remember only a literal opening heading from a complete acknowledged
  // write. Partial edits, appends and stale receipts cannot provide a title.
  written(args: Fields, result: Fields) {
    // Core retains its capture for a byte-identical guarded edit. Preserve
    // that decision only if both sides of the edit match the reviewed SHA.
    const ready = this.#reviewed;
    if (ready && args.path === ready.path && result.path === ready.path
      && args.expected_sha256 === ready.revision && result.sha256 === ready.revision) {
      return {
        unchanged_since_review: true,
        review_notice: "No bytes changed. The review still applies. If the claims are checked, call lia_finalize_report alone with next_args and supply a title if absent.",
        next_tool: "lia_finalize_report", next_args: this.prepare({ path: ready.path }),
      };
    }
    this.invalidate();
    this.#heading = undefined;
    if (!this.#finish || typeof args.path !== "string" || !args.path.endsWith(".md")
      || typeof args.content !== "string" || args.append === true || args.path !== result.path) return;
    const title = /^# +([^\r\n]+)/.exec(args.content)?.[1].trim();
    if (!title || Buffer.byteLength(title) > 512 || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(title)) return;
    const revision = createHash("sha256").update(args.content).digest("hex");
    if (result.sha256 === revision) this.#heading = { path: args.path, revision, title };
  }

  // Only prepare an explicit finalize call. Leave bad arguments for normal
  // validation and all publication checks to Core, including no_findings.
  prepare(args: unknown): Fields {
    if (!this.#reviewed || !args || typeof args !== "object" || Array.isArray(args)) return args as Fields;
    const request = args as Fields;
    const { path, revision } = this.#reviewed;
    if (request.path !== path || ("expected_sha256" in request && request.expected_sha256 !== revision)) return request;
    const heading = this.#heading;
    const title = !("title" in request) && heading?.path === path && heading.revision === revision ? heading.title : undefined;
    return { ...request, expected_sha256: revision, ...(title && { title }) };
  }

  // Only compare the hash of the requested tag. Never echo tags, content
  // or parse errors from a draft in an instruction.
  review(result: Fields) {
    const blocks = result.fenced_blocks;
    delete result.fenced_blocks;
    const hash = this.#tag && createHash("sha256").update(this.#tag).digest("hex");
    const matching = hash && blocks && typeof blocks === "object" && "items" in blocks && Array.isArray(blocks.items)
      ? blocks.items.filter(item => item?.tag_sha256 === hash) : undefined;
    const confirmed = matching?.some(item => item.valid_json === true);
    if (this.#finish && result.review_state !== undefined) {
      this.invalidate();
      const revision = result.draft_sha256;
      const next = result.next_args;
      if ((!this.#tag || confirmed) && result.publishable === true && result.review_state === "publishable" && result.next_tool === "lia_finalize_report"
        && typeof result.path === "string" && typeof revision === "string" && /^[0-9a-f]{64}$/.test(revision)
        && next && typeof next === "object" && "path" in next && next.path === result.path
        && "expected_sha256" in next && next.expected_sha256 === revision) {
        this.#reviewed = { path: result.path, revision };
      }
    }
    if (!matching || confirmed || result.publishable !== true || typeof result.path !== "string"
      || typeof result.draft_sha256 !== "string" || !blocks || typeof blocks !== "object" || ("omitted" in blocks && blocks.omitted)) return;
    const issue = matching.length ? "invalid_json" : "missing_fence";
    result.output_format = {
      issue, requested_tag: this.#tag, blocking: false,
      guidance: this.#finish
        ? "Preserve the supported answers. Correct the requested JSON block and review the edited draft before finishing."
        : "Format advisory only. Preserve supported answers. If time permits, correct the requested JSON block and review the edit. Otherwise publish the reviewed draft now.",
    };
  }
}

// Expose this schema only for a unique, explicit operator JSON tag. The
// provider describes sources separately from ordinary Markdown, never a
// literal specimen of the requested answer.
export function answerParameters(parameters: Fields) {
  const id = { type: "integer", minimum: 1 };
  return {
    ...parameters,
    properties: {
      ...(parameters.properties as Fields),
      answer_fields: {
        type: "array", minItems: 1, maxItems: 8,
        description: "Optional. One requested key per entry. Use evidence_id + field, query_id for a saved count, or judgment + evidence for an interpretation. Include at least one field or count.",
        items: {
          type: "object", required: ["key"], additionalProperties: false,
          properties: {
            key: { type: "string", minLength: 1, maxLength: 128 },
            evidence_id: id, field: { type: "string", minLength: 1, maxLength: 256 },
            finding_id: { ...id, description: "Optional Finding linking this evidence_id." },
            query_id: { ...id, description: "Complete saved lia_count without patterns." },
            judgment: { description: "Investigator-supplied JSON scalar. Cite originals in evidence." },
            evidence: { type: "array", minItems: 1, maxItems: 16, uniqueItems: true, items: id },
          },
        },
      },
      answer_decode_json: {
        type: "array", minItems: 1, maxItems: 4, uniqueItems: true,
        description: "Optional paths to encoded JSON strings used in answer_fields.",
        items: { type: "string", pattern: "^/", maxLength: 256 },
      },
    },
  };
}

function record(value: unknown): value is Fields {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function positiveId(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function scalar(value: unknown) {
  return value === null || typeof value === "boolean" || typeof value === "string"
    || (typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER);
}

const fieldHelp = "Give each answer_fields entry a distinct requested key and exactly one source. Use evidence_id with field, query_id alone, or a scalar judgment with evidence IDs. Omit answer_fields for direct Markdown.";

// Run on the supplied fields, without letting a schema conversion change
// literal types, drop null judgments, or invent a structured answer.
export function answerDraft(args: Fields, tag: string | undefined): { write: Fields; count: number } | { error: string } | undefined {
  if (!Object.hasOwn(args, "answer_fields") && !Object.hasOwn(args, "answer_decode_json")) return;
  const { path, expected_sha256, content = "", answer_fields: fields, answer_decode_json: decode } = args;
  if (!tag || tag === "lia-answers" || !/^[A-Za-z0-9_][\w.+:-]{0,63}$/.test(tag)
    || typeof path !== "string" || !path.endsWith(".md") || typeof content !== "string"
    || Object.keys(args).some(k => !["path", "content", "answer_fields", "answer_decode_json", "expected_sha256"].includes(k))) {
    return { error: "Use answer_fields only on a full .md write for a requested tagged JSON object. Supply path, optional prose in content, and the current expected_sha256 for replacement. Keep edits separate." };
  }
  if (/^[ \t]*(?:`{3,}|~{3,})/m.test(content) || container(content)) {
    return { error: "Use Markdown prose only in content with answer_fields. LIA adds the requested JSON block. For a hand-written block omit answer_fields." };
  }
  if (!Array.isArray(fields) || fields.length < 1 || fields.length > 8) return { error: fieldHelp };
  if (decode !== undefined && (!Array.isArray(decode) || !decode.length || decode.length > 4
    || decode.some(path => typeof path !== "string" || !path.startsWith("/") || Buffer.byteLength(path) > 256)
    || new Set(decode).size !== decode.length)) return { error: "Use 1–4 unique JSON Pointers in answer_decode_json, or omit it." };
  let observed = false;
  const names = new Set<string>();
  const entries: string[] = [];
  for (const item of fields) {
    if (!record(item)) return { error: fieldHelp };
    const { key, ...binding } = item;
    if (typeof key !== "string" || !key.trim() || Buffer.byteLength(key) > 128 || names.has(key)) return { error: fieldHelp };
    names.add(key);
    const { evidence_id, field, finding_id, query_id, judgment, evidence } = binding;
    const keys = Object.keys(binding).sort().join(",");
    if ((keys === "evidence_id,field" || keys === "evidence_id,field,finding_id")
      && positiveId(evidence_id) && typeof field === "string" && field.length && Buffer.byteLength(field) <= 256
      && (finding_id === undefined || positiveId(finding_id))) {
      observed = true;
    } else if (keys === "query_id" && positiveId(query_id)) {
      observed = true;
    } else if (keys !== "evidence,judgment" || !scalar(judgment) || !Array.isArray(evidence)
      || !evidence.length || evidence.length > 16 || !evidence.every(positiveId) || new Set(evidence).size !== evidence.length) {
      return { error: fieldHelp };
    }
    // Numeric-looking keys must keep the operator's order, too.
    entries.push(JSON.stringify(key) + ":" + JSON.stringify(binding));
  }
  if (!observed) return { error: "Include an original field or saved count. If all answers are interpretations, write the supported answer directly in content and omit answer_fields." };
  const decoders = decode === undefined ? "" : ',"decode_json":' + JSON.stringify(decode);
  const plan = '{"tag":' + JSON.stringify(tag) + ',"fields":{' + entries.join(",") + "}" + decoders + "}";
  const newline = content.includes("\r\n") ? "\r\n" : "\n";
  const draft = (content && content + newline + newline) + "```lia-answers" + newline + plan + newline + "```" + newline;
  if (Buffer.byteLength(draft) > 256 * 1024) return { error: "Assembled draft exceeds 256 KiB. Shorten the report and try again." };
  return { write: { path, ...(expected_sha256 !== undefined && { expected_sha256 }), content: draft }, count: entries.length };
}

// A legacy plan in a generic answer block must not be treated as the
// operator's JSON. Reserve only binding shapes, not ordinary tag/fields
// objects or single evidence references. Core checks the entire edited draft.
function planPayload(text: string) {
  if (!/^\s*[\[{]/.test(text)) return false;
  let value: unknown;
  try { value = JSON.parse(text); } catch { return false; }
  const complete = (entry: unknown) => {
    if (!record(entry)) return false;
    const keys = Object.keys(entry).sort().join(",");
    return keys === "evidence_id,field" || keys === "evidence_id,field,finding_id"
      || keys === "query_id" || keys === "evidence,judgment";
  };
  if (Array.isArray(value)) return value.length > 0 && value.every(item => {
    if (!record(item)) return false;
    const { key, ...binding } = item;
    return typeof key === "string" && complete(binding);
  });
  if (!record(value)) return false;
  const binding = (item: unknown) => record(item) &&
    Object.keys(item).every(k => ["key", "field", "evidence_id", "finding_id", "query_id", "judgment", "evidence"].includes(k)) &&
    ["evidence_id", "query_id", "judgment"].some(key => Object.hasOwn(item, key));
  if (Object.hasOwn(value, "tag") && record(value.fields) && Object.keys(value).every(k => ["tag", "fields", "decode_json"].includes(k))) {
    const fields = Object.values(value.fields);
    return fields.length > 0 && fields.every(binding);
  }
  if (Array.isArray(value.answer_fields) && Object.keys(value).every(k => ["answer_fields", "answer_decode_json", "path", "content"].includes(k))) {
    return value.answer_fields.length > 0 && value.answer_fields.every(item => binding(item) && Object.hasOwn(item, "key"));
  }
  const entries = Object.values(value);
  return entries.length >= 2 && entries.every(complete);
}

export function misplacedPlan(args: Fields) {
  if (typeof args.path !== "string" || !args.path.endsWith(".md") || typeof args.content !== "string"
    || Buffer.byteLength(args.content) > 256 * 1024) return false;
  const text = args.content;
  if (planPayload(text)) return true;
  const fences = [...text.matchAll(/^[ \t]*(`{3,}|~{3,})([^\r\n]*)/gm)];
  if (fences.length < 1 || fences.length > 2 || fences[0][2].trim() === "lia-answers") return false;
  const [open, close] = fences;
  return planPayload(text.slice(open.index + open[0].length, close?.index));
}
