import { createHash } from "node:crypto";

type Fields = Record<string, unknown>;

// Consider positive output instructions in the current operator text only.
// Quoted messages, fenced examples and conflicting requests are not policy.
function requirements(prompt: string) {
  const schemas: string[] = [];
  const tags = new Set<string>();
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
    const text = open ? preceding + " " + line : line;
    preceding = open ? "" : line.slice(-360);
    for (const clause of text.split(/(?<=[.?!])\s+/)) {
      const fields = /^\s*(?:use|include|return|provide) (?:these |the following )?(?:fields|keys)(?: and types)?\s*:\s*(.{1,2048})$/i.exec(clause);
      if (fields) schemas.push(fields[1].replace(/[.]$/, ""));
      if (!/\b(?:include|append|add|end|finish|return|output|provide|emit|give|put|write|produce|use|place|must|required)\b/i.test(clause)
        || /(?:["“‘]|\b(?:said|says|contains|stated|message|logged|wrote)\s*:?)\s*(?:please\s+)?(?:include|append|add|end|finish|return|output|provide|emit|give|put|write|produce|use|place)\b/i.test(clause)
        || /\b(?:no|not|never|optional|optionally|example|ignore|avoid|sample|instead|without|if|may|could|can)\b|n't\b/i.test(clause)
        || !/\bjson\b/i.test(clause)) continue;
      const literal = /(?:`{3,}|~{3,})([\w.+:-]{1,64})(?=\s|`|$)/g;
      const named = /\b(?:fenced?|fencing)\b.{0,75}?\b(?:named|called|labelled|labeled|tagged|label|tag|language|info string)\s*(?:as\s+|is\s+|[:=]\s*)?[`'"]?([\w.+:-]{1,64})/gi;
      const inline = /\bfenced\s+`([\w.+:-]{1,64})`\s+(?:json\s+)?(?:code\s+)?block\b/gi;
      for (const pattern of [literal, named, inline]) {
        for (const match of clause.matchAll(pattern)) {
          const tag = match[1].replace(/[.:]$/, "");
          if (/^[A-Za-z0-9_][\w.+:-]*$/.test(tag)) tags.add(tag);
        }
      }
    }
  }
  return { tag: tags.size === 1 ? [...tags][0] : undefined,
    fields: schemas.length === 1 ? parseFields(schemas[0]) : undefined };
}

export function requestedJsonTag(prompt: string) {
  return requirements(prompt).tag;
}

function object(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hash(text: string) {
  return createHash("sha256").update(text).digest("hex");
}

// Accept only complete explicit lists of named fields with parenthesized types.
// Do not turn arbitrary words, examples or partial parses into required keys.
function parseFields(text: string) {
  const fields = new Map<string, string>();
  const part = /([\w.-]+(?:\s+and\s+[\w.-]+)?)\s*\(([^()]{1,256})\)(?:,\s*(?:and\s+)?|\s+and\s+|$)/iy;
  while (part.lastIndex < text.length) {
    const match = part.exec(text);
    if (!match) return;
    for (const name of match[1].split(/\s+and\s+/i)) {
      if (fields.has(name)) return;
      fields.set(name, match[2].trim());
    }
  }
  return fields;
}

function typed(value: unknown, spec: string) {
  if (/^integers?$/i.test(spec)) return Number.isInteger(value);
  if (/^numbers?$/i.test(spec)) return typeof value === "number";
  if (/^booleans?$/i.test(spec)) return typeof value === "boolean";
  if (/^"[^"]+"(?:(?:,\s*(?:or\s+)?|\s+or\s+)"[^"]+")+$/.test(spec)) {
    return [...spec.matchAll(/"([^"]+)"/g)].some(m => m[1] === value);
  }
  return !/\bstrings?\b/i.test(spec) || typeof value === "string";
}

interface Answer {
  revision: string;
  body: string;
  text?: string;
  blocked?: boolean;
}

// Predict ordinary edits for validation only. Never send a simulated rewrite
// in place of a guarded edit. Keep text only if Core confirms its exact hash.
function preview(text: string, args: Fields) {
  if (typeof args.content === "string") return args.append === true ? text + args.content : args.content;
  if (object(args.replace)) {
    const { old, new: replacement } = args.replace;
    if (typeof old !== "string" || !old || typeof replacement !== "string") return;
    const start = text.indexOf(old);
    if (start < 0 || text.lastIndexOf(old) !== start) return;
    return text.slice(0, start) + replacement + text.slice(start + old.length);
  }
  if (!Array.isArray(args.replace_lines) || !args.replace_lines.every(object)) return;
  const lines = text.match(/[^\n]*\n|[^\n]+$/g) ?? [];
  let previous = lines.length + 1;
  const sorted = [...args.replace_lines].sort((a, b) => Number(b.start_line) - Number(a.start_line));
  for (const { start_line: start, end_line: end, content } of sorted) {
    if (typeof start !== "number" || typeof end !== "number" || typeof content !== "string"
      || start < 1 || start > end || end >= previous) return;
    const ending = lines[end - 1].match(/\r?\n$/)?.[0] ?? "";
    const separator = lines[start - 1].endsWith("\r\n") ? "\r\n" : "\n";
    const replacement = content.replace(/\r?\n$/, "").replace(/\r?\n/g, separator);
    lines.splice(start - 1, end - start + 1, content ? replacement + ending : "");
    previous = start;
  }
  return lines.join("");
}

export class OutputFormat {
  #tag?: string;
  #fields?: Map<string, string>;
  #answers = new Map<string, Answer>();

  constructor(operator: string) {
    const request = requirements(operator);
    this.#tag = request.tag;
    this.#fields = request.fields;
  }

  // Leave other code and example blocks intact. Multiple blocks require a
  // unique match on operator-specified keys. Never reserialize JSON scalars.
  #select(content: string) {
    const tag = this.#tag;
    if (!tag || Buffer.byteLength(content) > 256 * 1024) return;
    const fences = [...content.matchAll(/^[ \t]*(?:`{3,}|~{3,})[^\r\n]*/gm)];
    if (fences.length % 2 || (!this.#fields && fences.length !== 2)) return;
    let selected;
    let named = 0;
    for (let i = 0; i < fences.length; i += 2) {
      const open = fences[i], close = fences[i + 1];
      if (!open[0].startsWith("```") || !/^```[ \t]*$/.test(close[0])) return;
      const name = open[0].slice(3).trim();
      if (name === tag) named++;
      else if (!/^json$/i.test(name) && (!this.#fields || !["json " + tag, "json-" + tag, tag + "-json"].includes(name))) continue;
      const body = content.slice(open.index + open[0].length, close.index).trim();
      let value: unknown;
      try { value = JSON.parse(body); } catch { continue; }
      if (!value || typeof value !== "object") continue;
      if (this.#fields && (!object(value) || Object.keys(value).length !== this.#fields.size
        || [...this.#fields].some(([key, spec]) => !Object.hasOwn(value, key) || !typed((value as Fields)[key], spec)))) continue;
      if (selected) return;
      selected = { name, start: open.index + 3, end: open.index + open[0].length, body: hash(body) };
    }
    if (selected && named === Number(selected.name === tag)) return selected;
  }

  draft(args: Fields) {
    if (!this.#tag || typeof args.path !== "string" || !args.path.endsWith(".md") || typeof args.content !== "string"
      || Object.keys(args).some(k => k !== "path" && k !== "content")) return;
    const block = this.#select(args.content);
    if (!block || block.name === this.#tag) return;
    return { ...args, content: args.content.slice(0, block.start) + this.#tag + args.content.slice(block.end) };
  }

  // Stage an answer until the write receipt arrives. Never restore old
  // values over a correction or guess at the result of a failed/stale write.
  prepare(args: Fields) {
    if (!this.#tag || typeof args.path !== "string" || !args.path.endsWith(".md")) return;
    const path = args.path;
    const saved = this.#answers.get(path);
    const current = saved && saved.revision === args.expected_sha256 ? saved : undefined;
    const text = current?.text !== undefined ? preview(current.text, args)
      : typeof args.content === "string" && !args.append ? args.content : undefined;
    const block = text !== undefined ? this.#select(text) : undefined;
    const valid = block?.name === this.#tag;
    if (current && text !== undefined && !valid) {
      return { error: "No edit applied. The edit would remove, duplicate or damage the requested JSON block. Keep its exact tag, keys and types. Edit only the affected prose or supply the complete corrected block with supporting evidence." };
    }
    if (!current && !valid) return;
    return {
      changed: current && valid && block!.body !== current.body,
      commit: (result: Fields) => {
        if (result.path !== path || typeof result.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(result.sha256)) return;
        const verified = text !== undefined && hash(text) === result.sha256;
        if (!verified && !current) return;
        this.#answers.delete(path);
        this.#answers.set(path, { revision: result.sha256, body: verified ? block!.body : current!.body,
          text: verified ? text : undefined, blocked: current?.blocked });
        if (this.#answers.size > 4) this.#answers.delete(this.#answers.keys().next().value!);
      },
    };
  }

  blocked(path: unknown) {
    return typeof path === "string" && this.#answers.get(path)?.blocked === true;
  }

  // Only compare digests of rendered blocks. Never echo JSON or parse errors
  // into instructions. A missing initial answer remains an advisory.
  review(result: Fields) {
    const blocks = result.fenced_blocks;
    delete result.fenced_blocks;
    if (!this.#tag || result.publishable !== true || typeof result.path !== "string"
      || typeof result.draft_sha256 !== "string" || !object(blocks) || !Array.isArray(blocks.items)) return;
    const tagHash = hash(this.#tag);
    const matching = blocks.items.filter(item => item?.tag_sha256 === tagHash);
    const saved = this.#answers.get(result.path);
    const current = saved?.revision === result.draft_sha256 ? saved : undefined;
    if (saved && !current) this.#answers.delete(result.path);
    const issue = !matching.length ? "missing_fence" : matching.length > 1 ? "duplicate_fence"
      : matching[0].valid_json !== true ? "invalid_json"
      : current && matching[0].body_sha256 !== current.body ? "changed_json" : undefined;
    if (current) current.blocked = !!issue;
    if (!issue || (!current && blocks.omitted)) return;
    result.output_format = {
      issue, requested_tag: this.#tag, blocking: !!current,
      guidance: current
        ? "The rendered report no longer contains the verified answer block. Save the complete corrected draft with the requested JSON and citations, then review the revision."
        : "Format advisory only. Preserve supported answers. If time permits, correct the requested JSON block and review the edit. Otherwise publish the reviewed draft now.",
    };
  }
}
