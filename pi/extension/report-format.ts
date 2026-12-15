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
