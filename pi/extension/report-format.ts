import { createHash } from "node:crypto";

type Fields = Record<string, unknown>;

// Consider positive output instructions in the current operator text only.
// Quoted messages, fenced examples and conflicting requests are not policy.
export function requestedJsonTag(prompt: string) {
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
  return tags.size === 1 ? [...tags][0] : undefined;
}

export class OutputFormat {
  #tag?: string;

  constructor(operator: string) {
    this.#tag = requestedJsonTag(operator);
  }

  // Only a new, complete Markdown draft with a single standalone JSON block.
  // Leave append, retries, edits and ambiguous fences byte-for-byte unchanged.
  // Validate syntax without reserializing numbers, strings or whitespace.
  draft(args: Fields) {
    if (!this.#tag || this.#tag === "json" || typeof args.path !== "string" || !args.path.endsWith(".md")
      || typeof args.content !== "string" || Buffer.byteLength(args.content) > 256 * 1024
      || Object.keys(args).some(k => k !== "path" && k !== "content")) return;
    const content = args.content;
    const fences = [...content.matchAll(/^[ \t]*(?:`{3,}|~{3,})[^\r\n]*/gm)];
    if (fences.length !== 2 || !/^```json[ \t]*$/i.test(fences[0][0]) || !/^```[ \t]*$/.test(fences[1][0])) return;
    const start = fences[0].index + 3;
    const json = content.slice(start + 4, fences[1].index);
    try {
      const value: unknown = JSON.parse(json);
      if (typeof value !== "object" || value === null) return;
    } catch { return; }
    return { ...args, content: content.slice(0, start) + this.#tag + content.slice(start + 4) };
  }

  // Only compare the hash of the requested tag. Never echo tags, content
  // or parse errors from a draft in an instruction.
  review(result: Fields) {
    const blocks = result.fenced_blocks;
    if (blocks === undefined) return;
    delete result.fenced_blocks;
    if (!this.#tag || result.publishable !== true || typeof result.path !== "string"
      || typeof result.draft_sha256 !== "string" || !blocks || typeof blocks !== "object"
      || !("items" in blocks) || !Array.isArray(blocks.items)) return;
    const hash = createHash("sha256").update(this.#tag).digest("hex");
    const matching = blocks.items.filter(item => item?.tag_sha256 === hash);
    if (matching.some(item => item.valid_json === true) || ("omitted" in blocks && blocks.omitted)) return;
    const issue = matching.length ? "invalid_json" : "missing_fence";
    result.output_format = {
      issue, requested_tag: this.#tag, blocking: false,
      guidance: "Format advisory only. Preserve supported answers. If time permits, correct the requested JSON block and review the edit. Otherwise publish the reviewed draft now.",
    };
  }
}
