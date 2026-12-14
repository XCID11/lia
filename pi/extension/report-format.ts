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
  #pending?: { path: string; revision: string; issue: string };
  #reminded = false;

  constructor(operator: string) {
    this.#tag = requestedJsonTag(operator);
  }

  // Only compare the hash of the requested tag. Never echo tags, content
  // or parse errors from a draft in an instruction.
  review(result: Fields) {
    const blocks = result.fenced_blocks;
    if (blocks === undefined) return;
    delete result.fenced_blocks;
    this.#pending = undefined;
    if (!this.#tag || result.publishable !== true || typeof result.path !== "string"
      || typeof result.draft_sha256 !== "string" || !blocks || typeof blocks !== "object"
      || !("items" in blocks) || !Array.isArray(blocks.items)) return;
    const hash = createHash("sha256").update(this.#tag).digest("hex");
    const matching = blocks.items.filter(item => item?.tag_sha256 === hash);
    if (matching.some(item => item.valid_json === true) || ("omitted" in blocks && blocks.omitted)) return;
    const issue = matching.length ? "invalid_json" : "missing_fence";
    this.#pending = { path: result.path, revision: result.draft_sha256, issue };
    result.output_format = this.#repair(issue);
  }

  #repair(issue: string) {
    return {
      issue, requested_tag: this.#tag,
      fix: "Check the operator's output instructions. Use lia_work_write with the current expected_sha256 to supply the exact fenced tag, valid JSON and closing fence. Use supported values only. Review the edit again before publication.",
    };
  }

  // A single repair opportunity. Natural-language detection must not make
  // publication impossible or override a Core verification failure.
  beforePublish(args: Fields) {
    const pending = this.#pending;
    if (this.#reminded || !pending || args.path !== pending.path
      || (args.expected_sha256 !== undefined && args.expected_sha256 !== pending.revision)) return;
    this.#reminded = true;
    return { code: "check_output_format", error: "Report not published. Check the requested JSON block.",
      ...this.#repair(pending.issue), expected_sha256: pending.revision };
  }
}
