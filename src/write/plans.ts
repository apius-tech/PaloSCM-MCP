import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ElicitRequestFormParams } from "@modelcontextprotocol/sdk/types.js";
import type { Item, ScmClient } from "../api/client.js";
import { ApiError } from "../api/transport.js";
import type { ScmWriter } from "./writer.js";

const LIFETIME_MS = 30 * 60_000;
const ANSWER_MS = 10 * 60_000;

export interface Draft {
  /** One line shown to the user and kept as the record of the change. */
  title: string;
  /** Folder whose candidate configuration changes. Absent for a push. */
  folder?: string;
  /** What exactly changes, one line per item. */
  changes: string[];
  impact: string[];
  warnings: string[];
  /** Fails if SCM no longer looks the way it did when the plan was made. */
  verify?: () => Promise<void>;
  run: (writer: ScmWriter) => Promise<unknown>;
  /** What to do instead when the change is too large for the dialog. */
  tooLarge?: string;
}

type Plan = Draft & { expiresAt: number };

export interface Change {
  folder: string;
  title: string;
  /** Push job that included this change. The change stays listed until that job has succeeded. */
  job?: string;
}

// Claude Code shows three rows of a dialog's message and silently folds the rest. Every page
// therefore has at most three rows, sized for an 80-column terminal.
const ROWS = 3;
const ROW_WIDTH = 72;
const MAX_PAGES = 12;
const SEEN = "ok";
// Its terminal version draws a form field as one row, "label: value", and says how many rows don't
// fit the window. So there one dialog can hold a whole change. Field descriptions are no use: the
// fullscreen mode cuts them. Other clients may draw forms in other ways, so they get pages.
// Check with scripts/try-dialog.sh.
const FORM_ROWS = 18;
const FORM_LABEL = 24;
const FORM_VALUE = 44;
const FORM_SINCE = [2, 1, 358];

/** Terminal columns, counting anything that might be drawn double-width (CJK, emoji, symbols) as two. */
const width = (text: string) => [...text].reduce((sum, char) => sum + (char.codePointAt(0)! >= 0x1100 ? 2 : 1), 0);

const SEPARATOR = "  |  ";
// Reserved for the server: removed from everything that comes from SCM or the model, so no value
// can pass for a page counter or for the start of a row.
const COUNTER = "▶";
const CONTINUED = "↳ ";

/** Lays facts out in rows, breaking at spaces. The first row of each page leaves `reserved` columns for the counter. */
function layout(facts: string[], reserved: number): string[] {
  const rows: string[] = [];
  const room = () => ROW_WIDTH - ((rows.length - 1) % ROWS === 0 ? reserved : 0);
  const fits = (text: string) => width(rows.at(-1)! + text) <= room();
  for (const [index, fact] of facts.entries()) {
    // Short facts share a row to keep the number of pages down; the title stays on its own.
    if (index > 1 && fits(SEPARATOR + fact)) {
      rows[rows.length - 1] += SEPARATOR + fact;
      continue;
    }
    rows.push("");
    for (const word of fact.split(/(?<= )/)) {
      if (rows.at(-1) !== "" && rows.at(-1) !== CONTINUED && !fits(word.trimEnd())) rows.push(CONTINUED);
      for (const char of word) {
        if (!fits(char.trim())) rows.push(CONTINUED);
        rows[rows.length - 1] += char;
      }
    }
  }
  return rows.map((row) => row.trimEnd());
}

const safe = (text: string) => text.replace(/\s*[\r\n\u2028\u2029]+\s*/g, " ⏎ ").replace(/[\p{Cc}\p{Cf}▶↳]/gu, "");

/**
 * What the user approves, cut into pages that are shown in full. Built only from the plan,
 * never from what the model says about it. Warnings and affected firewalls come first.
 */
export function confirmationPages({ title, changes, impact, warnings, tooLarge }: Draft): string[] {
  const facts = [safe(title), ...warnings.map((line) => `⚠️ ${safe(line)}`), ...impact.map(safe), ...changes.map(safe)];

  const single = layout(facts, 0);
  if (single.length <= ROWS) return [single.join("\n")];

  const rows = layout(facts, width("▶ [12/12, OK = APPLY] "));
  const count = Math.ceil(rows.length / ROWS);
  if (count > MAX_PAGES) throw new Error(`This change is too large to review in a dialog. Nothing was changed. ${tooLarge ?? "Split it into smaller ones."}`);
  return Array.from({ length: count }, (_, index) => {
    const step = index === count - 1 ? "OK = APPLY" : "OK = next";
    return `${COUNTER} [${index + 1}/${count}, ${step}] ${rows.slice(index * ROWS, (index + 1) * ROWS).join("\n")}`;
  });
}

export interface Dialog {
  message: string;
  /** Rows shown below the message, as form fields that are already filled in. */
  rows?: Array<{ label: string; value: string }>;
}

/** Splits text at spaces into parts of at most FORM_VALUE columns. */
function wrap(text: string): string[] {
  const parts = [""];
  for (const word of text.split(/(?<= )/)) {
    if (parts.at(-1) !== "" && width(parts.at(-1)! + word.trimEnd()) > FORM_VALUE) parts.push("");
    for (const char of word) {
      if (width(parts.at(-1)! + char.trim()) > FORM_VALUE) parts.push("");
      parts[parts.length - 1] += char;
    }
  }
  return parts.map((part) => part.trim()).filter(Boolean);
}

/** The same facts in one dialog, one per row. Only a very long change takes more dialogs. */
export function confirmationForms(draft: Draft): Dialog[] {
  const { title, changes, impact, warnings } = draft;
  const rows = (fallback: string, fact: string) => {
    const [, label, text] = /^([A-Z][\w ]*): (.+)$/su.exec(fact) ?? [];
    const named = label !== undefined && label.length <= FORM_LABEL && fallback !== "WARNING";
    // The client would show straight quotes escaped.
    return wrap(safe(named ? text : fact).replaceAll('"', "”")).map((value, index) => ({ label: index ? "more" : named ? label : fallback, value }));
  };
  const all = [
    ...warnings.flatMap((line) => rows("WARNING", line)),
    ...impact.flatMap((line) => rows("Note", line)),
    ...changes.flatMap((line) => rows("Change", line)),
  ];
  const heading = layout([safe(title)], 0);
  const count = Math.ceil(all.length / FORM_ROWS);
  // Pages also cover the extremes: a title that leaves no room for the counter, and a change that is too large.
  if (heading.length >= ROWS || count > MAX_PAGES) return confirmationPages(draft).map((message) => ({ message }));
  return Array.from({ length: count }, (_, index) => ({
    message: [...heading, ...(count > 1 ? [`${COUNTER} Part ${index + 1} of ${count}${index === count - 1 ? ". Accept = APPLY" : ". Accept = next part"}`] : [])].join("\n"),
    rows: all.slice(index * FORM_ROWS, (index + 1) * FORM_ROWS),
  }));
}

/** Whether this is a client known to draw form fields as rows. */
export function showsForms(client?: { name: string; version: string }, entry = process.env.CLAUDE_CODE_ENTRYPOINT): boolean {
  if (client?.name !== "claude-code" || entry !== "cli") return false;
  const version = client.version.split(".").map(Number);
  for (const [index, wanted] of FORM_SINCE.entries()) {
    const part = version[index] ?? 0;
    if (part !== wanted) return part > wanted;
  }
  return true;
}

/** Holds planned changes and runs them only after the user confirms in the client's own dialog. */
export class Plans {
  private readonly plans = new Map<string, Plan>();
  private asking = false;
  private queue: Promise<unknown> = Promise.resolve();
  /** Unpushed changes made by this server process, including ones whose outcome is unknown. */
  private changes: Change[] = [];

  constructor(
    private readonly server: McpServer,
    private readonly writer: ScmWriter,
  ) {}

  /** The account whose changes a push covers. */
  account(): Promise<string> {
    return this.writer.account();
  }

  unpushed(): readonly Change[] {
    return [...this.changes];
  }

  markPushing(folders: string[], job: string): void {
    this.changes = this.changes.map((change) => (folders.includes(change.folder) ? { ...change, job } : change));
  }

  /** Drops changes whose push reached every firewall. The parent job alone proves nothing: it reports OK even when a firewall failed. */
  async settlePushes(client: ScmClient): Promise<void> {
    const pending = new Set(this.changes.flatMap(({ job }) => job ?? []));
    if (!pending.size) return;
    const { data } = (await client.get("/config/operations/v1/jobs", { limit: 200 })) as { data?: Item[] | null };
    const jobs = data ?? [];
    const succeeded = (job: Item) => job.status_str === "FIN" && job.result_str === "OK";
    for (const id of pending) {
      const parent = jobs.find((job) => String(job.id) === id);
      const children = jobs.filter((job) => String(job.parent_id) === id);
      if (parent && succeeded(parent) && children.length && children.every(succeeded)) {
        this.changes = this.changes.filter((change) => change.job !== id);
      }
    }
  }

  private dialogs(draft: Draft): Dialog[] {
    return showsForms(this.server.server.getClientVersion()) ? confirmationForms(draft) : confirmationPages(draft).map((message) => ({ message }));
  }

  add(draft: Draft) {
    this.dialogs(draft); // refuse a plan nobody could review
    const id = randomUUID();
    this.plans.set(id, { ...draft, expiresAt: Date.now() + LIFETIME_MS });
    const { title, changes, impact, warnings } = draft;
    return {
      plan_id: id,
      status: "Nothing has been changed yet. Show this plan to the user, then call apply_plan; the user confirms in a separate dialog.",
      title,
      changes,
      impact,
      warnings,
    };
  }

  async apply(id: string): Promise<unknown> {
    // Two sets of pages must never mix: the last page of one could be taken for the other.
    if (this.asking) throw new Error("Another change is waiting for the user's answer. Apply plans one after another.");
    const plan = this.plans.get(id);
    // Single use: a second call, even a parallel one, must start from a new plan.
    this.plans.delete(id);
    if (!plan || Date.now() > plan.expiresAt) throw new Error("Unknown, used or expired plan. Create a new one.");

    if (!this.server.server.getClientCapabilities()?.elicitation) {
      throw new Error("This MCP client can't show a confirmation dialog, so changes are blocked. Use Claude Code in an interactive session.");
    }
    this.asking = true;
    try {
      for (const { message, rows = [] } of this.dialogs(plan)) {
        // Nothing to fill in: a checkbox next to Accept made people accept without ticking it.
        const properties: ElicitRequestFormParams["requestedSchema"]["properties"] = {};
        for (const [index, { label, value }] of rows.entries()) {
          properties[`row${index + 1}`] = { type: "string", title: label, oneOf: [{ const: SEEN, title: value }], default: SEEN };
        }
        const answer = await this.server.server.elicitInput({ message, requestedSchema: { type: "object", properties } }, { timeout: ANSWER_MS });
        if (answer.action === "accept" && Object.keys(properties).some((key) => answer.content?.[key] !== SEEN)) {
          throw new Error("The user emptied a row in the dialog, so it is unclear whether they agree. Nothing was changed. Don't try again unless the user asks for it.");
        }
        if (answer.action !== "accept") {
          const what = answer.action === "decline" ? "declined the change" : "closed the dialog without answering";
          throw new Error(`The user ${what}. Nothing was changed. Don't try again unless the user asks for it.`);
        }
      }
    } finally {
      this.asking = false;
    }

    // One at a time, so nothing can slip in between a plan's check and its execution.
    const execution = this.queue.then(() => this.execute(plan));
    this.queue = execution.catch(() => undefined);
    return execution;
  }

  private async execute(plan: Plan): Promise<unknown> {
    await plan.verify?.();
    // Listed before it's sent: a change must never be missing from a later push confirmation.
    const change = plan.folder === undefined ? undefined : { folder: plan.folder, title: plan.title };
    if (change) this.changes = [...this.changes, change];
    try {
      return { status: "done", title: plan.title, result: await plan.run(this.writer) };
    } catch (error) {
      if (change) {
        const rejected = error instanceof ApiError && error.status < 500;
        this.changes = this.changes.flatMap((entry) =>
          entry !== change ? [entry] : rejected ? [] : [{ ...change, title: `${change.title} (outcome unknown, it may have been made)` }],
        );
      }
      throw error;
    }
  }
}
