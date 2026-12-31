import { randomUUID } from "node:crypto";
import { openSync } from "node:fs";
import { WriteStream } from "node:tty";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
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

// Claude Code shows three rows of a dialog's message, cuts what is wider than the window and folds
// the rest. Every page therefore has at most three rows, as wide as the terminal allows.
const ROWS = 3;
/** For an 80-column terminal, and for clients whose width is unknown. */
const ROW_WIDTH = 72;
const MARGIN = 80 - ROW_WIDTH;
const MAX_ROW_WIDTH = 200;
const MAX_PAGES = 12;

/** Terminal columns, counting anything that might be drawn double-width (CJK, emoji, symbols) as two. */
const width = (text: string) => [...text].reduce((sum, char) => sum + (char.codePointAt(0)! >= 0x1100 ? 2 : 1), 0);

// Reserved for the server: removed from everything that comes from SCM or the model, so no value
// can pass for a page counter or for the start of a row.
const COUNTER = "▶";
const CONTINUED = "↳ ";

/** Lays facts out in rows, breaking at spaces. The first row of each page leaves `reserved` columns for the counter. */
function layout(facts: string[], reserved: number, rowWidth: number): string[] {
  const rows: string[] = [];
  const wide = rowWidth > ROW_WIDTH;
  const separator = wide ? " | " : "  |  ";
  const room = () => rowWidth - ((rows.length - 1) % ROWS === 0 ? reserved : 0);
  const fits = (text: string) => width(rows.at(-1)! + text) <= room();
  for (const [index, fact] of facts.entries()) {
    // Facts share a row to keep the number of pages down. In a narrow window the title stays on its own.
    if (index > (wide ? 0 : 1) && fits(separator + fact)) {
      rows[rows.length - 1] += separator + fact;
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

/** Joins the fields that are "any", except source and destination: "Any: users, service". */
function shorten(changes: string[]): string[] {
  const label = (line: string) => /^(?!Source|Destination)([A-Z][\w ]*): any$/.exec(line)?.[1];
  const any = changes.flatMap((line) => label(line) ?? []);
  if (any.length < 2) return changes;
  const lower = (text: string) => (/^[A-Z][a-z ]/.test(text) ? text[0].toLowerCase() + text.slice(1) : text);
  return [...changes.filter((line) => !label(line)), `Any: ${any.map(lower).join(", ")}`];
}

/**
 * Columns a row may have in this client. Only Claude Code's own terminal can be measured: the
 * server shares it. In an app or editor the text is shown elsewhere.
 */
export function rowWidth(client?: { name: string }, entry = process.env.CLAUDE_CODE_ENTRYPOINT, columns = terminalColumns): number {
  if (client?.name !== "claude-code" || entry !== "cli") return ROW_WIDTH;
  return Math.min(Math.max((columns() ?? 0) - MARGIN, ROW_WIDTH), MAX_ROW_WIDTH);
}

/** Opened once: every new stream on a terminal would leave a file descriptor behind. */
let terminal: (WriteStream & { _refreshSize?: () => void }) | undefined;

function terminalColumns(): number | undefined {
  try {
    if (!terminal) {
      terminal = new WriteStream(openSync("/dev/tty", "r+"));
      terminal.on("error", () => {}); // the terminal is gone; the server ends with its client
      terminal.unref();
    }
    // Node updates `columns` by itself only for stdout. Without a current size use the narrow layout.
    if (!terminal._refreshSize) return undefined;
    terminal._refreshSize();
    return terminal.columns;
  } catch {
    return undefined; // no terminal, or Windows
  }
}

/**
 * What the user approves, cut into pages that are shown in full. Built only from the plan,
 * never from what the model says about it. Warnings and affected firewalls come first.
 */
export function confirmationPages({ title, changes, impact, warnings, tooLarge }: Draft, rowWidth = ROW_WIDTH): string[] {
  const safe = (text: string) => text.replace(/\s*[\r\n\u2028\u2029]+\s*/g, " ⏎ ").replace(/[\p{Cc}\p{Cf}▶↳]/gu, "");
  const facts = [safe(title), ...warnings.map((line) => `⚠️ ${safe(line)}`), ...impact.map(safe), ...shorten(changes).map(safe)];

  const single = layout(facts, 0, rowWidth);
  if (single.length <= ROWS) return [single.join("\n")];

  const rows = layout(facts, width("▶ [12/12, OK = APPLY] "), rowWidth);
  const count = Math.ceil(rows.length / ROWS);
  if (count > MAX_PAGES) throw new Error(`This change is too large to review in a dialog. Nothing was changed. ${tooLarge ?? "Split it into smaller ones."}`);
  return Array.from({ length: count }, (_, index) => {
    const step = index === count - 1 ? "OK = APPLY" : "OK = next";
    return `${COUNTER} [${index + 1}/${count}, ${step}] ${rows.slice(index * ROWS, (index + 1) * ROWS).join("\n")}`;
  });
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

  private pages(draft: Draft): string[] {
    return confirmationPages(draft, rowWidth(this.server.server.getClientVersion()));
  }

  add(draft: Draft) {
    this.pages(draft); // refuse a plan nobody could review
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
      for (const message of this.pages(plan)) {
        const answer = await this.server.server.elicitInput(
          // No fields on purpose: a checkbox next to Accept made people accept without ticking it.
          { message, requestedSchema: { type: "object", properties: {} } },
          { timeout: ANSWER_MS },
        ).catch((error: unknown) => {
          if (!(error instanceof McpError) || error.code !== ErrorCode.RequestTimeout) throw error;
          throw new Error("Nobody answered the approval dialog in time. Nothing was changed. Don't try again unless the user asks for it.");
        });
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
