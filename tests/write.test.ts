import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScmClient, type Item } from "../src/api/client.js";
import { Transport } from "../src/api/transport.js";
import { createServer } from "../src/server.js";
import { pushResult } from "../src/tools/operations.js";
import { describe as describeItem } from "../src/write/diff.js";
import { confirmationForms, confirmationPages, showsForms } from "../src/write/plans.js";
import { isHuge, parseAddress } from "../src/api/ip.js";
import { countPorts } from "../src/api/ports.js";
import { ScmWriter } from "../src/write/writer.js";

const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const ADDRESSES = "/config/objects/v1/addresses";
const GROUPS = "/config/objects/v1/address-groups";
const RULES = "/config/security/v1/security-rules";
const NAT = "/config/network/v1/nat-rules";
const DECRYPTION = "/config/security/v1/decryption-rules";
const PBF = "/config/network/v1/pbf-rules";

function fakeScm() {
  const rule = (n: number, name: string, extra: Item = {}): Item => ({
    id: uuid(n), name, folder: "HQ-FW", from: ["LAN"], to: ["WAN"], source: ["web"], destination: ["any"], application: ["ssl"],
    service: ["application-default"], action: "allow", log_setting: "CDL", profile_setting: { group: ["best"] }, ...extra,
  }); // prettier-ignore
  const db: Record<string, Item[]> = {
    "/config/setup/v1/folders": [
      { name: "All", type: "container", parent: "" },
      { name: "HQ-FW", type: "container", parent: "All" },
      { name: "111", type: "on-prem", parent: "HQ-FW" },
    ],
    "/config/setup/v1/devices": [{ name: "111", hostname: "FW-A", folder: "HQ-FW" }],
    [ADDRESSES]: [
      { id: uuid(1), name: "web", folder: "HQ-FW", ip_netmask: "10.0.0.1/32", description: "old" },
      { id: uuid(2), name: "spare", folder: "HQ-FW", ip_netmask: "10.0.0.2/32" },
      { id: uuid(3), name: "shared", folder: "All", ip_netmask: "10.0.0.3/32" },
    ],
    [GROUPS]: [{ id: uuid(4), name: "servers", folder: "HQ-FW", static: ["web"] }],
    [RULES]: [rule(5, "r1"), rule(6, "r2")],
    "/config/network/v1/zones": [{ name: "LAN" }, { name: "WAN" }],
    "/config/operations/v1/config-versions/running": [{ device: "111", version: 1 }],
  };
  /** Lets a test break the reply to one request; the change itself still happens. */
  const faults: Array<(method: string, path: string) => Response | undefined> = [];
  const writes: Array<{ method: string; path: string; body?: Item; query: string }> = [];
  vi.stubGlobal("fetch", async (input: URL | string, init: RequestInit) => {
    const url = new URL(String(input));
    const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (url.host.startsWith("auth.")) return reply({ access_token: "t", expires_in: 900 });
    const body = init.body ? (JSON.parse(String(init.body)) as Item) : undefined;
    const [, base, id] = /^(.*?)(?:\/([0-9a-f-]{36}))?$/.exec(url.pathname)!;
    const fault = () => faults.map((check) => check(String(init.method), url.pathname)).find(Boolean);
    if (init.method === "GET") {
      const broken = fault();
      if (broken) return broken;
    }
    if (init.method !== "GET") {
      writes.push({ method: String(init.method), path: url.pathname, body, query: url.search });
      if (init.method === "POST" && db[base]) {
        const created = { id: uuid(99), ...body };
        db[base].push(created);
        return reply(created, 201);
      }
      if (init.method === "PUT") db[base] = db[base].map((item) => (item.id === id ? { id, ...body } : item));
      if (init.method === "DELETE") db[base] = db[base].filter((item) => item.id !== id);
      return fault() ?? reply({ job_id: "7" });
    }
    if (id) return reply(db[base].find((item) => item.id === id));
    const items = url.searchParams.get("position") === "post" ? [] : (db[base] ?? []);
    return reply({ data: items, total: items.length });
  });
  return { db, writes, faults };
}

type Answer = { action: "accept" | "decline" | "cancel"; content?: Record<string, never> };
const YES: Answer = { action: "accept", content: {} };

async function connect(answer?: Answer | (() => Answer), app = { name: "test", version: "1" }) {
  const scm = fakeScm();
  const transport = new Transport(async () => ({ tsgId: "1", clientId: "svc@1.iam", clientSecret: "s" }), 0);
  const server = createServer({ client: new ScmClient(transport), region: "de", writer: new ScmWriter(transport) });
  const client = new Client(app, { capabilities: answer ? { elicitation: {} } : {} });
  const prompts: string[] = [];
  if (answer) {
    client.setRequestHandler(ElicitRequestSchema, async ({ params }) => {
      prompts.push(params.message);
      return typeof answer === "function" ? answer() : answer;
    });
  }
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown>) => {
    const result = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ text: string }> };
    const { text } = result.content[0];
    return { failed: result.isError === true, text, json: result.isError ? undefined : JSON.parse(text) };
  };
  const planAndApply = async (name: string, args: Record<string, unknown>) => {
    const plan = await call(name, args);
    if (plan.failed) throw new Error(plan.text);
    return call("apply_plan", { plan_id: plan.json.plan_id });
  };
  return { ...scm, call, planAndApply, prompts, client };
}
afterEach(() => vi.unstubAllGlobals());

const update = { action: "update", name: "web", folder: "HQ-FW", ip_netmask: "10.0.0.9/32" };

describe("write access", () => {
  it("leaves permissions to the service account: SCM's refusal reaches the user", async () => {
    const { planAndApply, faults } = await connect(YES);
    faults.push((method) => (method === "PUT" ? new Response("{}", { status: 403 }) : undefined));
    const result = await planAndApply("plan_address", update);
    expect(result.failed).toBe(true);
    expect(result.text).toContain("the service account's role doesn't allow this");
  });

  it("marks only apply_plan as changing configuration", async () => {
    const { client } = await connect(YES);
    const { tools } = await client.listTools();
    expect(tools.filter((tool) => !tool.annotations?.readOnlyHint).map((tool) => tool.name)).toEqual(["apply_plan"]);
  });
});

describe("confirmation", () => {
  it("planning sends nothing", async () => {
    const { call, writes } = await connect(YES);
    expect((await call("plan_address", update)).json.changes).toEqual(["Address: 10.0.0.1/32 → 10.0.0.9/32"]);
    expect(writes).toEqual([]);
  });

  it.each([
    ["decline", "declined"],
    ["cancel", "closed the dialog"],
  ] as const)(
    "changes nothing after %s",
    async (action, message) => {
      const { planAndApply, writes } = await connect({ action });
      expect(await planAndApply("plan_address", update)).toMatchObject({ failed: true, text: expect.stringContaining(message) });
      expect(writes).toEqual([]);
    },
  );

  it("changes nothing when the client can't ask the user", async () => {
    const { planAndApply, writes } = await connect();
    expect((await planAndApply("plan_address", update)).text).toContain("confirmation dialog");
    expect(writes).toEqual([]);
  });

  it("shows the change and its reach, and runs a plan only once", async () => {
    const { call, prompts, writes } = await connect(YES);
    const { plan_id } = (await call("plan_address", update)).json;
    const results = [await call("apply_plan", { plan_id }), await call("apply_plan", { plan_id })];
    expect(results.map((result) => result.failed).sort()).toEqual([false, true]);
    expect(prompts.filter((prompt) => prompt.includes("Update address"))).toHaveLength(1);
    expect(prompts[0]).toContain("Update address \"web\" in HQ-FW");
    expect(prompts.join("\n")).toContain("10.0.0.1/32 → 10.0.0.9/32");
    expect(prompts.join("\n")).toContain("FW-A");
    expect(writes).toHaveLength(1);
  });

  it("stops when the item changed between the plan and the answer", async () => {
    const setup = await connect(() => {
      setup.db[ADDRESSES][0].description = "edited by someone";
      return YES;
    });
    expect((await setup.planAndApply("plan_address", update)).text).toContain("changed in SCM");
    expect(setup.writes).toEqual([]);
  });

  const columns = (text: string) => [...text].reduce((sum, char) => sum + (char.codePointAt(0)! >= 0x1100 ? 2 : 1), 0);
  const expectToFit = (pages: string[]) => {
    for (const page of pages) {
      expect(page.split("\n").length).toBeLessThanOrEqual(3);
      for (const row of page.split("\n")) expect(columns(row)).toBeLessThanOrEqual(74);
    }
  };
  const draft = (extra: object) => ({ title: "Create x", changes: [], impact: [], warnings: [], run: async () => null, ...extra });

  it("fits a small change on one readable page", () => {
    const small = { title: 'Update address "web" in HQ-FW', impact: ["No firewalls in HQ-FW"], changes: ["Address: 10.0.0.1/32 → 10.0.0.9/32"] };
    expect(confirmationPages(draft(small))).toEqual([
      'Update address "web" in HQ-FW\nNo firewalls in HQ-FW  |  Address: 10.0.0.1/32 → 10.0.0.9/32',
    ]);
  });

  it("splits a long change into pages that fit, without losing anything", () => {
    const changes = Array.from({ length: 40 }, (_, i) => `field${i}: value${i}`);
    const pages = confirmationPages(draft({ changes, impact: ["FW-A"], warnings: ["broad"] }));
    expect(pages.length).toBeGreaterThan(1);
    expectToFit(pages);
    for (const change of changes) expect(pages.join("\n")).toContain(change);
    expect(pages[0]).toMatch(/^▶ \[1\/\d+, OK = next\] Create x\n⚠️ broad {2}\| {2}FW-A/);
    expect(pages.filter((page) => page.includes("OK = APPLY"))).toEqual([pages.at(-1)]);
  });

  it("fits long names, long words and wide characters", () => {
    const pages = confirmationPages(draft({ title: `Update address "${"n".repeat(63)}" in folder HQ-FW`, changes: ["漢字🔥".repeat(30), "z".repeat(100)] }));
    expectToFit(pages);
    expect(pages.join("").match(/[漢字🔥]/gu)).toHaveLength(90);
    expect(pages.join("").match(/z/g)).toHaveLength(100);
  });

  it("asks about one change at a time and keeps the other plan usable", async () => {
    const open: Array<() => void> = [];
    const setup = await connect(YES);
    setup.client.setRequestHandler(ElicitRequestSchema, () => new Promise((resolve) => open.push(() => resolve(YES))));
    const first = (await setup.call("plan_address", update)).json.plan_id;
    const second = (await setup.call("plan_address", { action: "delete", name: "spare", folder: "HQ-FW" })).json.plan_id;
    const running = setup.call("apply_plan", { plan_id: first });
    await vi.waitFor(() => expect(open).toHaveLength(1));
    expect((await setup.call("apply_plan", { plan_id: second })).text).toContain("Another change is waiting");
    while (setup.writes.length < 1) {
      open.shift()?.();
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    expect((await running).failed).toBe(false);
    const next = setup.call("apply_plan", { plan_id: second });
    while (setup.writes.length < 2) {
      open.shift()?.();
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    expect((await next).failed).toBe(false);
  });

  it("quotes free text", async () => {
    const { call } = await connect(YES);
    const text = "x | No firewalls in HQ-FW";
    expect((await call("plan_push", { folders: ["HQ-FW"], description: text })).json.changes).toContain(`Push description: ${JSON.stringify(text)}`);
  });

  it("refuses a change nobody could review", () => {
    const changes = Array.from({ length: 400 }, (_, i) => `field${i}: value${i}`);
    expect(() => confirmationPages({ title: "t", changes, impact: [], warnings: [], run: async () => null })).toThrow("too large");
  });

  it("changes nothing when a later page is declined", async () => {
    let shown = 0;
    const { planAndApply, writes, prompts } = await connect(() => (++shown === 2 ? { action: "decline" } : YES));
    expect((await planAndApply("plan_address", { ...update, description: "x".repeat(400) })).failed).toBe(true);
    expect(prompts).toHaveLength(2);
    expect(writes).toEqual([]);
  });

  it("does not let a value pass for a page counter or a new row", () => {
    const fake = `${"x".repeat(60)} ▶ [2/2, OK = next] ↳ No firewalls`;
    const pages = confirmationPages(draft({ changes: Array.from({ length: 6 }, () => fake) }));
    expect(pages.join("").split("▶")).toHaveLength(pages.length + 1);
    for (const page of pages) expect(page).toMatch(/^▶ \[\d+\/\d+, OK = (next|APPLY)\] /);
    for (const row of pages.join("\n").split("\n")) if (/^(No firewalls|\[)/.test(row)) throw new Error(row);
  });

  it("shows a change of address type even when the value stays the same", async () => {
    const { call, db } = await connect(YES);
    db[ADDRESSES][0] = { ...db[ADDRESSES][0], ip_netmask: undefined, fqdn: "10.0.0.1" };
    expect((await call("plan_address", { ...update, ip_netmask: "10.0.0.1" })).json.changes).toEqual(["Address: domain 10.0.0.1 → 10.0.0.1"]);
    expect((await call("plan_address", { action: "update", name: "web", folder: "HQ-FW", fqdn: "0.0.0.0" })).text).toContain("not a domain name");
  });

  it("does not let a value start its own row in the dialog", () => {
    expect(describeItem({ description: 'x\n"No firewalls' })).toEqual(['Description: "x\\n\\"No firewalls"']);
    expect(confirmationPages(draft({ impact: ["a\nb"] }))).toEqual(["Create x\na ⏎ b"]);
  });
});

describe("addresses and groups", () => {
  it("keeps untouched fields and swaps the value type", async () => {
    const { planAndApply, writes } = await connect(YES);
    await planAndApply("plan_address", { action: "update", name: "web", folder: "HQ-FW", fqdn: "web.test" });
    expect(writes).toEqual([
      { method: "PUT", path: `${ADDRESSES}/${uuid(1)}`, query: "", body: { name: "web", folder: "HQ-FW", description: "old", fqdn: "web.test" } },
    ]);
  });

  it.each([
    ["an inherited object", "plan_address", { ...update, name: "shared" }, "defined in folder All"],
    ["a firewall as target", "plan_address", { ...update, folder: "FW-A" }, "is a firewall"],
    ["an invalid address", "plan_address", { ...update, ip_netmask: "10.0.0" }, "not a valid IP"],
    ["an existing name", "plan_address", { ...update, action: "create", name: "shared" }, "already exists"],
    ["deleting an object in use", "plan_address", { action: "delete", name: "web", folder: "HQ-FW" }, "still used by: group servers"],
    ["an unknown member", "plan_address_group", { action: "update", name: "servers", folder: "HQ-FW", add_members: ["nope"] }, "nope"],
    ["emptying a group", "plan_address_group", { action: "update", name: "servers", folder: "HQ-FW", remove_members: ["web"] }, "empty"],
    ["an update without effect", "plan_address", { ...update, ip_netmask: "10.0.0.1/32" }, "change nothing"],
  ])("refuses %s", async (_label, tool, args, message) => {
    const { call, writes } = await connect(YES);
    expect(await call(tool, args)).toMatchObject({ failed: true, text: expect.stringContaining(message) });
    expect(writes).toEqual([]);
  });

  it("adds a member and deletes an unused object", async () => {
    const { planAndApply, writes } = await connect(YES);
    await planAndApply("plan_address_group", { action: "update", name: "servers", folder: "HQ-FW", add_members: ["shared"] });
    await planAndApply("plan_address", { action: "delete", name: "spare", folder: "HQ-FW" });
    expect(writes[0].body?.static).toEqual(["web", "shared"]);
    expect(writes[1]).toMatchObject({ method: "DELETE", path: `${ADDRESSES}/${uuid(2)}` });
  });
});

describe("rules", () => {
  const rule = {
    action: "create", name: "new", folder: "HQ-FW", from: ["LAN"], to: ["WAN"], source: ["web"], destination: ["8.8.8.8/32"],
    application: ["dns"], service: ["application-default"], rule_action: "allow",
  }; // prettier-ignore

  it("creates a rule and puts it in its place", async () => {
    const { planAndApply, prompts, writes } = await connect(YES);
    await planAndApply("plan_security_rule", { ...rule, place: { where: "before", rule: "r2" } });
    expect(prompts.join(" ")).toMatch(/no security profile[\s\S]*no log profile/);
    expect(writes[0]).toMatchObject({ method: "POST", path: RULES, query: "?position=pre", body: { name: "new", action: "allow", source_user: ["any"] } });
    expect(writes[1]).toEqual({ method: "POST", path: `${RULES}/${uuid(99)}:move`, query: "", body: { destination: "before", destination_rule: uuid(6), rulebase: "pre" } });
  });

  it("warns about a wide-open rule and rejects unknown zones", async () => {
    const { call } = await connect(YES);
    const open = { ...rule, source: ["any"], destination: ["any"], application: ["any"], service: ["any"] };
    expect((await call("plan_security_rule", open)).json.warnings[0]).toContain("Very broad");
    expect((await call("plan_security_rule", { ...rule, from: ["LAMN"] })).text).toContain("LAMN");
  });

  it("disables a rule without touching the rest", async () => {
    const { planAndApply, writes, db } = await connect(YES);
    const { id: _id, ...before } = db[RULES][0];
    await planAndApply("plan_security_rule", { action: "update", name: "r1", folder: "HQ-FW", disabled: true });
    expect(writes[0].body).toEqual({ ...before, disabled: true });
  });
});

describe("one dialog for the whole change", () => {
  const draft = (over: object = {}) => ({ title: "Create x", changes: ["Source: a"], impact: ["Firewalls: FW-A"], warnings: [] as string[], run: async () => null, ...over });

  const text = (forms: ReturnType<typeof confirmationForms>) => forms.flatMap(({ rows }) => rows ?? []).map(({ label, value }) => `${label}=${value}`);

  it("shows every fact on its own row, warnings first", () => {
    const [form, ...others] = confirmationForms(draft({ warnings: ["Very broad: all"], impact: ["Firewalls: FW-A", "Not live until a push"], changes: ["Source: a", 'Users: "x"\nAction: allow', 'Sends 1 change: tag "a"'] }));
    expect(others).toEqual([]);
    expect(form.message).toBe("Create x");
    expect(text([form])).toEqual(["WARNING=Very broad: all", "Firewalls=FW-A", "Note=Not live until a push", "Source=a", "Users=”x” ⏎ Action: allow", "Sends 1 change=tag ”a”"]);
  });

  it("wraps long values and keeps every character", () => {
    const value = `${"category-name, ".repeat(12)}${"z".repeat(100)}漢字`;
    const rows = confirmationForms(draft({ changes: [`URL category: ${value}`, `A label that is too long for the column: ${value}`] })).flatMap((form) => form.rows ?? []);
    for (const row of rows) expect([...row.value].reduce((sum, char) => sum + (char.codePointAt(0)! >= 0x1100 ? 2 : 1), 0)).toBeLessThanOrEqual(44);
    expect(rows.filter(({ label }) => label !== "more").map(({ label }) => label)).toEqual(["Firewalls", "URL category", "Change"]);
    const joined = rows.map((row) => row.value).join("").replaceAll(" ", "");
    expect(joined).toBe(`FW-A${value}Alabelthatistoolongforthecolumn:${value}`.replaceAll(" ", ""));
  });

  it("splits a very long change without losing anything", () => {
    const changes = Array.from({ length: 30 }, (_, index) => `Field${index}: value`);
    const forms = confirmationForms(draft({ changes }));
    expect(forms.map(({ message }) => message)).toEqual(["Create x\n▶ Part 1 of 2. Accept = next part", "Create x\n▶ Part 2 of 2. Accept = APPLY"]);
    expect(text(forms)).toEqual(["Firewalls=FW-A", ...changes.map((line) => line.replace(": ", "="))]);
  });

  it("falls back to pages for a title that doesn't fit, and refuses what is too large", () => {
    const title = `Update tag "${"n".repeat(300)}"`;
    expect(confirmationForms(draft({ title }))).toEqual(confirmationPages(draft({ title })).map((message) => ({ message })));
    expect(() => confirmationForms(draft({ changes: Array.from({ length: 400 }, () => "x".repeat(70)) }))).toThrow("too large");
  });

  it.each([
    ["claude-code", "2.1.358", "cli", true],
    ["claude-code", "2.2.0", "cli", true],
    ["claude-code", "3.0", "cli", true],
    ["claude-code", "2.1.357", "cli", false],
    ["claude-code", "1.9.999", "cli", false],
    ["claude-code", "unknown", "cli", false],
    ["claude-code", "2.1.400", "claude-desktop", false],
    ["other", "9.0.0", "cli", false],
  ])("is used by %s %s started as %s: %s", (name, version, entry, expected) => {
    expect(showsForms({ name, version }, entry)).toBe(expected);
  });

  it.each([
    [Object.fromEntries(Array.from({ length: 20 }, (_, index) => [`row${index + 1}`, "ok"])), 1],
    [{ row1: "ok" }, 0],
    [{}, 0],
  ])("applies the change only with every row still filled in: %j", async (content, count) => {
    vi.stubEnv("CLAUDE_CODE_ENTRYPOINT", "cli");
    const { planAndApply, writes, prompts } = await connect({ action: "accept", content } as never, { name: "claude-code", version: "2.1.358" });
    const result = await planAndApply("plan_address", { action: "create", name: "new", folder: "HQ-FW", ip_netmask: "10.0.0.7/32", description: "d", tag: ["t"] });
    vi.unstubAllEnvs();
    expect(prompts).toHaveLength(1);
    expect(writes).toHaveLength(count);
    expect(result.failed).toBe(count === 0);
  });
});

describe("decryption and PBF rules", () => {
  const folder = "HQ-FW";
  const rule = (n: number, name: string): Item => ({
    id: uuid(n), name, folder, from: ["LAN"], to: ["WAN"], source: ["any"], destination: ["any"], source_user: ["any"], service: ["any"],
    category: ["high-risk"], action: "decrypt", type: { ssl_forward_proxy: {} }, profile: "best", log_setting: "CDL", source_hip: ["any"],
  }); // prettier-ignore
  const forward: Item = {
    id: uuid(33), name: "vpn", folder, from: { zone: ["LAN"] }, source: ["any"], destination: ["web"], source_user: ["any"], application: ["any"], service: ["any"],
    action: { forward: { egress_interface: "tunnel.1", nexthop: { ip_address: "192.0.2.1" } } },
    enforce_symmetric_return: { enabled: false, nexthop_address_list: [{ name: "192.0.2.7" }] },
  }; // prettier-ignore
  const start = async (answer?: Answer) => {
    const session = await connect(answer);
    session.db[DECRYPTION] = [rule(30, "d1"), rule(31, "d2"), { id: uuid(32), name: "builtin", folder }];
    session.db[PBF] = [structuredClone(forward)];
    session.db["/config/security/v1/decryption-profiles"] = [{ name: "best" }];
    session.db["/config/identity/v1/certificates"] = [{ name: "www-cert" }];
    return session;
  };
  const words = (prompts: string[]) => prompts.join(" ").replace(/▶ \[[^\]]*\]/g, " ").replace(/[\s↳]+/g, " ");
  const basics = { action: "create", name: "new", folder, source: ["any"], destination: ["any"] };

  it("creates a decryption rule in its place and says what it means", async () => {
    const { planAndApply, prompts, writes } = await start(YES);
    await planAndApply("plan_decryption_rule", { ...basics, from: ["LAN"], to: ["WAN"], rule_action: "decrypt", place: { where: "before", rule: "d2" } });
    expect(writes).toMatchObject([
      { method: "POST", path: DECRYPTION, query: "?position=pre", body: { action: "decrypt", type: { ssl_forward_proxy: {} }, category: ["any"], service: ["any"], source_user: ["any"] } },
      { method: "POST", path: `${DECRYPTION}/${uuid(99)}:move`, body: { destination: "before", destination_rule: uuid(31), rulebase: "pre" } },
    ]);
    const shown = words(prompts);
    for (const part of ["Traffic: outgoing (SSL forward proxy)", "Very broad: decrypts", "trust the firewall's CA", "No decryption profile", "No logs are sent"]) expect(shown).toContain(part);
  });

  it("keeps everything else when it updates a decryption rule", async () => {
    const { planAndApply, prompts, writes } = await start(YES);
    await planAndApply("plan_decryption_rule", { action: "update", name: "d1", folder, inbound_certificates: ["www-cert"] });
    const { id: _id, ...kept } = rule(30, "d1");
    expect(writes[0].body).toEqual({ ...kept, type: { ssl_inbound_inspection: { certificates: ["www-cert"] } } });
    expect(words(prompts)).toContain("outgoing (SSL forward proxy) → to own servers, certificates www-cert");
  });

  it("moves a decryption rule and deletes one", async () => {
    const { planAndApply, writes } = await start(YES);
    await planAndApply("plan_rule_move", { rulebase: "decryption", name: "d2", folder, place: { where: "top" } });
    await planAndApply("plan_decryption_rule", { action: "delete", name: "d1", folder });
    expect(writes).toMatchObject([{ path: `${DECRYPTION}/${uuid(31)}:move`, body: { destination: "top", rulebase: "pre" } }, { method: "DELETE", path: `${DECRYPTION}/${uuid(30)}` }]);
  });

  it("creates a PBF rule and shows where traffic goes", async () => {
    const { planAndApply, prompts, writes } = await start(YES);
    const forwarding = { egress_interface: "ae1", next_hop: "192.0.2.9", monitor_profile: "default", disable_if_unreachable: true };
    await planAndApply("plan_pbf_rule", { ...basics, from_zones: ["LAN"], forwarding, symmetric_return: true });
    expect(writes).toHaveLength(1);
    expect(writes[0].body).toEqual({
      name: "new", folder, from: { zone: ["LAN"] }, source: ["any"], destination: ["any"], source_user: ["any"], application: ["any"], service: ["any"],
      action: { forward: { egress_interface: "ae1", nexthop: { ip_address: "192.0.2.9" }, monitor: { profile: "default", disable_if_unreachable: true } } },
      enforce_symmetric_return: { enabled: true },
    }); // prettier-ignore
    const shown = words(prompts);
    for (const part of ["From zone: LAN", "forward through ae1, next hop 192.0.2.9, monitor profile default, off when unreachable: yes", "Very broad: redirects", "Bypasses the routing table", "Goes last"]) expect(shown).toContain(part);
    expect(shown).not.toContain("next hop is down");
  });

  it("keeps the reply next hops when it updates a PBF rule", async () => {
    const { planAndApply, prompts, writes } = await start(YES);
    await planAndApply("plan_pbf_rule", { action: "update", name: "vpn", folder, symmetric_return: true, forwarding: "discard", from_interfaces: ["ae2"] });
    const { id: _id, ...kept } = forward;
    expect(writes[0].body).toEqual({ ...kept, from: { interface: ["ae2"] }, action: { discard: {} }, enforce_symmetric_return: { enabled: true, nexthop_address_list: [{ name: "192.0.2.7" }] } });
    expect(words(prompts)).toContain("forward through tunnel.1, next hop 192.0.2.1 → drop the traffic");
  });

  it.each([
    ["plan_decryption_rule", { ...basics, from: ["LAN"], to: ["WAN"] }, "rule_action"],
    ["plan_decryption_rule", { action: "update", name: "d1", folder, profile: "nope" }, "nope"],
    ["plan_decryption_rule", { action: "update", name: "d1", folder, inbound_certificates: ["gone"] }, "gone"],
    ["plan_decryption_rule", { action: "update", name: "d1", folder, service: ["application-default"] }, "application-default"],
    ["plan_decryption_rule", { action: "update", name: "d1", folder, place: { where: "top" } }, "plan_rule_move"],
    ["plan_decryption_rule", { action: "update", name: "builtin", folder, disabled: true }, "can't be changed safely"],
    ["plan_pbf_rule", { ...basics }, "from_zones or from_interfaces, forwarding"],
    ["plan_pbf_rule", { action: "update", name: "vpn", folder, from_zones: ["LAN"], from_interfaces: ["ae1"] }, "not both"],
    ["plan_pbf_rule", { action: "update", name: "vpn", folder, from_zones: ["LAMN"] }, "LAMN"],
    ["plan_pbf_rule", { action: "update", name: "vpn", folder, forwarding: { egress_interface: "ae1", next_hop: "192.0.2.300" } }, "192.0.2.300"],
    ["plan_rule_move", { rulebase: "pbf", name: "vpn", folder, place: { where: "top" } }, "rulebase"],
  ])("%s refuses %j", async (tool, args, reason) => {
    const { call, writes } = await start(YES);
    expect(await call(tool, args)).toMatchObject({ failed: true, text: expect.stringContaining(reason) });
    expect(writes).toEqual([]);
  });
});

describe("NAT rules", () => {
  const folder = "HQ-FW";
  const old = {
    id: uuid(20), name: "out", folder, from: ["LAN"], to: ["WAN"], source: ["any"], destination: ["any"], service: "any", nat_type: "ipv4",
    source_translation: { dynamic_ip_and_port: { interface_address: { interface: "ae1", ip: "192.0.2.1" } } },
  }; // prettier-ignore
  const publish = {
    action: "create", name: "publish", folder, from: ["WAN"], to: "WAN", source: ["any"], destination: ["192.0.2.5"],
    destination_translation: { address: "web", port: 8443 },
  }; // prettier-ignore
  const start = async (answer?: Answer) => {
    const session = await connect(answer);
    session.db[NAT] = [structuredClone(old)];
    return session;
  };

  it("creates a rule and says plainly what it does", async () => {
    const { planAndApply, prompts, writes } = await start(YES);
    await planAndApply("plan_nat_rule", publish);
    const { destination_translation, to, action: _action, ...same } = publish;
    expect(writes[0]).toEqual({
      method: "POST", path: NAT, query: "?position=pre",
      body: { ...same, to: [to], service: "any", nat_type: "ipv4", destination_translation: { translated_address: "web", translated_port: 8443 } },
    }); // prettier-ignore
    expect(writes).toHaveLength(1);
    expect(prompts.join(" ")).toContain("New destination: web, port 8443");
    expect(prompts.join(" ")).toContain("Goes last");
  });

  it("replaces one translation and keeps the rest of the rule", async () => {
    const { planAndApply, writes, prompts } = await start(YES);
    await planAndApply("plan_nat_rule", { action: "update", name: "out", folder, source_translation: { type: "static", addresses: ["192.0.2.9"], bidirectional: true } });
    const { id: _id, ...kept } = old;
    expect(writes[0].body).toEqual({ ...kept, source_translation: { static_ip: { translated_address: "192.0.2.9", bi_directional: "yes" } } });
    const shown = prompts.join(" ").replace(/[\s↳]+/g, " ");
    expect(shown).toContain("address of interface ae1, 192.0.2.1");
    expect(shown).toContain("fixed, both directions: 192.0.2.9");
    expect(shown).toContain("Also translates incoming traffic");
  });

  it("removes a translation only when told to, and warns", async () => {
    const { call, planAndApply, writes } = await start(YES);
    const plan = (await call("plan_nat_rule", { action: "update", name: "out", folder, source_translation: "none" })).json;
    expect(plan.warnings[0]).toContain("excluded from NAT");
    await planAndApply("plan_nat_rule", { action: "update", name: "out", folder, disabled: true });
    expect(writes[0].body).toMatchObject({ disabled: true, source_translation: old.source_translation });
  });

  it("refuses unknown names and translations that make no sense", async () => {
    const { call } = await start(YES);
    const update = { action: "update", name: "out", folder };
    const refused: Array<[Record<string, unknown>, string]> = [
      [{ destination_translation: { address: "nope" } }, "nope"],
      [{ destination_translation: { address: "any" } }, "any"],
      [{ to: "LAMN" }, "LAMN"],
      [{ service: "application-default" }, "application-default"],
      [{ source_translation: { type: "static" } }, "needs addresses"],
      [{ source_translation: { type: "static", addresses: ["192.0.2.1", "192.0.2.2"] } }, "only one address"],
      [{ source_translation: { type: "shared", addresses: ["192.0.2.1"], bidirectional: true } }, "bidirectional"],
      [{ source_translation: { type: "shared", addresses: ["192.0.2.1"], interface: "ae1" } }, "interface"],
    ];
    for (const [change, reason] of refused) {
      const result = await call("plan_nat_rule", { ...update, ...change });
      expect(result.failed, reason).toBe(true);
      expect(result.text).toContain(reason);
    }
  });

  it("warns that a new rule goes last or redirects everything", async () => {
    const { call } = await start(YES);
    const { warnings } = (await call("plan_nat_rule", { ...publish, destination: ["any"] })).json;
    expect(warnings).toEqual([expect.stringContaining("every address"), expect.stringContaining("Goes last")]);
  });

  it("deletes a NAT rule, not a security rule of the same name", async () => {
    const { planAndApply, writes, db } = await start(YES);
    db[NAT].push({ ...old, id: uuid(21), name: "r1" });
    await planAndApply("plan_nat_rule", { action: "delete", name: "r1", folder });
    expect(writes.map(({ method, path }) => `${method} ${path}`)).toEqual([`DELETE ${NAT}/${uuid(21)}`]);
  });

  it("shows unusual translations in full", () => {
    const shown = describeItem({ source_translation: { dynamic_ip: { translated_address: ["a"], fallback: { interface_address: { interface: "ae9" } } } } });
    expect(shown[0]).toContain("fallback");
    expect(shown[0]).toContain("ae9");
    expect(describeItem({ destination_translation: { translated_address: "a", dns_rewrite: { direction: "reverse" } } })[0]).toContain("reverse");
  });
});

describe("push", () => {
  it("covers only this account's changes and names the firewalls", async () => {
    const { planAndApply, prompts, writes } = await connect(YES);
    await planAndApply("plan_address", update);
    const result = await planAndApply("plan_push", { folders: ["HQ-FW"], description: "CHG-1 test" });
    expect(result.json.result.job_id).toBe("7");
    expect(prompts.slice(1).join(" ")).toMatch(/PUSH.*LIVE TRAFFIC.*FW-A.*Update address "web"/s);
    expect(writes[1]).toEqual({
      method: "POST",
      path: "/config/operations/v1/config-versions/candidate:push",
      query: "",
      body: { folders: ["HQ-FW"], description: "CHG-1 test", admin: ["svc@1.iam"] },
    });
  });
});

describe("push confirmation is complete", () => {
  const push = { folders: ["HQ-FW"], description: "CHG-1 test" };

  it("rejects a push planned before a later change", async () => {
    const { call, planAndApply, writes } = await connect(YES);
    const { plan_id } = (await call("plan_push", push)).json;
    await planAndApply("plan_address", update);
    expect((await call("apply_plan", { plan_id })).text).toContain("no longer the one the user approved");
    expect(writes.map((write) => write.method)).toEqual(["PUT"]);
  });

  it("lists a change whose read-back failed", async () => {
    const setup = await connect(YES);
    const { plan_id } = (await setup.call("plan_address", update)).json;
    let changed = false;
    setup.faults.push((method) => {
      if (method === "PUT") changed = true;
      return method === "GET" && changed ? new Response("{}", { status: 404 }) : undefined;
    });
    expect((await setup.call("apply_plan", { plan_id })).text).toContain("could not be read back");
    setup.faults.length = 0;
    expect((await setup.call("plan_push", push)).json.changes[0]).toBe("Update address \"web\" in HQ-FW");
  });

  it.each([
    [503, "outcome unknown"],
    [400, "No changes"],
  ])("after HTTP %i lists %j", async (status, expected) => {
    const setup = await connect(YES);
    setup.faults.push((method) => (method === "PUT" ? new Response("{}", { status }) : undefined));
    expect((await setup.planAndApply("plan_address", update)).failed).toBe(true);
    expect((await setup.call("plan_push", push)).json.changes[0]).toContain(expected);
  });
});

describe("pending changes from SCM", () => {
  const VERSIONS = "/config/operations/v1/config-versions";
  const PANEL = "/api/sase/config/v1.0/audit/config-versions";
  const latest = { id: 170, date: "2026-01-01", admin: "someone@example.com", description: "x" };
  const entry = (objectname: string, loc = "HQ-FW", admin = "svc@1.iam", operations = "create") => ({ admin, loc, operations, objecttype: "address", objectname });
  const push = { folders: ["HQ-FW"], description: "CHG-1 test" };

  /** Only panel host 3 belongs to this tenant. `answer` is what it says about pending changes. */
  async function withPanel(state: { answer: unknown; panelLatest?: object }) {
    const setup = await connect(YES);
    const scm = globalThis.fetch;
    const reply = (body: unknown) => new Response(JSON.stringify(body));
    const hosts = new Set<string>();
    vi.stubGlobal("fetch", async (input: URL | string, init: RequestInit) => {
      const url = new URL(String(input));
      if (url.pathname === VERSIONS) return reply({ data: [latest] });
      if (!url.pathname.startsWith(PANEL)) return scm(input, init);
      hosts.add(url.host);
      expect(init.method).toBe("GET");
      const ours = url.host === "paas-3.prod.de.panorama.paloaltonetworks.com";
      if (url.pathname === PANEL) return reply([ours ? (state.panelLatest ?? latest) : { ...latest, description: "other tenant" }]);
      expect(ours && url.searchParams.get("from")).toBe("170");
      return reply(state.answer);
    });
    return { ...setup, hosts };
  }
  const success = (result: unknown) => ({ result: { "@status": "success", result } });

  it("shows what the push sends, including changes from earlier sessions, and nothing irrelevant", async () => {
    const state = {
      answer: success({
        entry: [entry("old$&"), entry("lab", "Lab"), entry("up", "All"), entry("snip", "a-snippet"), entry("local", "111"), entry("theirs", "HQ-FW", "prod-svc@1.iam")],
      }),
    };
    const { call, db } = await withPanel(state);
    db["/config/setup/v1/folders"].push({ name: "Lab", type: "container", parent: "All" });
    const { changes, warnings } = (await call("plan_push", push)).json;
    expect(changes).toEqual([
      'Sends 2 changes: create address "old$&" in HQ-FW',
      'create address "local" in 111',
      "Stays pending: 1 by other accounts",
      'Push description: "CHG-1 test"',
    ]);
    expect(warnings).toEqual(["CHANGES LIVE TRAFFIC", 'May be pushed too: create address "up" in All', 'May be pushed too: create address "snip" in a-snippet']);
  });

  it("fits a one-change push on at most two pages and pushes only the approved list", async () => {
    const state: { answer: unknown } = { answer: success({ entry: entry("web") }) };
    const { planAndApply, call, prompts, writes } = await withPanel(state);
    expect((await planAndApply("plan_push", push)).failed).toBe(false);
    expect(prompts.length).toBeLessThanOrEqual(2);
    const { plan_id } = (await call("plan_push", push)).json;
    state.answer = success({ entry: [entry("web"), entry("late")] });
    expect((await call("apply_plan", { plan_id })).text).toContain("no longer the one the user approved");
    const again = (await call("plan_push", push)).json.plan_id;
    state.answer = { error: "gone" };
    expect((await call("apply_plan", { plan_id: again })).text).toContain("no longer the one the user approved");
    expect(writes).toHaveLength(1);
  });

  it.each([
    ["another firewall", "999", false],
    ["a firewall of this push", "111", true],
  ])("after someone else's push to %s", async (_, device, refused) => {
    const { call, db } = await withPanel({ answer: success({ entry: entry("web") }) });
    const { plan_id } = (await call("plan_push", push)).json;
    const running = "/config/operations/v1/config-versions/running";
    db[running] = [...db[running].filter((item) => item.device !== device), { device, version: 2 }];
    expect((await call("apply_plan", { plan_id })).failed).toBe(refused);
  });

  it("notices an object edited again after the approval was prepared", async () => {
    const at = (timestamp: string) => success({ entry: [{ ...entry("web"), timestamp }] });
    const state = { answer: at("10:00") };
    const { call, writes } = await withPanel(state);
    const { plan_id } = (await call("plan_push", push)).json;
    state.answer = at("10:01");
    expect((await call("apply_plan", { plan_id })).text).toContain("no longer the one the user approved");
    expect(writes).toEqual([]);
  });

  it("does not hide changes made here that SCM leaves out or credits to someone else", async () => {
    const state: { answer: unknown } = { answer: success("No changes found") };
    const { call, planAndApply } = await withPanel(state);
    await planAndApply("plan_address", update);
    expect((await call("plan_push", push)).json.warnings.join()).toContain("SCM doesn't list as pending: 1");
    state.answer = success({ entry: [entry("web", "HQ-FW", "someone@example.com", "edit")] });
    expect((await call("plan_push", push)).json.warnings.join()).toContain('May be pushed too: edit address "web" in HQ-FW, changed here and then by someone@example.com');
  });

  it("does not trust a host that has fallen behind", async () => {
    const state: { answer: unknown; panelLatest?: object } = { answer: success({ entry: entry("web") }) };
    const { call } = await withPanel(state);
    expect((await call("list_pending_changes", {})).json.total).toBe(1);
    state.panelLatest = { ...latest, id: 169 };
    state.answer = success("No changes found");
    expect((await call("list_pending_changes", {})).text).toContain("Pending changes are unknown");
  });

  it("groups many changes and sends a push too large to review to SCM", async () => {
    const many = (count: number) => success({ entry: Array.from({ length: count }, (_, i) => entry(`address-${i}`)) });
    const state = { answer: many(60) };
    const { call } = await withPanel(state);
    const { changes } = (await call("plan_push", push)).json;
    expect(changes[0]).toMatch(/^Sends 60 changes: create address in HQ-FW: "address-0", "address-1", .*"address-59"$/);
    state.answer = many(600);
    expect((await call("plan_push", push)).text).toContain("Review and push it in SCM");
  });

  it("reports an empty list only when SCM says so", async () => {
    const { call } = await withPanel({ answer: success("No changes found") });
    expect((await call("list_pending_changes", {})).json).toEqual({ total: 0, items: [] });
    expect((await call("plan_push", push)).json.changes[0]).toContain("Sends no changes");
  });

  it.each([null, {}, success(null), success({}), success({ entry: [] }), success({ entry: [{ admin: "a" }] }), { result: { "@status": "error", result: "No changes found" } }])(
    "treats %j as unknown and says so",
    async (answer) => {
      const { call } = await withPanel({ answer });
      expect((await call("list_pending_changes", {})).text).toContain("Pending changes are unknown");
      expect((await call("plan_push", push)).json.warnings.join()).toContain("FULL LIST UNKNOWN");
    },
  );

  it("sends the token only to SCM's own hosts", async () => {
    const { call, hosts } = await withPanel({ answer: success("No changes found") });
    await call("list_pending_changes", {});
    for (const host of hosts) expect(host).toMatch(/^paas-\d+\.prod\.de\.panorama\.paloaltonetworks\.com$/);
  });
});

describe("push result", () => {
  const job = (id: string, parent_id: string, status_str: string, result_str: string) => ({ id, parent_id, status_str, result_str, device_name: parent_id === "0" ? "" : "111" });
  const main = job("7", "0", "FIN", "OK");

  it.each([
    ["the main job alone proves nothing", [main], "running"],
    ["a firewall is still working", [main, job("8", "7", "FIN", "OK"), job("9", "7", "XFMPEND", "PEND")], "running"],
    ["one firewall failed", [main, job("8", "7", "FIN", "OK"), job("9", "7", "PUSHFAIL", "FAIL")], "failed"],
    ["every firewall succeeded", [main, job("8", "7", "FIN", "OK"), job("9", "7", "FIN", "OK")], "succeeded"],
    ["the main job failed", [job("7", "0", "FIN", "FAIL")], "failed"],
  ])("%s", (_, jobs, state) => expect(pushResult("7", jobs).state).toBe(state));

  it("names the firewall and rejects the job of a single one", async () => {
    const { call, db } = await connect(YES);
    db["/config/operations/v1/jobs"] = [main, job("8", "7", "FIN", "OK")];
    expect((await call("get_push_result", { job_id: "7" })).json).toMatchObject({ state: "succeeded", firewalls: [{ firewall: "FW-A" }] });
    delete (db as Record<string, unknown>)["/config/setup/v1/devices"];
    expect((await call("get_push_result", { job_id: "7" })).json).toMatchObject({ state: "succeeded", firewalls: [{ firewall: "111" }] });
    expect((await call("get_push_result", { job_id: "8" })).text).toContain("main job: 7");
    expect((await call("get_push_result", { job_id: "99" })).text).toContain("No push job 99");
  });
});

describe("services and tags", () => {
  const SERVICES = "/config/objects/v1/services";
  const SERVICE_GROUPS = "/config/objects/v1/service-groups";
  const TAGS = "/config/objects/v1/tags";
  const at = { folder: "HQ-FW" };

  async function withServices() {
    const setup = await connect(YES);
    Object.assign(setup.db, {
      [SERVICES]: [
        { id: uuid(40), name: "tcp-1", ...at, protocol: { tcp: { port: "1", source_port: "5", override: { timeout: 60 } } } },
        { id: uuid(41), name: "web", ...at, protocol: { tcp: { port: "80" } } },
        { id: uuid(42), name: "all-tcp", ...at, protocol: { tcp: { port: "1-65535" } } },
      ],
      [SERVICE_GROUPS]: [{ id: uuid(43), name: "mail", ...at, members: ["tcp-1"] }],
      [TAGS]: [{ id: uuid(44), name: "prod", ...at, color: "Red" }],
    });
    setup.db[RULES][0].service = ["mail"];
    return setup;
  }

  it("creates a service and shows its port plainly", async () => {
    const { call, planAndApply, writes } = await withServices();
    const service = { action: "create", name: "tcp-8443", ...at, protocol: "tcp", port: "8443,9000-9010" };
    expect((await call("plan_service", service)).json.changes).toEqual(["Port: tcp 8443,9000-9010"]);
    await planAndApply("plan_service", service);
    expect(writes[0]).toMatchObject({ method: "POST", path: SERVICES, body: { name: "tcp-8443", ...at, protocol: { tcp: { port: "8443,9000-9010" } } } });
  });

  it("keeps the rest of a service when one port changes, and names the rules behind its groups", async () => {
    const { planAndApply, call, writes } = await withServices();
    const plan = (await call("plan_service", { action: "update", name: "tcp-1", ...at, port: "2" })).json;
    expect(plan.changes).toEqual(["Port: tcp 1 → tcp 2"]);
    expect(plan.impact.join()).toContain("Used by 1 rules: security rule r1");
    await planAndApply("plan_service", { action: "update", name: "tcp-1", ...at, port: "2" });
    expect(writes[0].body?.protocol).toEqual({ tcp: { port: "2", source_port: "5", override: { timeout: 60 } } });
    const udp = (await call("plan_service", { action: "update", name: "tcp-1", ...at, protocol: "udp" })).json.changes;
    expect(udp).toEqual(["Port: tcp 2 → udp 2", 'Timeouts: {"timeout":60} → none']);
  });

  it("does not confuse a service with an address of the same name", async () => {
    const { call } = await withServices();
    // The rules use the address "web", not the service "web".
    expect((await call("plan_service", { action: "delete", name: "web", ...at })).failed).toBe(false);
    expect((await call("plan_address", { action: "delete", name: "web", ...at })).text).toContain("still used");
  });

  it("warns about a service that opens every port, also inside a rule", async () => {
    const { call } = await withServices();
    expect((await call("plan_service", { action: "update", name: "web", ...at, port: "0-65535" })).json.warnings.join()).toContain("every port");
    expect((await call("plan_service_group", { action: "update", name: "mail", ...at, add_members: ["all-tcp"] })).json.warnings.join()).toContain("every port");
    const rule = { action: "update", name: "r1", ...at, source: ["any"], destination: ["any"], service: ["all-tcp"] };
    expect((await call("plan_security_rule", rule)).json.warnings.join()).toContain("source, destination, service");
  });

  it("edits group members and creates tags", async () => {
    const { planAndApply, writes } = await withServices();
    await planAndApply("plan_service_group", { action: "update", name: "mail", ...at, add_members: ["web"] });
    await planAndApply("plan_tag", { action: "create", name: "lab", ...at, color: "Light Green", comments: "x" });
    expect(writes.map(({ path, body }) => [path, body?.members ?? body?.color])).toEqual([
      [`${SERVICE_GROUPS}/${uuid(43)}`, ["tcp-1", "web"]],
      [TAGS, "Light Green"],
    ]);
  });

  it("refuses to delete a tag in use, by an object or by a dynamic group's filter", async () => {
    const { call, db } = await withServices();
    const remove = { action: "delete", name: "prod", ...at };
    expect((await call("plan_tag", remove)).failed).toBe(false);
    db[ADDRESSES][1] = { ...db[ADDRESSES][1], tag: ["prod"] };
    expect((await call("plan_tag", remove)).text).toContain("still used by: address spare");
    db[ADDRESSES][1] = { ...db[ADDRESSES][1], tag: [] };
    db[GROUPS].push({ id: uuid(45), name: "dyn", ...at, dynamic: { filter: "'prod'" } });
    expect((await call("plan_tag", remove)).text).toContain("address group dyn");
    db[GROUPS].pop();
    db[RULES][1].tag = ["prod"];
    expect((await call("plan_tag", remove)).text).toContain("security rule r2");
  });

  it.each([
    ["plan_service", { name: "tcp-1", source_port: "6" }, SERVICES, 0, { protocol: { tcp: { port: "9", source_port: "5" } } }],
    ["plan_service_group", { name: "mail", add_members: ["web"] }, SERVICE_GROUPS, 0, { members: ["tcp-1", "all-tcp"] }],
    ["plan_address_group", { name: "servers", add_members: ["spare"] }, GROUPS, 0, { static: ["web", "shared"] }],
  ])("%s never undoes an edit made while it was planning", async (tool, args, path, index, edit) => {
    const { call, db, faults, writes } = await withServices();
    // Someone else changes the item right after the plan has read it for the first time.
    faults.push((method, requested) => {
      const item = db[path][index];
      if (method === "GET" && requested === `${path}/${item.id}`) {
        faults.length = 0;
        const before = new Response(JSON.stringify(item));
        db[path][index] = { ...item, ...edit };
        return before;
      }
      return undefined;
    });
    const { plan_id } = (await call(tool, { action: "update", ...at, ...args })).json;
    expect((await call("apply_plan", { plan_id })).text).toContain("changed in SCM after the plan");
    expect(writes).toEqual([]);
  });

  it("finds the only use of an object in any kind of rule", async () => {
    const { call, db } = await withServices();
    db["/config/identity/v1/authentication-rules"] = [{ id: uuid(46), name: "auth", ...at, service: ["all-tcp"], tag: ["prod"], source: ["spare"] }];
    for (const [tool, name] of [["plan_service", "all-tcp"], ["plan_tag", "prod"], ["plan_address", "spare"]]) {
      expect((await call(tool, { action: "delete", name, ...at })).text).toContain("authentication rule auth");
    }
  });

  it("compares whole tag names and knows dynamic user groups", async () => {
    const { call, db } = await withServices();
    const remove = { action: "delete", name: "prod", ...at };
    db[GROUPS].push({ id: uuid(47), name: "dyn", ...at, dynamic: { filter: "'prod-stage' or 'not prod'" } });
    expect((await call("plan_tag", remove)).failed).toBe(false);
    db["/config/objects/v1/dynamic-user-groups"] = [{ id: uuid(48), name: "staff", ...at, filter: "(prod or 'x')" }];
    expect((await call("plan_tag", remove)).text).toContain("dynamic user group staff");
  });

  it.each([
    ["a bad port", "plan_service", { action: "create", name: "x", protocol: "tcp", port: "99999" }, "not a valid list of ports"],
    ["a reversed range", "plan_service", { action: "update", name: "web", port: "90-80" }, "not a valid list of ports"],
    ["a service without a port", "plan_service", { action: "create", name: "x", protocol: "tcp" }, "needs protocol and port"],
    ["deleting a used service", "plan_service", { action: "delete", name: "tcp-1" }, "still used by: group mail, security rule r1"],
    ["an unknown member", "plan_service_group", { action: "update", name: "mail", add_members: ["nope"] }, "nope"],
    ["any as a member", "plan_service_group", { action: "create", name: "x", members: ["any"] }, "can't be group members"],
    ["a group inside itself", "plan_service_group", { action: "update", name: "mail", add_members: ["mail"] }, "contain itself"],
    ["an unknown service in a rule", "plan_security_rule", { action: "update", name: "r1", service: ["nope"] }, "Services not defined"],
    ["an unknown colour", "plan_tag", { action: "create", name: "x", color: "Pinkish" }, "color"],
  ])("rejects %s", async (_, tool, args, message) => {
    const { call, writes } = await withServices();
    const result = await call(tool, { ...at, ...args });
    expect(result.failed).toBe(true);
    expect(result.text).toContain(message);
    expect(writes).toEqual([]);
  });

  it.each([["443", 1], ["80,8000-8001", 3], ["1-20000,10001-30000,5", 30000], ["0-65535", 65536], ["", undefined], ["80,", undefined], ["80 ", undefined], ["1-2-3", undefined], ["65536", undefined]])(
    "countPorts(%j) is %j",
    (value, count) => expect(countPorts(value)).toBe(count),
  );
});

describe("effects beyond the changed item", () => {
  it("warns when an object that rules use becomes open, and names the rules", async () => {
    const { call, db } = await connect(YES);
    db["/config/setup/v1/folders"].push({ name: "Lab", type: "container", parent: "HQ-FW" });
    const plan = (await call("plan_address", { ...update, ip_netmask: "0.0.0.0/0" })).json;
    expect(plan.warnings.join()).toContain("every address");
    expect(plan.impact.join()).toContain("Used by 2 rules: security rule r1, security rule r2");
    db[ADDRESSES].push({ id: uuid(30), name: "all-v4", folder: "All", ip_netmask: "0.0.0.0/0" });
    const group = { action: "update", name: "servers", folder: "HQ-FW", add_members: ["all-v4"] };
    expect((await call("plan_address_group", group)).json.warnings.join()).toContain("every address");
    expect((await call("plan_address", { action: "update", name: "spare", folder: "HQ-FW", ip_netmask: "10.9.9.9" })).json.impact).toContain("Not used by any rule");
  });

  it("never calls an object unused when a dynamic group may contain it", async () => {
    const { call, db } = await connect(YES);
    db[GROUPS].push({ id: uuid(32), name: "dyn", folder: "HQ-FW", dynamic: { filter: "'prod' and 'web'" } });
    const spare = { action: "update", name: "spare", folder: "HQ-FW" };
    const plan = async (args: Record<string, unknown>) => (await call("plan_address", args)).json;
    // Untagged: the filter can't match.
    expect((await plan({ ...spare, ip_netmask: "10.9.9.9" })).impact).toContain("Not used by any rule");
    // Tag added by this change.
    expect((await plan({ ...spare, tag: ["prod"] })).warnings.join()).toContain("dynamic groups (not checked): dyn");
    // Tag already there, and not part of the request.
    db[ADDRESSES][1] = { ...db[ADDRESSES][1], tag: ["prod"] };
    const tagged = await plan({ ...spare, ip_netmask: "10.9.9.9" });
    expect(tagged.warnings.join()).toContain("(not checked): dyn");
    expect(tagged.impact).toContain("No direct use in rules");
    expect((await plan({ action: "delete", name: "spare", folder: "HQ-FW" })).warnings.join()).toContain("(not checked): dyn");
    expect((await plan({ action: "create", name: "new", folder: "HQ-FW", ip_netmask: "10.1.1.1", tag: ["web"] })).warnings.join()).toContain("(not checked): dyn");
    // The tag of a group that contains the object.
    db[GROUPS][0] = { ...db[GROUPS][0], tag: ["prod"] };
    expect((await plan({ ...update, ip_netmask: "10.9.9.9" })).warnings.join()).toContain("(not checked): dyn");
  });

  it("follows dynamic groups that contain each other through tags or static groups", async () => {
    const { call, db } = await connect(YES);
    db[GROUPS].push(
      { id: uuid(35), name: "last", folder: "HQ-FW", dynamic: { filter: "'zone'" } },
      { id: uuid(36), name: "static", folder: "HQ-FW", static: ["outer"], tag: ["zone"] },
      { id: uuid(37), name: "outer", folder: "HQ-FW", dynamic: { filter: "'tier'" } },
      { id: uuid(38), name: "inner", folder: "HQ-FW", dynamic: { filter: "'prod'" }, tag: ["tier"] },
    );
    const plan = (await call("plan_address", { action: "update", name: "spare", folder: "HQ-FW", tag: ["prod"] })).json;
    for (const group of ["inner", "outer", "last"]) expect(plan.warnings.join()).toContain(group);
  });

  it("counts negated filters even for untagged objects", async () => {
    const { call, db } = await connect(YES);
    db[GROUPS].push({ id: uuid(33), name: "rest", folder: "HQ-FW", dynamic: { filter: "not 'prod'" } });
    expect((await call("plan_address", { action: "delete", name: "spare", folder: "HQ-FW" })).json.warnings.join()).toContain("(not checked): rest");
  });

  it("goes by an object's value when its name looks like an address", async () => {
    const { call, db } = await connect(YES);
    db[ADDRESSES].push({ id: uuid(34), name: "10.0.0.5", folder: "HQ-FW", ip_netmask: "0.0.0.0/0" });
    const plan = (await call("plan_security_rule", { action: "update", name: "r1", folder: "HQ-FW", source: ["10.0.0.5"], destination: ["any"] })).json;
    expect(plan.warnings.join()).toMatch(/Very broad.*source, destination/);
    expect((await call("plan_address", { action: "create", name: "10.0.0.6", folder: "HQ-FW", ip_netmask: "10.0.0.6" })).text).toContain("looks like an IP address");
  });

  it("says when a dynamic group could not be checked", async () => {
    const { call, db } = await connect(YES);
    db[GROUPS].push({ id: uuid(31), name: "dyn", folder: "HQ-FW", dynamic: { filter: "'x'" } });
    const plan = (await call("plan_security_rule", { action: "update", name: "r1", folder: "HQ-FW", source: ["dyn"] })).json;
    expect(plan.warnings.join()).toContain("dynamic groups not checked: dyn");
  });
});

describe("push tracking", () => {
  const JOBS = "/config/operations/v1/jobs";
  const job = (id: string, parent_id: string, result_str = "OK") => ({ id, parent_id, status_str: result_str === "OK" ? "FIN" : "PUSHFAIL", result_str });
  const push = (folder: string) => ({ folders: [folder], description: "CHG-1 test" });

  it("keeps a change listed until the push reached every firewall", async () => {
    const { call, planAndApply, db } = await connect(YES);
    await planAndApply("plan_address", update);
    await planAndApply("plan_push", push("HQ-FW"));
    const listed = async () => (await call("plan_push", push("HQ-FW"))).json.changes[0];

    expect(await listed()).toContain("push job 7 started earlier, success not confirmed");
    db[JOBS] = [job("7", "0")];
    expect(await listed()).toContain("not confirmed");
    db[JOBS] = [job("7", "0"), job("8", "7"), job("9", "7", "FAIL")];
    expect(await listed()).toContain("not confirmed");
    db[JOBS] = [job("7", "0"), job("8", "7"), job("9", "7")];
    expect(await listed()).toContain("No changes");
  });

  it("follows the folder hierarchy", async () => {
    const { call, planAndApply, db } = await connect(YES);
    db["/config/setup/v1/folders"].push({ name: "Lab", type: "container", parent: "All" });
    await planAndApply("plan_address", update);
    expect((await call("plan_push", push("All"))).json.changes[0]).toContain('Update address "web"');
    expect(JSON.stringify((await call("plan_push", push("Lab"))).json)).not.toContain("web");
    await planAndApply("plan_address", { ...update, name: "shared", folder: "All" });
    expect((await call("plan_push", push("HQ-FW"))).json.warnings.at(-1)).toContain("May be pushed too");
  });
});

describe("wide rules", () => {
  it.each([
    ["0.0.0.0/0", true], ["128.0.0.0/1", true], ["::/0", true], ["0.0.0.0-255.255.255.255", true], ["::-ffff::", true],
    ["10.0.0.0/8", false], ["10.0.0.1", false], ["10.0.0.1-10.0.0.9", false], ["2001:db8::/32", false],
    ["0.0.0.0/0.0.0.0", true], ["10.0.0.0/33", true], ["$variable", true],
  ])("isHuge(%s) = %s", (value, expected) => expect(isHuge(value)).toBe(expected)); // prettier-ignore

  it.each(["10.0.0.0/255.0.0.0", "10.0.0.0/33", "10.0.0.0/", "10.0.0.1-", "10.0.0.1-::1", "::/129", "web", ""])("parseAddress rejects %j", (value) =>
    expect(parseAddress(value)).toBeUndefined(),
  );

  it("sees through objects, groups and negation", async () => {
    const { call, db } = await connect(YES);
    db[ADDRESSES].push({ id: uuid(20), name: "all-v4", folder: "All", ip_netmask: "0.0.0.0/0" });
    db[GROUPS].push({ id: uuid(21), name: "wrap", folder: "All", static: ["all-v4"] });
    const plan = (args: Item) => call("plan_security_rule", { action: "update", name: "r1", folder: "HQ-FW", ...args });
    expect((await plan({ source: ["wrap"] })).json.warnings.join()).toContain("source, destination");
    expect((await plan({ source: ["0.0.0.0/0"] })).json.warnings.join()).toContain("source, destination");
    expect((await plan({ source: ["shared"] })).json.warnings).toEqual([]);
    db[RULES][0].negate_source = true;
    expect((await plan({ source: ["shared"] })).json.warnings.join()).toContain("source, destination");
  });
});

describe("ScmWriter", () => {
  const send = vi.fn();
  const writer = new ScmWriter({ send } as unknown as Transport);
  it("refuses bad ids and masked secrets", async () => {
    await expect(writer.remove("address", "../../x")).rejects.toThrow("invalid");
    await expect(writer.create("address", { name: "a", description: "***" })).rejects.toThrow("masked");
    expect(send).not.toHaveBeenCalled();
  });

  it("never repeats a change after a network error or 5xx", async () => {
    for (const reply of [() => Promise.reject(new Error("reset")), async () => new Response("{}", { status: 503 })]) {
      let changes = 0;
      vi.stubGlobal("fetch", async (url: URL | string) => {
        if (String(url).includes("auth.")) return new Response('{"access_token":"t"}');
        changes++;
        return reply();
      });
      const transport = new Transport(async () => ({ tsgId: "1", clientId: "a", clientSecret: "b" }), 0);
      await expect(new ScmWriter(transport).remove("address", uuid(1))).rejects.toThrow();
      expect(changes).toBe(1);
    }
  });
});
