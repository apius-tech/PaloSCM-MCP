import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScmClient } from "../src/api/client.js";
import { Transport } from "../src/api/transport.js";
import { loadCredentials } from "../src/config.js";
import { createServer } from "../src/server.js";
import { whereToConfigure } from "../src/tools/start.js";
import { ScmWriter } from "../src/write/writer.js";

const ENV = { SCM_CLIENT_ID: "mcp@1234567890.iam.panserviceaccount.com", SCM_CLIENT_SECRET: "s3cret" };
const FIREWALLS = [{ name: "001", hostname: "FW-A", is_connected: false }, { name: "002", hostname: "FW-B", is_connected: true }];

interface Setup {
  env?: Record<string, string>;
  login?: number;
  roles?: string[];
  firewalls?: object[];
  logs?: number;
  dialogs?: boolean;
  install?: string;
}
async function start({ env = ENV, login = 200, roles = ["view_only_admin"], firewalls = FIREWALLS, logs = 200, dialogs = true, install = "plugin" }: Setup = {}) {
  vi.stubEnv("SCM_MCP_INSTALL", install);
  const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
  vi.stubGlobal("fetch", async (input: URL | string) => {
    const url = new URL(String(input));
    const access = { "prn:1234567890::::": [...roles, "base"] };
    if (url.host.startsWith("auth.")) return reply({ access_token: `h.${Buffer.from(JSON.stringify({ access })).toString("base64url")}.s` }, login);
    if (url.pathname.endsWith("/devices")) return reply({ data: firewalls, total: firewalls.length });
    if (url.host.startsWith("pa-")) return reply({ header: { fieldList: [] }, data: [] }, logs);
    return reply([{ app_id: "strata_cloud_manager", region: "de" }, { app_id: "logging_service", region: "uk" }]);
  });
  const transport = new Transport(() => loadCredentials(env), 0);
  const server = createServer({ client: new ScmClient(transport), writer: new ScmWriter(transport) });
  const client = new Client({ name: "test", version: "1" }, { capabilities: dialogs ? { elicitation: {} } : {} });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const result = (await client.callTool({ name: "get_started", arguments: {} })) as { isError?: boolean; content: Array<{ text: string }> };
  expect(result.isError).toBeFalsy();
  return { client, answer: JSON.parse(result.content[0].text) };
}
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("get_started", () => {
  it("explains from the beginning when nothing is set up", async () => {
    const { answer } = await start({ env: {} });
    expect(answer).toMatchObject({ ready: false, problem: expect.stringContaining("client ID") });
    expect(answer.problem).not.toContain("get_started");
    expect(answer.steps[0]).toContain("Identity & Access Management");
    expect(answer.steps.at(-1)).toContain("/plugin");
  });

  it("shows only where to correct a failed login, without the secret", async () => {
    const { answer } = await start({ login: 401, install: "extension" });
    expect(answer).toMatchObject({ ready: false, problem: expect.stringContaining("doesn't accept") });
    expect(answer.steps).toHaveLength(2);
    expect(answer.steps[1]).toContain("Settings > Extensions");
    expect(JSON.stringify(answer)).not.toContain("s3cret");
  });

  it("names the tenant when the account doesn't belong to it", async () => {
    expect((await start({ login: 500 })).answer.problem).toContain("tenant 1234567890");
  });

  it("describes a read-only account and suggests requests with a connected firewall", async () => {
    const { answer } = await start();
    expect(answer).toMatchObject({ ready: true, account: { roles: ["view_only_admin"], access: "read only" }, region: "de", firewalls: { total: 2, connected: 1 }, logs: "available" });
    expect(answer.changes).toContain("can only read");
    expect(answer.try_asking.join()).toContain("FW-B");
  });

  it.each([
    [{ roles: ["superuser"] }, "Possible"],
    [{ roles: ["view_only_admin", "network_admin"] }, "Possible"],
    [{ roles: [] }, "Possible"],
    [{ roles: ["superuser"], dialogs: false }, "can't show the approval dialog"],
  ])("tells whether changes are possible: %j", async (setup, text) => {
    expect((await start(setup)).answer.changes).toContain(text);
  });

  it("is not ready without firewalls, but survives missing logs", async () => {
    expect((await start({ firewalls: [] })).answer).toMatchObject({ ready: false, firewalls: expect.stringContaining("None"), try_asking: [] });
    expect((await start({ logs: 403 })).answer).toMatchObject({ ready: true, logs: expect.stringContaining("not available") });
  });

  it("is announced to the model and offered as a prompt", async () => {
    const { client } = await start();
    expect(client.getInstructions()).toContain("get_started");
    expect((await client.listPrompts()).prompts).toMatchObject([{ name: "get-started" }]);
  });

  it("lists every place when it is unknown how the server was installed", () => {
    expect(whereToConfigure("${x}")).toHaveLength(3);
    expect(whereToConfigure(undefined)).toHaveLength(3);
  });
});
