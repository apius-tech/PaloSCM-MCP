import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScmClient } from "../src/api/client.js";
import { Transport } from "../src/api/transport.js";
import { createServer } from "../src/server.js";
import { ScmWriter } from "../src/write/writer.js";

type Body = { properties: Array<{ property: string; alias: string }>; filter: { rules: Array<Record<string, unknown>> }; pagination: unknown };

async function connect({ rows = [{}], forget = "", region = "de" }: { rows?: object[]; forget?: string; region?: string } = {}) {
  const requests: Array<{ url: string; tenant?: string; body: Body }> = [];
  const reply = (body: unknown) => new Response(JSON.stringify(body));
  vi.stubGlobal("fetch", async (input: URL | string, init: RequestInit) => {
    const url = new URL(String(input));
    if (url.host.startsWith("auth.")) return reply({ access_token: "t", expires_in: 900 });
    if (url.pathname === "/config/setup/v1/folders") return reply({ data: [{ name: "All" }, { name: "HQ", parent: "All" }, { name: "Empty", parent: "All" }], total: 3 });
    if (url.pathname === "/config/setup/v1/devices") return reply({ data: [{ name: "001", hostname: "FW-A", folder: "HQ" }, { name: "002", hostname: "FW-B", folder: "HQ" }], total: 2 });
    const body = JSON.parse(String(init.body)) as Body;
    requests.push({ url: String(url), tenant: (init.headers as Record<string, string>)["Prisma-Tenant"], body });
    return reply({ header: { fieldList: body.properties.filter(({ alias }) => alias !== forget).map(({ alias }) => ({ alias })) }, data: rows });
  });
  const transport = new Transport(async () => ({ tsgId: "7", clientId: "a", clientSecret: "b" }), 0);
  const server = createServer({ client: new ScmClient(transport), region, writer: new ScmWriter(transport) });
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const logs = async (args: Record<string, unknown>) => {
    const result = (await client.callTool({ name: "get_logs", arguments: args })) as { isError?: boolean; content: Array<{ text: string }> };
    return { failed: result.isError === true, text: result.content[0].text };
  };
  return { logs, requests };
}
afterEach(() => vi.unstubAllGlobals());

const FROM = "2026-01-01T00:00:00Z";
const TO = "2026-01-01T01:00:00Z";

describe("get_logs", () => {
  it("asks the log API of the tenant's region and returns readable rows", async () => {
    const { logs, requests } = await connect({ rows: [{ time: 1767225600000000, firewall: "FW-A", source_ip: "10.0.0.1", app: null, bq_ingestion_time: 1 }] });
    const result = JSON.parse((await logs({ type: "traffic", from: FROM, to: TO, limit: 1 })).text);
    expect(result).toEqual({
      from: "2026-01-01T00:00:00.000Z",
      to: "2026-01-01T01:00:00.000Z",
      returned: 1,
      next_page: 2,
      items: [{ time: "2026-01-01T00:00:00.000Z", firewall: "FW-A", source_ip: "10.0.0.1" }],
    });
    expect(requests).toMatchObject([{ url: "https://pa-de01.api.prismaaccess.com/api/sase/v3.0/resource/query/logviewer/firewall_traffic", tenant: "7" }]);
    expect(requests[0].body.filter.rules).toEqual([{ property: "event_time", operator: "between", values: [1767225600000000, 1767229200000000] }]);
  });

  it("knows regions that the log API names differently", async () => {
    const { logs, requests } = await connect({ region: "americas" });
    await logs({ type: "system" });
    expect(requests[0].url).toBe("https://pa-us01.api.prismaaccess.com/api/sase/v3.0/resource/query/logviewer/log_system");
  });

  it("turns filters into rules", async () => {
    const { logs, requests } = await connect();
    await logs({ type: "threat", ip: "10.0.0.0/8", source_ip: "10.0.0.1", action: ["drop"], severity: ["High"], user: "jan", search: "log4j", location: "HQ" });
    expect(requests[0].body.filter.rules.slice(1)).toEqual([
      {
        property: "composite",
        operator: "or",
        values: [
          { property: "source_ip.value", operator: "ip_match_cidr", values: ["10.0.0.0/8"] },
          { property: "dest_ip.value", operator: "ip_match_cidr", values: ["10.0.0.0/8"] },
        ],
      },
      { property: "source_ip.value", operator: "equals", values: ["10.0.0.1"] },
      { property: "action.value", operator: "in", values: ["drop"] },
      { property: "vendor_severity.value", operator: "in", values: ["High"] },
      { property: "source_user", operator: "like_ignore_case", values: ["%jan%"] },
      { property: "threat_name", operator: "like_ignore_case", values: ["%log4j%"] },
      { property: "log_source_id", operator: "in", values: ["001", "002"] },
    ]);
  });

  it.each(["source_ip", "serial"])("fails when SCM no longer knows the filtered column %s, because it would ignore the filter", async (forget) => {
    const { logs } = await connect({ forget });
    expect(await logs({ type: "traffic", source_ip: "10.0.0.1", location: "FW-A" })).toMatchObject({ failed: true, text: expect.stringContaining(forget) });
  });

  it.each([
    [{ type: "system", app: "dns" }, "can't be filtered by app"],
    [{ type: "system", ip: "10.0.0.1" }, "can't be filtered by ip"],
    [{ type: "userid", ip: "10.0.0.1" }, "can't be filtered by ip"],
    [{ type: "traffic", search: "x" }, "can't be filtered by search"],
    [{ type: "traffic", user: "a' OR 1=1" }, "quotes"],
    [{ type: "traffic", action: ["a\\"] }, "quotes"],
    [{ type: "traffic", source_ip: "10.0.0.1-10.0.0.9" }, "IP address"],
    [{ type: "traffic", location: "Nowhere" }, "Unknown folder"],
    [{ type: "traffic", location: "Empty" }, "no firewalls"],
    [{ type: "traffic", from: TO, to: FROM }, "from must be before to"],
    [{ type: "traffic", from: "2025-01-01T00:00:00Z", to: TO }, "At most 30 days"],
  ])("refuses %j without asking", async (args, message) => {
    const { logs, requests } = await connect();
    expect(await logs(args)).toMatchObject({ failed: true, text: expect.stringContaining(message) });
    expect(requests).toEqual([]);
  });
});
