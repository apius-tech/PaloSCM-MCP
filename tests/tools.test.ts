import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import type { Item, Query, ScmClient } from "../src/api/client.js";
import { createServer } from "../src/server.js";
import type { ScmWriter } from "../src/write/writer.js";
import { prune } from "../src/tools/incidents.js";
import { flattenRoutes, mergeInterfaces, registerLiveTools } from "../src/tools/live.js";
import { coversIp } from "../src/tools/search.js";

const DATA: Record<string, Item[]> = {
  "/config/setup/v1/folders": [
    { name: "All", display_name: "Global", type: "container" },
    { name: "HQ-FW", type: "container", parent: "All" },
    { name: "111", display_name: "FW-A", type: "on-prem", parent: "HQ-FW" },
  ],
  "/config/setup/v1/devices": [
    { name: "111", hostname: "FW-A", display_name: "FW", folder: "HQ-FW" },
    { name: "222", hostname: "FW-B", display_name: "FW", folder: "HQ-FW" },
  ],
  "/config/objects/v1/addresses": [
    { name: "net", folder: "HQ-FW", ip_netmask: "10.1.0.0/16" },
    { name: "other", folder: "All", ip_netmask: "10.2.0.0/16" },
  ],
  "/config/objects/v1/address-groups": [
    { name: "inner", folder: "All", static: ["net"] },
    { name: "outer", folder: "All", static: ["inner"] },
  ],
  "/config/security/v1/security-rules": [{ name: "r1", folder: "HQ-FW", source: ["outer"], log_setting: "CDL" }],
};

async function connect(region: string | undefined = "de", instances: unknown = []) {
  const queries: Array<{ path: string; query: Query }> = [];
  const list = async (path: string, query: Query = {}) => {
    queries.push({ path, query });
    return query.position === "post" ? [] : (DATA[path] ?? []);
  };
  const get = async (path: string, query: Query = {}) => {
    if (path === "/subscription/v1/instances") return instances;
    if (!path.includes("zerohit")) return list(path, query);
    queries.push({ path, query });
    const all = [3, 90, 40].map((days, i) => ({ name: `z${i}`, location: "HQ-FW", days_with_zero_hits: days }));
    return { ok: true, result: { status: "success", total: 3, data: all.slice(Number(query.offset), Number(query.offset) + 2) } };
  };
  const searches: unknown[] = [];
  const search = async (_name: string, body: { pagination: { page_number: number } }, options: unknown) => {
    searches.push({ body, options });
    const id = body.pagination.page_number;
    return {
      header: { pagination: { total_count: 2, page_count: 2 } },
      data: [{ incident_id: `i${id}`, title: `Licence ${id}`, code: "INC_LICENCE", severity: "High", product: "NGFW", raised_time: 1000, cleared_time: null,
        related_impacted_objects: { generic_objects: [{ type: "device_id", name: "FW-A" }] } }],
    };
  };
  const server = createServer({ client: { list, get, search } as unknown as ScmClient, region, writer: {} as ScmWriter });
  const client = new Client({ name: "test", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const result = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ text: string }> };
    return { failed: result.isError === true, text: result.content[0].text };
  };
  return { client, call, queries, searches };
}

describe("tools", () => {
  it("are marked read-only unless they plan or make a change", async () => {
    const all = (await (await connect()).client.listTools()).tools;
    const tools = all.filter(({ name }) => !/^(plan_|apply_plan$)/.test(name));
    expect(tools).toHaveLength(27);
    for (const tool of tools) {
      expect(tool.annotations?.readOnlyHint, tool.name).toBe(true);
      expect(tool.description, tool.name).toMatch(/^\[READ-ONLY\]/);
    }
  });

  it("report an unknown or ambiguous location instead of an empty list", async () => {
    const { call } = await connect();
    const unknown = await call("get_objects", { type: "addresses", location: "HQ" });
    expect(unknown).toMatchObject({ failed: true, text: expect.stringContaining("HQ-FW") });
    const ambiguous = await call("get_objects", { type: "addresses", location: "fw" });
    expect(ambiguous).toMatchObject({ failed: true, text: expect.stringContaining("several firewalls") });
  });

  it("query a firewall by serial, once, because the API ignores position there", async () => {
    const { call, queries } = await connect();
    const result = JSON.parse((await call("get_rules", { location: "fw-a" })).text);
    expect(result).toMatchObject({ total: 1, items: [{ order: 1, position: "pre", name: "r1" }] });
    expect(queries.filter((q) => q.path.includes("security-rules")).map((q) => q.query)).toEqual([{ device: "111", position: "pre" }]);
  });

  it("filter, page and drop inherited items", async () => {
    const { call } = await connect();
    const args = { type: "addresses", location: "hq-fw" };
    expect(JSON.parse((await call("get_objects", { ...args, limit: 1 })).text)).toMatchObject({ total: 2, next_offset: 1 });
    expect(JSON.parse((await call("get_objects", { ...args, own_only: true, names_only: true })).text)).toEqual({
      total: 1,
      items: [{ name: "net", folder: "HQ-FW" }],
    });
  });

  it("find an IP inside a subnet and the rule that uses it through nested groups", async () => {
    const { call } = await connect();
    const result = JSON.parse((await call("find_object", { query: "10.1.2.3", location: "HQ-FW" })).text);
    expect(result.objects.map((o: Item) => o.name)).toEqual(["net"]);
    expect(result.rules).toMatchObject([{ rulebase: "security", rule: "r1", via: ["source=outer"] }]);
  });

  it("reject a non-numeric job id", async () => {
    expect((await (await connect()).call("get_job", { job_id: "1/../2" })).failed).toBe(true);
  });
});

describe("incidents and posture", () => {
  it("search incidents in the configured region and only through known filters", async () => {
    const { call, searches } = await connect();
    const result = JSON.parse((await call("list_incidents", { severity: ["High"], raised_last_days: 7 })).text);
    expect(result).toMatchObject({ region: "de", total: 2, next_page: 2, items: [{ incident_id: "i1", raised: "1970-01-01T00:00:01.000Z", affected: ["device_id: FW-A"] }] });
    expect(searches).toMatchObject([
      { options: { headers: { "X-PANW-Region": "de" } }, body: { filter: { rules: [{ property: "status" }, { property: "severity" }, { property: "raised_time" }] } } },
    ]);
    expect((await call("list_incidents", { severity: ["Hgih"] })).failed).toBe(true);
  });

  it("detect the region from the SCM instance, not from another app", async () => {
    const { call, searches } = await connect("", [{ app_id: "dlp", region: "americas" }, { app_id: "strata_cloud_manager", region: "UK" }]);
    expect(JSON.parse((await call("list_incidents")).text)).toMatchObject({ region: "uk", total: 2 });
    expect(searches).toMatchObject([{ options: { headers: { "X-PANW-Region": "uk" } } }]);
  });

  it.each([
    ["no SCM instance", [{ app_id: "dlp", region: "americas" }]],
    ["two regions", [{ app_id: "strata_cloud_manager", region: "uk" }, { app_id: "strata_cloud_manager", region: "de" }]],
    ["no region", [{ app_id: "strata_cloud_manager" }]],
    ["an invalid region", [{ app_id: "strata_cloud_manager", region: "de.example.com/" }]],
    ["an unknown format", { data: [] }],
  ])("explain %s instead of showing nothing", async (_, instances) => {
    const { call, searches } = await connect("", instances);
    expect(await call("list_incidents")).toMatchObject({ failed: true, text: expect.stringContaining("Set SCM_REGION") });
    expect(searches).toEqual([]);
  });

  it("summarize every page", async () => {
    const { call } = await connect();
    expect(JSON.parse((await call("summarize_incidents")).text)).toMatchObject({ total: 2, groups: [{ code: "INC_LICENCE", example: "Licence 1", count: 2 }] });
  });

  it("drop empty fields and translation keys", () => {
    expect(prune({ title: "a", x: "", y: [], z: { q: null }, title_locale_key: "k", raised_time: 0, ok: false })).toEqual({ title: "a", ok: false });
  });

  it("collect all zero-hit pages, longest unused first, and check the folder", async () => {
    const { call, queries } = await connect();
    const result = JSON.parse((await call("get_zero_hit_rules", { location: "fw-a", min_days: 30 })).text);
    expect(result.items.map((rule: Item) => rule.name)).toEqual(["z1", "z2"]);
    expect(queries.at(-1)!.query).toMatchObject({ manager_hostname: "SCM", location: "HQ-FW", offset: 2 });
    expect((await call("get_zero_hit_rules", { location: "nope" })).failed).toBe(true);
  });

  it("accept only a UUID as rule id", async () => {
    expect((await (await connect()).call("get_rule_recommendations", { rule_id: "../x" })).failed).toBe(true);
  });
});

describe("coversIp", () => {
  it.each([
    [{ ip_netmask: "10.0.0.0/8" }, "10.9.9.9", true],
    [{ ip_netmask: "10.0.0.1" }, "10.0.0.2", false],
    [{ ip_range: "10.0.0.1-10.0.0.9" }, "10.0.0.5", true],
    [{ ip_netmask: "2001:db8::/32" }, "2001:db8::1", true],
    [{ ip_netmask: "10.0.0.0/8" }, "2001:db8::1", false],
    [{ ip_netmask: "$lan" }, "10.0.0.1", false],
    [{ fqdn: "a.test" }, "10.0.0.1", false],
  ])("%j covers %s: %s", (address, ip, expected) => expect(coversIp(address, ip)).toBe(expected));
});

describe("live state", () => {
  const route = (prefix: string, extra: Item = {}): Item => ({
    prefix, protocol: "static", selected: true, installed: true, distance: 10, metric: 10, internalFlags: 73, nexthops: [{ interfaceName: "ae1", ip: "192.0.2.1", active: true, flags: "A " }], ...extra,
  }); // prettier-ignore
  const advanced = { R1: { "0.0.0.0/0": [route("0.0.0.0/0")], "10.0.0.0/8": [route("10.0.0.0/8")], "10.1.0.0/16": [route("10.1.0.0/16", { selected: undefined }), route("10.1.0.0/16")] } };
  const job = "00000000-0000-4000-8000-000000000001";

  async function live(answer: (body: Item) => Item) {
    const bodies: Item[] = [];
    let polls = 0;
    const client = {
      search: async (_name: string, body: Item) => (bodies.push(body), (polls = 0), { job_id: job }),
      get: async () => (polls++ ? answer(bodies.at(-1)!) : { state: "pending" }),
    };
    let handler!: (args: Item) => Promise<{ isError?: boolean; content: Array<{ text: string }> }>;
    const server = { registerTool: (_name: string, _config: unknown, callback: typeof handler) => (handler = callback) };
    const locations = { resolve: async (name: string) => ({ query: name === "FW-A" ? { device: "111" } : { folder: name } }) };
    registerLiveTools({ server, client, locations } as never, 0);
    const call = async (args: Item) => {
      const { isError, content } = await handler({ limit: 100, offset: 0, ...args });
      return { failed: isError === true, text: content[0].text };
    };
    return { call, bodies };
  }
  const done = (result: unknown): Item => ({ state: "complete", results: [{ details: { msg: "ok", result } }] });

  it("finds the routes to an address, the one in use first", async () => {
    const { call, bodies } = await live(() => done(advanced));
    const { items } = JSON.parse((await call({ type: "routes", firewall: "FW-A", route_to: "10.1.2.3" })).text);
    expect(items.map((item: Item) => [item.prefix, item.selected])).toEqual([["10.1.0.0/16", true], ["10.1.0.0/16", false], ["10.0.0.0/8", true], ["0.0.0.0/0", true]]);
    expect(items[0].next_hops).toEqual([{ interface: "ae1", ip: "192.0.2.1", active: true }]);
    expect(bodies).toEqual([{ devices: ["111"], advanced: true }]);
  });

  it("falls back to the older routing engine", async () => {
    const { call, bodies } = await live(({ advanced: flag }) => (flag ? { state: "fail", results: [] } : done({ entry: [
      { destination: "0.0.0.0/0", flags: "A S   ", interface: "ae1", metric: 10, nexthop: "192.0.2.1", virtualRouter: "default", age: "" },
      { destination: "10.0.0.0/8", flags: "  S   ", interface: "tunnel.1", metric: 20, nexthop: "0.0.0.0", virtualRouter: "default", age: "" },
    ] })));
    expect(JSON.parse((await call({ type: "routes", firewall: "FW-A", route_to: "10.1.1.1" })).text).items).toEqual([
      { router: "default", prefix: "10.0.0.0/8", protocol: "static", selected: false, flags: "S", metric: 20, next_hops: [{ interface: "tunnel.1" }] },
      { router: "default", prefix: "0.0.0.0/0", protocol: "static", selected: true, flags: "A S", metric: 10, next_hops: [{ interface: "ae1", ip: "192.0.2.1" }] },
    ]);
    expect(bodies).toHaveLength(2);
  });

  it("reports a refusal, an empty answer and a folder as errors, never as an empty list", async () => {
    const refused = await live(() => ({ state: "fail", results: [{ details: { msg: "not connected" } }] }));
    expect((await refused.call({ type: "interfaces", firewall: "FW-A" })).text).toContain("not connected");
    const empty = await live(() => done(undefined));
    for (const type of ["routes", "interfaces"]) expect((await empty.call({ type, firewall: "FW-A" })).failed).toBe(true);
    expect((await empty.call({ type: "routes", firewall: "HQ-FW" })).text).toContain("is a folder");
  });

  it("joins the two halves of an interface and drops empty fields", () => {
    const hw = { entry: [{ name: "e1", state: "up", speed: 1000, duplex: "full", mac: "m", fec: "auto" }] };
    const ifnet = { entry: [{ name: "e1", ip: "10.0.0.1/24", zone: "LAN", fwd: "lr:R1", tag: 0, addr6: "", "dyn-addr": "" }, { name: "e1.5", ip: "N/A", zone: "DMZ", fwd: "lr:R1", tag: 5 }] };
    expect(mergeInterfaces({ result: { hw, ifnet } })).toEqual([
      { name: "e1", state: "up", speed: 1000, duplex: "full", mac: "m", ip: "10.0.0.1/24", zone: "LAN", forwarding: "lr:R1" },
      { name: "e1.5", zone: "DMZ", forwarding: "lr:R1", vlan: 5 },
    ]);
    expect(flattenRoutes({ R1: null, R2: {} })).toEqual([]);
  });
});
