import { afterEach, describe, expect, it, vi } from "vitest";
import { ScmClient } from "../src/api/client.js";
import { Transport } from "../src/api/transport.js";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const token = () => json({ access_token: "t", expires_in: 900 });
const load = async () => ({ tsgId: "1", clientId: "id", clientSecret: "s3cret" });

function setup(...responses: Array<() => Response>) {
  const calls: Array<{ url: string; method: string }> = [];
  vi.stubGlobal("fetch", async (url: URL | string, init: RequestInit) => {
    calls.push({ url: String(url), method: String(init.method) });
    if (String(url).startsWith("https://auth.apps.")) return token();
    return responses.shift()!();
  });
  return { calls, client: new ScmClient(new Transport(load, 0)) };
}
afterEach(() => vi.unstubAllGlobals());

describe("ScmClient", () => {
  it("only ever sends GET to the SCM API and logs in once", async () => {
    const { calls, client } = setup(() => json({}), () => json({}));
    await Promise.all([client.get("/config/a"), client.get("/config/b")]);
    expect(calls.map((call) => call.method)).toEqual(["POST", "GET", "GET"]);
    expect(calls[0].url).toBe("https://auth.apps.paloaltonetworks.com/oauth2/access_token");
  });

  it("sends POST only for the fixed searches", async () => {
    const { calls, client } = setup(() => json({ data: [] }));
    await client.search("incidents", {}, { headers: { "X-PANW-Region": "de" } });
    expect(calls[1]).toEqual({ url: "https://api.strata.paloaltonetworks.com/incidents/v1/search", method: "POST" });
    await expect(client.search("../config/x" as never, {})).rejects.toThrow("Unknown search");
  });

  it.each(["/a/../b", "/a/%2e%2e/b", "/a?b=1", "/a#b", "//evil.test/a", "https://evil.test", "/a:push", "/a\\b", ""])(
    "refuses the path %j without any request",
    async (path) => {
      const { calls, client } = setup();
      await expect(client.get(path)).rejects.toThrow("unsafe API path");
      expect(calls).toEqual([]);
    },
  );

  it("collects every page, even when total only counts the page", async () => {
    const full = Array.from({ length: 1000 }, (_, id) => ({ id }));
    const { calls, client } = setup(() => json({ data: full, total: 1000 }), () => json({ data: [{ id: 1000 }], total: 1 }));
    expect(await client.list("/config/a")).toHaveLength(1001);
    expect(calls[2].url).toContain("offset=1000");
  });

  it("keeps paging when the server caps the page size", async () => {
    const { client } = setup(() => json({ data: [{}, {}], total: 3 }), () => json({ data: [{}], total: 3 }));
    expect(await client.list("/config/a")).toHaveLength(3);
  });

  it("logs in again once after 401 and retries 503", async () => {
    const { calls, client } = setup(() => json({}, 401), () => json({}, 503), () => json({ ok: 1 }));
    expect(await client.get("/config/a")).toEqual({ ok: 1 });
    expect(calls.filter((call) => call.method === "POST")).toHaveLength(2);
  });

  it("explains 403 and never puts the secret in errors", async () => {
    const { client } = setup(() => json({ error: { message: "Access denied." } }, 403));
    const error = await client.get("/config/a").catch((e: Error) => e.message);
    expect(error).toMatch(/403.*role.*Access denied/);
    expect(error).not.toContain("s3cret");
  });

  it("masks secrets at any depth", async () => {
    const { client } = setup(() =>
      json({ data: [{ name: "gw", authentication: { pre_shared_key: { key: "abc" } }, bind_password: "x", server: [{ secret: "y", port: 1 }] }] }),
    );
    expect(await client.get("/config/a")).toEqual({
      data: [{ name: "gw", authentication: { pre_shared_key: { key: "***" } }, bind_password: "***", server: [{ secret: "***", port: 1 }] }],
    });
  });

  it("masks lists and objects below a secret name, and secret headers", async () => {
    const { client } = setup(() =>
      json({ passwords: ["a", "b"], api_key: "c", credentials: { user: "u", pin: 1 }, headers: [{ name: "X-Api-Key", value: "d" }, { name: "Accept", value: "e" }] }),
    );
    expect(await client.get("/config/a")).toEqual({
      passwords: ["***", "***"], api_key: "***", credentials: { user: "***", pin: "***" }, headers: [{ name: "X-Api-Key", value: "***" }, { name: "Accept", value: "e" }],
    }); // prettier-ignore
  });

  it("can log in after the secret store was locked", async () => {
    vi.stubGlobal("fetch", async (url: URL | string) => (String(url).includes("auth.apps") ? token() : json({ ok: 1 })));
    const loader = vi.fn().mockRejectedValueOnce(new Error("locked")).mockImplementation(load);
    const client = new ScmClient(new Transport(loader, 0));
    await expect(client.get("/config/a")).rejects.toThrow("locked");
    expect(await client.get("/config/a")).toEqual({ ok: 1 });
  });
});
