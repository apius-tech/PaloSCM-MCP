import { describe, expect, it } from "vitest";
import { loadCredentials, loadRegion } from "../src/config.js";

const base = { SCM_TSG_ID: "1", SCM_CLIENT_ID: "id" };

describe("loadCredentials", () => {
  it("uses the secret from the environment", async () => {
    expect(await loadCredentials({ ...base, SCM_CLIENT_SECRET: "s" })).toEqual({ tsgId: "1", clientId: "id", clientSecret: "s" });
  });
  it("names what is missing", async () => {
    await expect(loadCredentials({})).rejects.toThrow("SCM_CLIENT_ID");
    await expect(loadCredentials({ SCM_CLIENT_ID: "id" })).rejects.toThrow("SCM_TSG_ID");
  });
  it("takes the TSG ID from the client ID unless another one is set", async () => {
    const env = { SCM_CLIENT_ID: "mcp@1234567890.iam.panserviceaccount.com", SCM_CLIENT_SECRET: "s" };
    expect(await loadCredentials(env)).toMatchObject({ tsgId: "1234567890" });
    expect(await loadCredentials({ ...env, SCM_TSG_ID: "2" })).toMatchObject({ tsgId: "2" });
  });
  it("treats the placeholder of an empty setting as missing", async () => {
    const empty = "${user_config.secret_op_ref}";
    expect(await loadCredentials({ ...base, SCM_CLIENT_SECRET: "s", SCM_SECRET_OP_REF: empty })).toMatchObject({ clientSecret: "s" });
    await expect(loadCredentials({ ...base, SCM_TSG_ID: empty })).rejects.toThrow("SCM_TSG_ID");
    expect(loadRegion({ SCM_REGION: "${user_config.region}" })).toBeUndefined();
  });
  it("accepts only op:// references", async () => {
    await expect(loadCredentials({ ...base, SCM_SECRET_OP_REF: "--help" })).rejects.toThrow("op://");
  });
});

it("server version matches package.json", async () => {
  const { readFileSync } = await import("node:fs");
  const { VERSION } = await import("../src/server.js");
  expect(VERSION).toBe(JSON.parse(readFileSync("package.json", "utf8")).version);
});

it("has no default region and rejects anything that isn't a region name", () => {
  expect(loadRegion({})).toBeUndefined();
  expect(loadRegion({ SCM_REGION: " DE " })).toBe("de");
  expect(() => loadRegion({ SCM_REGION: "de\r\nX: 1" })).toThrow("SCM_REGION");
});
