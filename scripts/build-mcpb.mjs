// Packs build/plugin/ into build/apius-palo-scm.mcpb, which the Claude desktop app installs on a
// double-click, with a form for the settings. Same server, name, version and settings as the plugin.
// Runs in the CI job that has a write token, so it uses nothing from npm.
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const PLUGIN = "build/plugin";
const OUT = "build/mcpb";
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

const plugin = readJson(`${PLUGIN}/.claude-plugin/plugin.json`);
const [server] = Object.values(readJson(`${PLUGIN}/.mcp.json`).mcpServers);
const required = new Set(["tenant_id", "client_id"]);

const manifest = {
  manifest_version: "0.3",
  name: plugin.name,
  display_name: plugin.displayName,
  version: plugin.version,
  description: plugin.description,
  author: plugin.author,
  repository: { type: "git", url: plugin.repository },
  homepage: plugin.homepage,
  documentation: plugin.documentationUrl,
  support: plugin.supportUrl,
  icon: "icon.png",
  license: plugin.license,
  keywords: plugin.keywords,
  privacy_policies: [plugin.privacyPolicyUrl],
  server: {
    type: "node",
    entry_point: "server/index.mjs",
    mcp_config: { command: "node", args: ["${__dirname}/server/index.mjs"], env: server.env },
  },
  tools_generated: true,
  compatibility: { runtimes: { node: ">=22.19.0" } },
  user_config: Object.fromEntries(
    Object.entries(plugin.userConfig).map(([key, { default: empty, ...field }]) => [
      key,
      required.has(key) ? { ...field, required: true } : { ...field, required: false, default: empty },
    ]),
  ),
};

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
writeFileSync(`${OUT}/manifest.json`, JSON.stringify(manifest, null, 2) + "\n");
cpSync(`${PLUGIN}/.claude-plugin/icon.png`, `${OUT}/icon.png`);
for (const item of ["server", "LICENSE", "NOTICE", "README.md"]) cpSync(`${PLUGIN}/${item}`, `${OUT}/${item}`, { recursive: true });

const file = resolve(`build/${plugin.name}.mcpb`);
rmSync(file, { force: true });
execFileSync("zip", ["-qrX", file, "."], { cwd: OUT, stdio: "inherit" });
console.log(`${plugin.name} v${plugin.version} packed in build/${plugin.name}.mcpb`);
