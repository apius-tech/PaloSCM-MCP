// Packs build/plugin/ into build/apius-palo-scm.mcpb, which the Claude desktop app installs on a
// double-click, with a form for the settings. Same server, name, version and texts as the plugin.
// Two fields are enough here: the secret field also takes a 1Password reference.
// Runs in the CI job that has a write token, so it uses nothing from npm.
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const PLUGIN = "build/plugin";
const OUT = "build/mcpb";
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

const plugin = readJson(`${PLUGIN}/.claude-plugin/plugin.json`);
const FIELDS = { client_id: "SCM_CLIENT_ID", client_secret: "SCM_CLIENT_SECRET" };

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
    mcp_config: {
      command: "node",
      args: ["${__dirname}/server/index.mjs"],
      env: { ...Object.fromEntries(Object.entries(FIELDS).map(([field, name]) => [name, `\${user_config.${field}}`])), SCM_MCP_INSTALL: "extension" },
    },
  },
  tools_generated: true,
  compatibility: { runtimes: { node: ">=22.19.0" } },
  user_config: Object.fromEntries(
    Object.keys(FIELDS).map((key) => {
      const { type, title, description, sensitive } = plugin.userConfig[key];
      return [key, { type, title, description, sensitive, required: true }];
    }),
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
