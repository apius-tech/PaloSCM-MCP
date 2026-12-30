// Compares the API paths this server uses with Palo Alto Networks' published OpenAPI specs.
// Needs no SCM account. Run after `npm run build`. Exits with 1 when a path is no longer published.
import * as resources from "../dist/api/resources.js";

const REPO = "PaloAltoNetworks/pan.dev";
const FOLDER = "openapi-specs/scm/config/ngfw/";
const headers = { "User-Agent": "spec-check", ...(process.env.GH_TOKEN && { Authorization: `Bearer ${process.env.GH_TOKEN}` }) };
const get = async (url, withToken = false) => {
  const response = await fetch(url, { headers: withToken ? headers : {}, signal: AbortSignal.timeout(30_000) });
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`);
  return response;
};

const { tree, truncated } = await (await get(`https://api.github.com/repos/${REPO}/git/trees/master?recursive=1`, true)).json();
const files = tree.map(({ path }) => path).filter((path) => path.startsWith(FOLDER) && path.endsWith(".yaml"));
if (truncated || files.length < 5) throw new Error(`Only ${files.length} spec files found; the layout of ${REPO} has probably changed.`);

const published = new Set();
for (const text of await Promise.all(files.map(async (path) => (await get(`https://raw.githubusercontent.com/${REPO}/master/${path}`)).text()))) {
  // The base path, e.g. /config/network/v1, is part of the server URL.
  const bases = [...text.matchAll(/^\s*-?\s*["']?url["']?:\s*["']?https:\/\/[^/\s"']+(\/[^\s"']*)?/gm)].map(([, base]) => (base ?? "").replace(/\/$/, ""));
  for (const [, path] of text.matchAll(/^ {2}["']?(\/[^\s"':{]*[a-z])["']?:\s*$/gm)) for (const base of new Set(bases)) published.add(base + path);
}

const used = Object.values(resources).flatMap((group) => (typeof group === "object" && !Array.isArray(group) ? Object.values(group) : [])).concat(resources.MATCH_LISTS.map(resources.matchListPath));
const missing = used.filter((path) => !published.has(path));
if (used.length < 50) throw new Error("Could not read the resource list");
console.log(`${files.length} spec files, ${published.size} published resources, ${used.length} used here, ${missing.length} missing`);
for (const path of missing) console.log(`::error::${path} is no longer in the published specs`);
process.exit(missing.length ? 1 : 0);
