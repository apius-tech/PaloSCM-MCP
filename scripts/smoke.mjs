// Calls every tool, and every resource type, against the live tenant (read-only).
// Usage: SCM_TSG_ID=… SCM_CLIENT_ID=… SCM_SECRET_OP_REF=… node scripts/smoke.mjs <folder> <firewall> <query>
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [folder, firewall, query] = process.argv.slice(2);
if (!query) throw new Error("Usage: smoke.mjs <folder> <firewall> <query>");
const server = process.env.SMOKE_SERVER ?? "dist/index.js";
const client = new Client({ name: "smoke", version: "1" });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [server], env: process.env }));
// The write tools have their own script, smoke-plans.mjs.
const tools = (await client.listTools()).tools.filter(({ name }) => !/^(plan_|apply_plan$)/.test(name));

const cases = [];
for (const tool of tools) {
  const props = tool.inputSchema.properties ?? {};
  const kind = props.type ? "type" : props.rulebase ? "rulebase" : undefined;
  const base = { ...(props.location && { location: folder }), ...(props.firewall && { firewall }), ...(props.query && { query }) };
  if (["get_job", "get_push_result", "get_incident", "get_rule_recommendations"].includes(tool.name)) continue; // need an id, see below
  for (const value of kind ? props[kind].enum : [undefined]) cases.push([tool.name, { ...base, ...(value && { [kind]: value }) }]);
}
cases.push(["get_rules", { location: firewall, limit: 2 }]);

const call = async (name, args) => {
  const started = Date.now();
  const result = await client.callTool({ name, arguments: args });
  return { name, args, text: result.content[0].text, failed: result.isError === true, ms: Date.now() - started };
};
let failures = 0;
const report = (r) => {
  // PAN-OS encrypted secrets start with "-AQ==".
  if (!r.failed && r.text.includes("-AQ==")) { r.failed = true; r.text = "unmasked secret in output"; }
  // A View Only account may not ask firewalls for their live state.
  if (r.name === "get_live_state" && r.failed && r.text.includes("HTTP 403")) return console.log(`skip ${r.name}: not allowed for this account`);
  if (r.failed) failures++;
  const total = /"total":(\d+)/.exec(r.text)?.[1];
  console.log(`${r.failed ? "FAIL" : "ok  "} ${r.name} ${r.args.type ?? r.args.rulebase ?? ""} total=${total ?? "-"} ${r.text.length}B ${r.ms}ms${r.failed ? ` ${r.text.slice(0, 200)}` : ""}`);
};
const queue = [...cases];
await Promise.all(Array.from({ length: 6 }, async () => { while (queue.length) report(await call(...queue.shift())); }));
const jobs = JSON.parse((await call("list_jobs", { limit: 50 })).text);
const push = jobs.data.find((job) => job.type_str === "CommitAndPush");
if (push) report(await call("get_push_result", { job_id: String(push.id) }));
else console.log("skip get_push_result: no push among the latest 50 jobs");
report(await call("get_job", { job_id: String(jobs.data[0].id) }));
const incidents = JSON.parse((await call("list_incidents", { status: "any" })).text);
if (!incidents.total) { failures++; console.log("FAIL no incidents at all: wrong SCM_REGION?"); }
else report(await call("get_incident", { incident_id: incidents.items[0].incident_id }));
const summary = JSON.parse((await call("summarize_incidents", {})).text);
const [group] = summary.groups;
const drilled = JSON.parse((await call("list_incidents", { code: group.code, severity: [group.severity], product: [group.product] })).text);
if (drilled.total !== group.count) { failures++; console.log(`FAIL code filter: ${drilled.total} incidents, summary says ${group.count}`); }
const broad = JSON.parse((await call("list_optimizable_rules", { limit: 1 })).text);
if (broad.items.length) report(await call("get_rule_recommendations", { rule_id: broad.items[0].id }));
const [log] = JSON.parse((await call("get_logs", { type: "traffic", limit: 1 })).text).items ?? [];
if (!log) { failures++; console.log("FAIL no traffic logs in the last hour"); }
else {
  const filtered = await call("get_logs", { type: "traffic", location: log.firewall, source_ip: log.source_ip, limit: 20 });
  report(filtered);
  const items = filtered.failed ? [] : JSON.parse(filtered.text).items;
  if (!items.length || items.some((item) => item.firewall !== log.firewall || item.source_ip !== log.source_ip)) { failures++; console.log("FAIL the log filter returned other logs"); }
}
const typo = await call("get_objects", { type: "addresses", location: "no-such-folder" });
if (!typo.failed) { failures++; console.log("FAIL an unknown folder must be an error"); }
console.log(`${tools.length} tools, ${cases.length + 10} calls, ${failures} failures`);
await client.close();
process.exit(failures ? 1 : 0);
