// Builds plans against the live tenant and declines every confirmation, so nothing is changed.
// Run it with a View Only account. Usage: SCM_… node scripts/smoke-plans.mjs <folder>
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const [folder] = process.argv.slice(2);
if (!folder) throw new Error("Usage: smoke-plans.mjs <folder>");
const client = new Client({ name: "smoke-plans", version: "1" }, { capabilities: { elicitation: {} } });
let prompt = "";
client.setRequestHandler(ElicitRequestSchema, async ({ params }) => {
  // Page through, but never accept the last page: that is the one that makes the change.
  prompt += `${params.message}\n`;
  return /^▶ \[\d+\/\d+, OK = next\] /.test(params.message) ? { action: "accept", content: {} } : { action: "decline" };
});
await client.connect(
  new StdioClientTransport({ command: process.execPath, args: [process.env.SMOKE_SERVER ?? "dist/index.js"], env: process.env }),
);
const call = async (name, args) => {
  const { isError, content } = await client.callTool({ name, arguments: args });
  return { failed: isError === true, text: content[0].text, json: isError ? undefined : JSON.parse(content[0].text) };
};
const own = async (name, args) => (await call(name, { ...args, location: folder, own_only: true, limit: 500 })).json.items;
let failures = 0;
const plan = async (name, args) => {
  const planned = await call(name, { folder, ...args });
  prompt = "";
  const applied = planned.failed ? undefined : await call("apply_plan", { plan_id: planned.json.plan_id });
  const ok = !planned.failed && applied.failed && applied.text.includes("declined the change");
  if (!ok) failures++;
  console.log(`\n${ok ? "ok  " : "FAIL"} ${name} ${args.action ?? ""}\n${planned.failed ? planned.text : prompt}`);
};

const [address] = await own("get_objects", { type: "addresses" });
const group = (await own("get_objects", { type: "address-groups" })).find((item) => item.static);
const rules = (await own("get_rules", { position: "pre" })).filter((rule) => !rule.disabled);
await plan("plan_address", { action: "create", name: "mcp-smoke-test", ip_netmask: "192.0.2.1/32", description: "never created" });
await plan("plan_address", { action: "update", name: address.name, description: "smoke" });
if (group) await plan("plan_address_group", { action: "update", name: group.name, add_members: [address.name === group.static[0] ? "192.0.2.1" : address.name] });
await plan("plan_security_rule", { action: "update", name: rules[0].name, disabled: true });
await plan("plan_security_rule", {
  action: "create", name: "mcp-smoke-rule", from: rules[0].from, to: rules[0].to, source: ["192.0.2.1"], destination: ["any"],
  application: ["any"], service: ["any"], rule_action: "allow", place: { where: "before", rule: rules[1].name },
});
await plan("plan_service", { action: "create", name: "mcp-smoke-service", protocol: "tcp", port: "1-65535" });
await plan("plan_service_group", { action: "create", name: "mcp-smoke-services", members: ["service-http", "service-https"] });
await plan("plan_tag", { action: "create", name: "mcp-smoke-tag", color: "Olive", comments: "never created" });
await plan("plan_rule_move", { name: rules[1].name, place: { where: "after", rule: rules[2].name } });
const [nat] = (await own("get_rules", { rulebase: "nat", position: "pre" })).filter((rule) => rule.from);
if (nat) {
  await plan("plan_nat_rule", {
    action: "create", name: "mcp-smoke-nat", from: nat.from, to: nat.to[0], source: ["any"], destination: ["192.0.2.1"],
    destination_translation: { address: "192.0.2.2", port: 443 },
  });
  await plan("plan_nat_rule", { action: "update", name: nat.name, source_translation: { type: "static", addresses: ["192.0.2.1"], bidirectional: true } });
  await plan("plan_nat_rule", { action: "delete", name: nat.name });
}
const [tls] = (await own("get_rules", { rulebase: "decryption", position: "pre" })).filter((rule) => rule.action);
if (tls) {
  await plan("plan_decryption_rule", { action: "update", name: tls.name, log_fail: !tls.log_fail });
  await plan("plan_decryption_rule", { action: "delete", name: tls.name });
}
await plan("plan_decryption_rule", { action: "create", name: "mcp-smoke-tls", from: rules[0].from, to: rules[0].to, source: ["192.0.2.1"], destination: ["any"], rule_action: "no-decrypt", place: { where: "top" } });
const [pbf] = (await own("get_rules", { rulebase: "pbf", position: "pre" })).filter((rule) => rule.action);
if (pbf) await plan("plan_pbf_rule", { action: "update", name: pbf.name, disabled: !pbf.disabled });
await plan("plan_pbf_rule", { action: "create", name: "mcp-smoke-pbf", from_zones: rules[0].from, source: ["192.0.2.1"], destination: ["any"], forwarding: { egress_interface: "ethernet1/1", next_hop: "192.0.2.254" } });
await plan("plan_push", { folders: [folder], description: "smoke test, never confirmed" });
console.log(`\n${failures} failures`);
await client.close();
process.exit(failures ? 1 : 0);
