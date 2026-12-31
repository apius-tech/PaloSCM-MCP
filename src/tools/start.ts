import type { Item } from "../api/client.js";
import { ConfigError } from "../config.js";
import { readTool, type Context } from "./shared.js";

export const INSTRUCTIONS =
  "Reads and changes Palo Alto Networks firewalls managed by Strata Cloud Manager (SCM). " +
  "When someone uses this server for the first time, asks what it can do, or any tool reports missing settings or a failed login, call get_started and guide them through its answer in their language, one step at a time. " +
  "Never ask for the client secret in the conversation: it belongs only in the settings form.";

const CREATE_ACCOUNT = [
  "Open https://stratacloudmanager.paloaltonetworks.com/settings/iam/access (System Settings > Identity & Access Management) and select your tenant. This takes an administrator who may manage identities.",
  "Press Add Identity, choose the identity type Service Account and give it a name, e.g. claude-mcp.",
  "Copy the Client ID and Client Secret right away: SCM shows the secret only once.",
  "Assign a role for All Apps & Services. To start safely choose View Only Administrator: then nothing can be changed.",
];
const EXTENSION = "Desktop extension: in the Claude app open Settings > Extensions, select Palo SCM MCP by Apius and configure it. Enter both values, save, and start a new conversation.";
const PLUGIN = "Claude Code plugin: type /plugin, select Palo SCM MCP by Apius and configure it. Enter both values, then type /reload-plugins.";
const OTHER = "Other clients: set SCM_CLIENT_ID and SCM_CLIENT_SECRET in the server's configuration and restart it.";

/** Where the settings are. The plugin and the extension say how they were installed; the client's name wouldn't tell. */
export function whereToConfigure(install = process.env.SCM_MCP_INSTALL): string[] {
  if (install === "plugin") return [PLUGIN];
  if (install === "extension") return [EXTENSION];
  return [EXTENSION, PLUGIN, OTHER];
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

export function registerStartTools(context: Context): void {
  const { server, client, region } = context;

  readTool(
    context,
    "get_started",
    "Get Started",
    "Checks the setup (settings, login, role, region, firewalls, logs, approval dialogs) and says what to do next, with example requests. Use it on first use, when someone asks what this server can do, and when another tool reports missing settings or a failed login.",
    {},
    async () => {
      const configure = whereToConfigure();
      let roles: string[];
      try {
        roles = await client.roles();
      } catch (error) {
        const missing = error instanceof ConfigError && error.missing;
        return {
          ready: false,
          problem: message(error).replace(/ Call get_started .*$/, ""),
          steps: missing ? [...CREATE_ACCOUNT, ...configure] : ["Fix the problem above. The settings are here:", ...configure],
          keep_secret: "Don't paste the client secret into this conversation.",
          then: "Call get_started again.",
        };
      }

      const [detected, devices] = await Promise.allSettled([region.get(), client.list("/config/setup/v1/devices")]);
      const logs = await region
        .get("logging_service")
        .then((name) => client.canReadLogs(name))
        .then(() => "available", (error) => `not available: ${message(error)}`);
      const firewalls: Item[] = devices.status === "fulfilled" ? devices.value : [];
      const example = String((firewalls.find(({ is_connected }) => is_connected) ?? firewalls[0])?.hostname ?? "");
      const readOnly = roles.length > 0 && roles.every((role) => role === "view_only_admin");
      const dialogs = Boolean(server.server.getClientCapabilities()?.elicitation);

      return {
        ready: devices.status === "fulfilled" && firewalls.length > 0,
        account: { roles, access: readOnly ? "read only" : "may be able to change the configuration, depending on its roles" },
        region: detected.status === "fulfilled" ? detected.value : message(detected.reason),
        firewalls:
          devices.status === "rejected"
            ? message(devices.reason)
            : firewalls.length
              ? { total: firewalls.length, connected: firewalls.filter(({ is_connected }) => is_connected === true).length }
              : "None. Either no firewall is managed by SCM in this tenant, or the account belongs to another tenant or has no role here.",
        logs,
        changes: readOnly
          ? "Off: the account can only read. To make changes later, give it a role that allows them."
          : dialogs
            ? "Possible. Every change is first shown in a dialog, and nothing happens until the user confirms it. A push to the firewalls is a separate step."
            : "Off: this app can't show the approval dialog, so changes are refused. Reading works.",
        try_asking: firewalls.length
          ? [
              "What are the most important open incidents?",
              `Which rules on ${example} let traffic in from the internet?`,
              `What did ${example} block in the last hour, and by which rule?`,
              "Which rules have had no hits for 90 days?",
              "Where is 10.1.2.3 used?",
              ...(!readOnly && dialogs ? ["Plan a new address object for our web server"] : []),
            ]
          : [],
      };
    },
  );

  server.registerPrompt("get-started", { title: "Get started with Palo SCM", description: "Checks the setup and shows what you can ask" }, () => ({
    messages: [{ role: "user", content: { type: "text", text: "Help me get started with Palo SCM: call get_started and guide me through the result step by step, in my language." } }],
  }));
}
