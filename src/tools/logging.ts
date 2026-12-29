import type { Item } from "../api/client.js";
import { MATCH_LISTS, matchListPath, OBJECTS } from "../api/resources.js";
import { fetchRules } from "../api/rules.js";
import { location, readTool, type Context } from "./shared.js";

export function registerLoggingTools(context: Context): void {
  const { client, locations } = context;

  readTool(
    context,
    "get_logging",
    "Get Logging Overview",
    "Where logs go for a folder or firewall: log forwarding profiles and their targets, syslog/HTTP servers, log match lists (system, config, GlobalProtect...) and which profile the enabled security rules use. Does not show log collectors set locally on a firewall.",
    { location },
    async ({ location: input }) => {
      const { name, query } = await locations.resolve(input);
      const [profiles, syslog, http, rules, ...lists] = await Promise.all([
        client.list(OBJECTS["log-forwarding-profiles"], query),
        client.list(OBJECTS["syslog-server-profiles"], query),
        client.list(OBJECTS["http-server-profiles"], query),
        fetchRules(client, "security", query),
        ...MATCH_LISTS.map((list) => client.list(matchListPath(list), query)),
      ]);
      const usage: Record<string, number> = {};
      for (const rule of rules) {
        if (rule.disabled) continue;
        const profile = typeof rule.log_setting === "string" ? rule.log_setting : "(no log forwarding profile)";
        usage[profile] = (usage[profile] ?? 0) + 1;
      }
      return {
        location: name,
        enabled_rules_by_log_forwarding_profile: usage,
        log_forwarding_profiles: profiles.map((profile) => ({
          name: profile.name,
          folder: profile.folder,
          targets: ((profile.match_list ?? []) as Item[]).map((match) => ({
            log_type: match.log_type,
            filter: match.filter,
            cloud_or_panorama: match.send_to_panorama ?? false,
            syslog: match.send_syslog,
            http: match.send_http,
          })),
        })),
        syslog_server_profiles: syslog,
        http_server_profiles: http,
        match_lists: Object.fromEntries(MATCH_LISTS.map((list, index) => [list, lists[index]])),
      };
    },
  );

  readTool(
    context,
    "get_sls_forwarding",
    "Get Strata Logging Service Forwarding",
    "Profiles that forward logs from Strata Logging Service to external syslog, HTTPS or e-mail receivers such as a SIEM.",
    {},
    async () => {
      const types = ["syslog", "https", "email"] as const;
      const results = await Promise.all(
        types.map((type) => client.get(`/logging-service/logforwarding/v1/${type}-profiles`, {}, { host: "sase" })),
      );
      return Object.fromEntries(types.map((type, index) => [type, (results[index] as { profiles?: unknown }).profiles ?? results[index]]));
    },
  );
}
