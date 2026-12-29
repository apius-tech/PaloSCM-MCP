import { z } from "zod";
import type { Item } from "../api/client.js";
import { fetchRules } from "../api/rules.js";
import { DEVICE_SETTINGS, IDENTITY, NETWORK, OBJECTS, RULEBASES, SECURITY_PROFILES } from "../api/resources.js";
import { location, page, paging, readTool, type Context } from "./shared.js";

export function registerConfigTools(context: Context): void {
  const { client, locations } = context;

  const resourceTool = (name: string, title: string, description: string, resources: Record<string, string>, paged = true) =>
    readTool(
      context,
      name,
      title,
      `${description} Reads the candidate configuration, which can contain changes not pushed yet.`,
      { type: z.enum(Object.keys(resources) as [string, ...string[]]), location, ...paging },
      async ({ type, location: input, ...options }) => {
        const scope = await locations.resolve(input);
        const items = paged ? await client.list(resources[type], scope.query) : ((await client.get(resources[type], scope.query)) as Item[]);
        return page(items, options, scope);
      },
    );

  resourceTool("get_objects", "Get Objects", "Address, service, tag, application, EDL, HIP and log/syslog/HTTP profile objects.", OBJECTS);
  resourceTool("get_network", "Get Network Config", "Zones, interfaces, logical routers, IKE/IPsec, DNS proxy, DHCP and routing profiles.", NETWORK);
  resourceTool("get_security_profiles", "Get Security Profiles", "Threat, URL, file, DNS, decryption and DoS profiles, and profile groups.", SECURITY_PROFILES);
  resourceTool("get_device_settings", "Get Device Settings", "Device-level settings: general, management interface, DNS/NTP, service routes, sessions, updates.", DEVICE_SETTINGS, false); // these answer HTTP 500 to paging parameters
  resourceTool("get_identity", "Get Identity Config", "Authentication and server profiles, certificates and local users. Secrets are masked.", IDENTITY);

  readTool(
    context,
    "get_rules",
    "Get Rules",
    "Policy rules in evaluation order (pre rules, then post rules), including inherited rules. In a folder view, 'default' and 'Web-Security-Default' from All are empty SCM templates that never reach a firewall. Reads the candidate configuration.",
    {
      rulebase: z.enum(Object.keys(RULEBASES) as [keyof typeof RULEBASES]).default("security" as never),
      location,
      position: z.enum(["pre", "post", "both"]).default("both"),
      ...paging,
    },
    async ({ rulebase, location: input, position, ...options }) => {
      const scope = await locations.resolve(input);
      const rules = await fetchRules(client, rulebase, scope.query);
      return page(rules.filter((rule) => position === "both" || rule.position === position), options, scope);
    },
  );
}
