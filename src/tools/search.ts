import { BlockList, isIP } from "node:net";
import { z } from "zod";
import type { Item, Query, ScmClient } from "../api/client.js";
import { OBJECTS, RULEBASES } from "../api/resources.js";
import { fetchRules } from "../api/rules.js";
import { location, readTool, type Context } from "./shared.js";

/** True when an SCM address object's subnet or range covers the IP. */
export function coversIp(address: Item, ip: string): boolean {
  const family = isIP(ip) === 6 ? "ipv6" : "ipv4";
  const block = new BlockList();
  try {
    if (typeof address.ip_netmask === "string") {
      const [network, prefix] = address.ip_netmask.split("/");
      if (isIP(network) !== isIP(ip)) return false;
      block.addSubnet(network, prefix === undefined ? (family === "ipv6" ? 128 : 32) : Number(prefix), family);
    } else if (typeof address.ip_range === "string") {
      const [start, end] = address.ip_range.split("-");
      if (isIP(start) !== isIP(ip)) return false;
      block.addRange(start, end, family);
    } else {
      return false;
    }
  } catch {
    return false; // variables such as $lan or malformed values
  }
  return block.check(ip, family);
}

/** Paths inside `value` whose string equals one of `names`. */
export function references(value: unknown, names: ReadonlySet<string>, path = ""): string[] {
  if (typeof value === "string") return names.has(value) ? [`${path}=${value}`] : [];
  if (Array.isArray(value)) return value.flatMap((item) => references(item, names, path));
  if (value === null || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([key, item]) => references(item, names, path ? `${path}.${key}` : key));
}

/** Adds every group that contains one of `names`, directly or through other groups. */
export function withParentGroups(names: ReadonlySet<string>, groups: Item[]): Set<string> {
  const all = new Set(names);
  for (let grown = true; grown; ) {
    grown = false;
    for (const group of groups) {
      if (all.has(String(group.name))) continue;
      if (references({ static: group.static, members: group.members }, all).length) {
        all.add(String(group.name));
        grown = true;
      }
    }
  }
  return all;
}

/** Rules in `scope` that mention one of `names`. */
export async function rulesUsing(client: ScmClient, scope: Query, names: ReadonlySet<string>) {
  const rulebases = Object.keys(RULEBASES) as Array<keyof typeof RULEBASES>;
  const perRulebase = await Promise.all(
    rulebases.map(async (rulebase) =>
      (await fetchRules(client, rulebase, scope)).flatMap((rule) => {
        const { name, id, folder, snippet, position, order, ...body } = rule;
        const via = references(body, names);
        return via.length ? [{ rulebase, position, order, rule: name, folder: folder ?? snippet, disabled: rule.disabled ?? false, via }] : [];
      }),
    ),
  );
  return perRulebase.flat();
}

const MAX_RESULTS = 100;

export function registerSearchTools(context: Context): void {
  const { client, locations } = context;

  readTool(
    context,
    "find_object",
    "Find Object",
    "Find address, service, tag and EDL objects by name, value or IP (an IP also matches the subnets and ranges containing it), then show the groups and rules that use them. Rules that match through 'any' or a zone alone are not listed.",
    { query: z.string().min(2), location },
    async ({ query, location: input }) => {
      const scope = await locations.resolve(input);
      const types = ["addresses", "address-groups", "services", "service-groups", "tags", "external-dynamic-lists"] as const;
      const lists = await Promise.all(types.map((type) => client.list(OBJECTS[type], scope.query)));
      const text = query.toLowerCase();
      const isAddress = isIP(query) !== 0;

      const found = types.flatMap((type, index) =>
        lists[index]
          .filter((item) => (isAddress && type === "addresses" && coversIp(item, query)) || JSON.stringify(item).toLowerCase().includes(text))
          .map((item): Item => ({ type, ...item })),
      );

      // Include parent groups so a rule that uses only the outer group is found too.
      const names = withParentGroups(new Set(found.map((item) => String(item.name))), [...lists[1], ...lists[3]]);
      if (isAddress) names.add(query);
      const usedBy = await rulesUsing(client, scope.query, names);

      return {
        objects_total: found.length,
        objects: found.slice(0, MAX_RESULTS),
        matched_names_including_groups: [...names].slice(0, MAX_RESULTS),
        rules_total: usedBy.length,
        rules: usedBy.slice(0, MAX_RESULTS),
      };
    },
  );
}
