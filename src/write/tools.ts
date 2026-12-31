import { isIP } from "node:net";
import { z } from "zod";
import type { Item } from "../api/client.js";
import type { PendingChange } from "../api/pending.js";
import { isHuge, parseAddress } from "../api/ip.js";
import { countPorts, isWide } from "../api/ports.js";
import { IDENTITY, NETWORK, OBJECTS, RULEBASES, SECURITY_PROFILES } from "../api/resources.js";
import { fetchRules, type Rulebase } from "../api/rules.js";
import { rulesUsing, withParentGroups } from "../tools/search.js";
import { registerTool, type Context } from "../tools/shared.js";
import { describe, diff } from "./diff.js";
import type { Change, Draft, Plans } from "./plans.js";
import type { Movable, Placement, Resource } from "./writer.js";

const PATHS: Record<Resource, string> = {
  address: OBJECTS.addresses,
  "address-group": OBJECTS["address-groups"],
  service: OBJECTS.services,
  "service-group": OBJECTS["service-groups"],
  tag: OBJECTS.tags,
  "security-rule": RULEBASES.security,
  "nat-rule": RULEBASES.nat,
  "decryption-rule": RULEBASES.decryption,
  "pbf-rule": RULEBASES.pbf,
};
const LABELS: Record<Resource, string> = {
  address: "address",
  "address-group": "address group",
  service: "service",
  "service-group": "service group",
  tag: "tag",
  "security-rule": "security rule",
  "nat-rule": "NAT rule",
  "decryption-rule": "decryption rule",
  "pbf-rule": "PBF rule",
};
const RULEBASE: Partial<Record<Resource, Rulebase>> = { "security-rule": "security", "nat-rule": "nat", "decryption-rule": "decryption", "pbf-rule": "pbf" };
const isRule = (resource: Resource) => resource in RULEBASE;
/** Object types that can carry a tag, with the word shown to the user. */
const TAGGED = { addresses: "address", "address-groups": "address group", services: "service", "service-groups": "service group", "dynamic-user-groups": "dynamic user group" } as const;
// Tag colours the API accepts.
const COLORS = [
  "Red", "Green", "Blue", "Yellow", "Copper", "Orange", "Purple", "Gray", "Light Green", "Cyan", "Light Gray", "Blue Gray", "Lime",
  "Black", "Gold", "Brown", "Olive", "Maroon", "Red-Orange", "Yellow-Orange", "Forest Green", "Turquoise Blue", "Azure Blue",
  "Cerulean Blue", "Midnight Blue", "Medium Blue", "Cobalt Blue", "Violet Blue", "Blue Violet", "Medium Violet", "Medium Rose",
  "Lavender", "Orchid", "Thistle", "Peach", "Salmon", "Magenta", "Red Violet", "Mahogany", "Burnt Sienna", "Chestnut",
] as const; // prettier-ignore

/** Whether a rule field, such as "service" in "service=web", can refer to this kind of object at all. */
function refersTo(resource: Resource, via: string): boolean {
  const [field] = via.split(/[.=]/);
  if (resource === "tag") return field === "tag" || field === "group_tag";
  if (resource === "service" || resource === "service-group") return field === "service";
  return !["service", "tag", "group_tag"].includes(field);
}

const WIDE = "Covers (almost) every port: rules that use it become open";
const HUGE = "Covers (almost) every address: rules that use it become open";
const dynamicWarning = (names: string[]) => (names.length ? [`Members of dynamic groups not checked: ${names.join(", ")}`] : []);
const dynamicUse = (names: string[]) => (names.length ? [`May also be used through dynamic groups (not checked): ${names.join(", ")}`] : []);
const tagsOf = (item: Item): string[] => (Array.isArray(item.tag) ? item.tag.map(String) : []);
/** Whether a dynamic group could contain an object with these tags. Filters are not evaluated, so this errs on the side of yes. */
const mayMatch = (group: Item, tags: string[]) => {
  if (group.dynamic === undefined) return false;
  const filter = (group.dynamic as { filter?: unknown } | null)?.filter;
  return typeof filter !== "string" || /\bnot\b/i.test(filter) || tags.some((tag) => filter.includes(tag));
};
const isWideService = ({ protocol }: Item): boolean =>
  Object.values((protocol ?? {}) as Record<string, Item>).some(({ port }) => typeof port === "string" && isWide(port));
/** Tag names in a filter such as "'prod' and (web or 'my tag')". Also yields its operators, which is harmless. */
const filterTags = (filter: string) => [...filter.matchAll(/'([^']*)'|"([^"]*)"|[^\s()'"]+/g)].map(([all, single, double]) => single ?? double ?? all);
const NOT_LIVE = "Not live until a push";
const name = z.string().min(1).max(63);
const NEW_NAME = /^[A-Za-z0-9_][A-Za-z0-9 _.-]*$/;
const action = z.enum(["create", "update", "delete"]);
const folder = z.string().describe("Folder where the item is (or will be) defined. Not a firewall.");
const names = z.array(z.string().min(1)).min(1);
const description = z.string().max(1023).optional();
const tags = z.array(z.string()).optional();
const placement = z
  .object({ where: z.enum(["top", "bottom", "before", "after"]), rule: z.string().optional().describe("Reference rule for before/after") })
  .refine(({ where, rule }) => (where === "before" || where === "after") === (rule !== undefined), "before/after need `rule`; top/bottom must not have it");

const isLiteral = (value: string) => parseAddress(value) !== undefined;
const defined = (item: Item): Item => Object.fromEntries(Object.entries(item).filter(([, value]) => value !== undefined));

interface SourceTranslation {
  type: "interface" | "shared" | "pool" | "static";
  interface?: string;
  addresses?: string[];
  bidirectional?: boolean;
}
/** The API's form of a source translation. */
function sourceTranslation({ type, interface: name, addresses, bidirectional }: SourceTranslation): Item {
  if ((type === "interface") !== (name !== undefined)) throw new Error("`interface` goes with type interface, and only with it.");
  if (type !== "interface" && !addresses) throw new Error(`Type ${type} needs addresses.`);
  if ((type === "interface" || type === "static") && addresses && addresses.length > 1) throw new Error(`Type ${type} takes only one address.`);
  if (type !== "static" && bidirectional !== undefined) throw new Error("Only a static translation can be bidirectional.");
  if (type === "interface") return { dynamic_ip_and_port: { interface_address: defined({ interface: name, ip: addresses?.[0] }) } };
  if (type === "shared") return { dynamic_ip_and_port: { translated_address: addresses } };
  if (type === "pool") return { dynamic_ip: { translated_address: addresses } };
  return { static_ip: defined({ translated_address: addresses?.[0], bi_directional: bidirectional ? "yes" : undefined }) };
}

export function registerWriteTools(context: Context, plans: Plans): void {
  const { client, locations, pending } = context;

  const planTool = <Shape extends z.ZodRawShape>(
    toolName: string,
    title: string,
    text: string,
    shape: Shape,
    handler: (args: z.infer<z.ZodObject<Shape>>) => Promise<Draft>,
  ) =>
    registerTool(
      context,
      toolName,
      title,
      `[PLAN ONLY] ${text} Changes nothing by itself: returns a plan for apply_plan.`,
      shape,
      { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      async (args) => plans.add(await handler(args)),
    );

  const container = async (input: string) => {
    const scope = await locations.resolve(input);
    if (scope.query.device) throw new Error(`"${input}" is a firewall. Changes are made in a folder, e.g. "${scope.folder}".`);
    return scope;
  };
  const reach = async (target: string) => {
    const firewalls = await locations.firewallsUnder(target);
    return firewalls.length ? `Firewalls: ${firewalls.join(", ")}` : `No firewalls in ${target}`;
  };
  const listAll = (resource: Resource, query: Item) => {
    const rulebase = RULEBASE[resource];
    return rulebase ? fetchRules(client, rulebase, query as never) : client.list(PATHS[resource], query as never);
  };

  /** The item defined in this very folder; inherited ones have to be changed where they live. */
  const own = async (resource: Resource, wanted: string, target: string): Promise<{ item: Item; position?: string }> => {
    const found = (await listAll(resource, { folder: target })).filter((item) => item.name === wanted);
    const item = found.find((candidate) => candidate.folder === target && !candidate.snippet);
    if (!item) {
      const [other] = found;
      throw new Error(
        other
          ? `"${wanted}" is inherited in ${target}; it is defined in ${other.snippet ? `snippet ${other.snippet}` : `folder ${other.folder}`}.`
          : `"${wanted}" does not exist in ${target}.`,
      );
    }
    const position = item.position as string | undefined;
    // Take the full record; it's also what the later check compares against.
    return { item: (await client.get(`${PATHS[resource]}/${item.id}`)) as Item, position };
  };
  const unchanged = (resource: Resource, item: Item) => async () => {
    const now = await client.get(`${PATHS[resource]}/${item.id}`);
    if (JSON.stringify(now) !== JSON.stringify(item)) throw new Error("The item changed in SCM after the plan was made. Nothing was changed; create a new plan.");
  };
  const absent = async (resource: Resource, wanted: string, target: string) => {
    const existing = (await listAll(resource, { folder: target })).find((item) => item.name === wanted);
    if (existing) throw new Error(`"${wanted}" already exists (${existing.snippet ? `snippet ${existing.snippet}` : `folder ${existing.folder}`}).`);
  };

  const unknownAddresses = async (values: string[], target: string) => {
    const wanted = values.filter((value) => value !== "any" && !isLiteral(value));
    if (!wanted.length) return [];
    const lists = await Promise.all(
      (["addresses", "address-groups", "external-dynamic-lists", "regions"] as const).map((type) => client.list(OBJECTS[type], { folder: target })),
    );
    const known = new Set(lists.flat().map((item) => item.name));
    return wanted.filter((value) => !known.has(value));
  };
  const requireAddresses = async (values: string[], target: string) => {
    const unknown = await unknownAddresses(values, target);
    if (unknown.length) throw new Error(`Not defined in ${target} or its parents: ${unknown.join(", ")}. Create them first or fix the names.`);
  };

  /**
   * Groups and rules that use an object, in its folder and every folder that inherits it.
   * `dynamic` are groups that may contain it through `tags` (its own, before and after the change).
   */
  const usage = async (resource: Resource, wanted: string, target: string, tags: string[], scanRules = true) => {
    const holders = new Set<string>();
    const dynamic = new Set<string>();
    const rules = new Map<string, string>();
    const isAddress = resource === "address" || resource === "address-group";
    // One folder at a time: a high-level folder has many below it.
    for (const child of await locations.foldersUnder(target)) {
      let names = new Set([wanted]);
      if (resource === "tag") {
        for (const type of Object.keys(TAGGED) as Array<keyof typeof TAGGED>) {
          for (const item of await client.list(OBJECTS[type], { folder: child })) {
            const filter = (item.dynamic as { filter?: unknown } | undefined)?.filter ?? item.filter;
            if (tagsOf(item).includes(wanted) || (typeof filter === "string" && filterTags(filter).includes(wanted))) holders.add(`${TAGGED[type]} ${item.name}`);
          }
        }
      } else {
        const all = await client.list(OBJECTS[isAddress ? "address-groups" : "service-groups"], { folder: child });
        names = withParentGroups(names, all);
        for (const entry of names) if (entry !== wanted) holders.add(`group ${entry}`);
        // Tags of groups that contain the object count as well, so repeat until no group is added.
        for (let reached = names, size = 0; isAddress && reached.size > size; ) {
          size = reached.size;
          const relevant = [...tags, ...all.filter((group) => reached.has(String(group.name))).flatMap(tagsOf)];
          const matching = all.filter((group) => group.name !== wanted && mayMatch(group, relevant)).map((group) => String(group.name));
          for (const entry of matching) dynamic.add(entry);
          reached = withParentGroups(new Set([...reached, ...matching]), all);
        }
      }
      if (!scanRules) continue;
      for (const rule of await rulesUsing(client, { folder: child }, names)) {
        if (!rule.via.some((via) => refersTo(resource, via))) continue;
        rules.set(JSON.stringify([rule.rulebase, rule.folder, rule.rule]), `${rule.rulebase} rule ${rule.rule}`);
      }
    }
    return { holders: [...holders], rules: [...rules.values()], warnings: dynamicUse([...dynamic]) };
  };
  const summary = (items: string[]) => `${items.slice(0, 8).join(", ")}${items.length > 8 ? ` and ${items.length - 8} more` : ""}`;

  /** Shared create/update/delete flow. `fields` holds only what the caller wants to set. */
  const draft = async (
    resource: Resource,
    verb: z.infer<typeof action>,
    wanted: string,
    target: string,
    fields: Item,
    options: { replaces?: string[]; warnings?: (after: Item, target: string) => Promise<string[]>; position?: "pre" | "post"; place?: Placement; current?: Item } = {},
  ): Promise<Draft> => {
    const label = LABELS[resource];
    const impact = [await reach(target), NOT_LIVE];

    if (verb === "create") {
      if (!NEW_NAME.test(wanted)) throw new Error("A new name may contain only letters, digits, spaces and _ . -");
      if ((resource === "address" || resource === "address-group") && isLiteral(wanted)) throw new Error("A name that looks like an IP address is misleading in rules. Choose another one.");
      await absent(resource, wanted, target);
      const body = { name: wanted, folder: target, ...fields };
      const title = `Create ${label} ${JSON.stringify(wanted)} in ${target}`;
      const where = options.place && placementText(options.place);
      // No rule can use an item that does not exist yet.
      const joins = resource !== "address" && resource !== "address-group" ? [] : (await usage(resource, wanted, target, tagsOf(body), false)).warnings;
      return {
        title,
        folder: target,
        changes: [...describe(body), ...(options.position ? [`Section: ${options.position}-rules`] : []), ...(where ? [`Place: ${where}`] : [])],
        impact,
        warnings: [...((await options.warnings?.(body, target)) ?? []), ...joins],
        verify: () => absent(resource, wanted, target),
        run: async (writer) => {
          const created = await writer.create(resource, body, options.position);
          if (options.place && options.position) {
            try {
              await writer.moveRule(resource as Movable, String(created.id), options.position, options.place);
            } catch (error) {
              throw new Error(`The rule was created, but not moved to its place: ${error instanceof Error ? error.message : error}`);
            }
          }
          return created;
        },
      };
    }

    // `current` is what `fields` were derived from. Reading it again here could hide someone else's edit in between.
    const item = options.current ?? (await own(resource, wanted, target)).item;
    const id = String(item.id);
    // SCM lists its own built-in entries of these rulebases with nothing but a name.
    if ((resource === "decryption-rule" || resource === "pbf-rule") && item.action === undefined) {
      throw new Error(`SCM doesn't show what "${wanted}" contains, so it can't be changed safely here.`);
    }
    if (verb === "delete") {
      let leaves: string[] = [];
      if (!isRule(resource)) {
        const { holders, rules, warnings } = await usage(resource, wanted, target, tagsOf(item));
        leaves = warnings;
        const users = [...holders, ...rules];
        if (users.length) throw new Error(`"${wanted}" is still used by: ${summary(users)}.`);
      }
      const title = `Delete ${label} ${JSON.stringify(wanted)} from ${target}`;
      const { id: _id, ...shown } = item;
      return {
        title,
        folder: target,
        changes: describe(shown).map((line, index) => (index === 0 ? `Will be lost: ${line}` : line)),
        impact,
        warnings: leaves,
        verify: unchanged(resource, item),
        run: (writer) => writer.remove(resource, id),
      };
    }

    const kept = Object.fromEntries(Object.entries(item).filter(([key]) => key !== "id" && !options.replaces?.includes(key)));
    const body = { ...kept, ...fields };
    const { id: _id, ...before } = item;
    const changes = diff(before, body);
    if (!changes.length) throw new Error("This update would change nothing.");
    const title = `Update ${label} ${JSON.stringify(wanted)} in ${target}`;
    let joins: string[] = [];
    if (!isRule(resource)) {
      const { rules, warnings } = await usage(resource, wanted, target, [...tagsOf(item), ...tagsOf(body)]);
      joins = warnings;
      const none = warnings.length ? "No direct use in rules" : "Not used by any rule";
      impact.push(rules.length ? `Used by ${rules.length} rules: ${summary(rules)}` : none);
    }
    return {
      title,
      folder: target,
      changes,
      impact,
      warnings: [...((await options.warnings?.(body, target)) ?? []), ...joins],
      verify: unchanged(resource, item),
      run: async (writer) => {
        await writer.update(resource, id, body);
        // A failed read-back must not make a completed change look failed.
        return client.get(`${PATHS[resource]}/${id}`).catch(() => "Changed, but the new state could not be read back.");
      },
    };
  };

  /** Whether `values` cover (almost) every address, directly or through objects and groups, and which dynamic groups they use. */
  const openAddresses = async (values: unknown, target: string): Promise<{ open: boolean; dynamic: string[] }> => {
    const list = Array.isArray(values) ? values.map(String) : [];
    if (list.every((value) => value === "any")) return { open: list.length > 0, dynamic: [] };
    const [addresses, groups] = await Promise.all(
      (["addresses", "address-groups"] as const).map((type) => client.list(OBJECTS[type], { folder: target })),
    );
    const huge = addresses.filter((item) => [item.ip_netmask, item.ip_range, item.ip_wildcard].some((value) => typeof value === "string" && isHuge(value)));
    const containing = (items: Item[]) => withParentGroups(new Set(items.map((item) => String(item.name))), groups);
    const open = containing(huge);
    const dynamic = containing(groups.filter((group) => group.dynamic !== undefined));
    // An object may be named like an address; then its value counts, not its name.
    const named = new Set([...addresses, ...groups].map((item) => item.name));
    const isOpen = (value: string) => value === "any" || (named.has(value) ? open.has(value) : isLiteral(value) && isHuge(value));
    return { open: list.some(isOpen), dynamic: list.filter((value) => dynamic.has(value)) };
  };

  /** The full member list a group should end up with, or undefined when the members stay as they are. */
  const memberList = async (
    resource: "address-group" | "service-group",
    field: "static" | "members",
    args: { action: z.infer<typeof action>; name: string; members?: string[]; add_members?: string[]; remove_members?: string[] },
    target: string,
  ): Promise<{ list?: string[]; current?: Item }> => {
    const { action: verb, name: wanted, members, add_members, remove_members } = args;
    if (!add_members && !remove_members) {
      if (verb === "create" && !members) throw new Error("A new group needs members.");
      return { list: members };
    }
    if (verb !== "update" || members) throw new Error("add_members/remove_members work only with action=update and without members.");
    const { item } = await own(resource, wanted, target);
    const current = item[field];
    if (!Array.isArray(current)) throw new Error(`"${wanted}" is a dynamic group; its members come from tags.`);
    const missing = (remove_members ?? []).filter((member) => !current.includes(member));
    if (missing.length) throw new Error(`Not members of "${wanted}": ${missing.join(", ")}.`);
    const list = [...new Set([...current, ...(add_members ?? [])])].filter((member) => !remove_members?.includes(member));
    if (!list.length) throw new Error("A group can't be left empty.");
    return { list, current: item };
  };

  const serviceLists = (target: string) =>
    Promise.all((["services", "service-groups"] as const).map((type) => client.list(OBJECTS[type], { folder: target })));
  const requireServices = async (values: string[], target: string) => {
    const wanted = values.filter((value) => value !== "any" && value !== "application-default");
    if (!wanted.length) return;
    const known = new Set((await serviceLists(target)).flat().map((item) => item.name));
    const unknown = wanted.filter((value) => !known.has(value));
    if (unknown.length) throw new Error(`Services not defined in ${target} or its parents: ${unknown.join(", ")}. Create them first or fix the names.`);
  };
  /** Whether the services cover (almost) every port, directly or through groups. */
  const openServices = async (values: unknown, target: string): Promise<boolean> => {
    const list = Array.isArray(values) ? values.map(String) : [];
    if (list.includes("any")) return true;
    if (list.every((value) => value === "application-default")) return false;
    const [services, groups] = await serviceLists(target);
    const wide = withParentGroups(new Set(services.filter(isWideService).map((item) => String(item.name))), groups);
    return list.some((value) => wide.has(value));
  };

  planTool(
    "plan_address",
    "Plan Address Change",
    "Creates, updates or deletes an address object. Give exactly one of ip_netmask, ip_range, fqdn when creating.",
    { action, name, folder, ip_netmask: z.string().optional(), ip_range: z.string().optional(), fqdn: z.string().optional(), description, tag: tags },
    async ({ action: verb, name: wanted, folder: input, description: text, tag, ...values }) => {
      const target = (await container(input)).folder;
      const value = defined(values);
      const count = Object.keys(value).length;
      if (count > 1 || (verb === "create" && count === 0)) throw new Error("Give exactly one of ip_netmask, ip_range, fqdn.");
      for (const entry of [value.ip_netmask, value.ip_range]) {
        if (entry !== undefined && !isLiteral(String(entry))) throw new Error(`"${entry}" is not a valid IP address, subnet (as /prefix) or range.`);
      }
      if (value.fqdn !== undefined && !/^(?=.*[a-z])[a-z0-9_-]+(\.[a-z0-9_-]+)+\.?$/i.test(String(value.fqdn))) {
        throw new Error(`"${value.fqdn}" is not a domain name.`);
      }
      return draft("address", verb, wanted, target, defined({ ...value, description: text, tag }), {
        // A new value may be of a different type, so the old one has to go.
        replaces: count ? ["ip_netmask", "ip_range", "ip_wildcard", "fqdn"] : [],
        warnings: async (after) =>
          [after.ip_netmask, after.ip_range, after.ip_wildcard].some((entry) => typeof entry === "string" && isHuge(entry)) ? [HUGE] : [],
      });
    },
  );

  planTool(
    "plan_address_group",
    "Plan Address Group Change",
    "Creates, updates or deletes a static address group. To edit members use add_members/remove_members; `members` replaces the whole list.",
    {
      action,
      name,
      folder,
      members: names.optional(),
      add_members: names.optional(),
      remove_members: names.optional(),
      description,
      tag: tags,
    },
    async ({ action: verb, name: wanted, folder: input, members, add_members, remove_members, description: text, tag }) => {
      const target = (await container(input)).folder;
      const { list, current } = await memberList("address-group", "static", { action: verb, name: wanted, members, add_members, remove_members }, target);
      if (list?.includes("any")) throw new Error('"any" can\'t be a group member.');
      if (verb !== "delete") await requireAddresses(add_members ?? members ?? [], target);
      return draft("address-group", verb, wanted, target, defined({ static: list, description: text, tag }), {
        current,
        replaces: list ? ["dynamic"] : [],
        warnings: async (after) => {
          const { open, dynamic } = await openAddresses(after.static, target);
          return [...(open ? [HUGE] : []), ...dynamicWarning(dynamic)];
        },
      });
    },
  );

  planTool(
    "plan_service",
    "Plan Service Change",
    'Creates, updates or deletes a TCP or UDP service. A new one needs protocol and port. Ports: "443", "80,8080" or "8000-8100".',
    { action, name, folder, protocol: z.enum(["tcp", "udp"]).optional(), port: z.string().optional(), source_port: z.string().optional(), description, tag: tags },
    async ({ action: verb, name: wanted, folder: input, protocol, port, source_port, description: text, tag }) => {
      const target = (await container(input)).folder;
      for (const value of [port, source_port]) {
        if (value !== undefined && countPorts(value) === undefined) throw new Error(`"${value}" is not a valid list of ports, e.g. 443 or 80,8000-8100.`);
      }
      if (verb === "create" && (!protocol || !port)) throw new Error("A new service needs protocol and port.");
      let nested: Item | undefined;
      let item: Item | undefined;
      if (verb !== "delete" && (protocol || port || source_port)) {
        if (verb === "update") ({ item } = await own("service", wanted, target));
        const current = item?.protocol as Record<string, Item> | undefined;
        const kind = protocol ?? Object.keys(current ?? {})[0];
        if (!kind) throw new Error("Give the protocol: tcp or udp.");
        // Ports carry over when only the protocol changes; its timeouts don't, they differ between tcp and udp.
        const { override, ...ports } = Object.values(current ?? {})[0] ?? {};
        nested = { [kind]: defined({ ...ports, ...(current?.[kind] ? { override } : {}), ...defined({ port, source_port }) }) };
      }
      return draft("service", verb, wanted, target, defined({ protocol: nested, description: text, tag }), {
        current: item,
        warnings: async (after) => (isWideService(after) ? [WIDE] : []),
      });
    },
  );

  planTool(
    "plan_service_group",
    "Plan Service Group Change",
    "Creates, updates or deletes a group of services. To edit members use add_members/remove_members; `members` replaces the whole list.",
    { action, name, folder, members: names.optional(), add_members: names.optional(), remove_members: names.optional(), tag: tags },
    async ({ action: verb, name: wanted, folder: input, members, add_members, remove_members, tag }) => {
      const target = (await container(input)).folder;
      const { list, current } = await memberList("service-group", "members", { action: verb, name: wanted, members, add_members, remove_members }, target);
      if (list?.some((member) => member === "any" || member === "application-default")) throw new Error('"any" and "application-default" can\'t be group members.');
      if (list?.includes(wanted)) throw new Error("A group can't contain itself.");
      if (verb !== "delete") await requireServices(add_members ?? members ?? [], target);
      return draft("service-group", verb, wanted, target, defined({ members: list, tag }), {
        current,
        warnings: async (after) => ((await openServices(after.members, target)) ? [WIDE] : []),
      });
    },
  );

  planTool(
    "plan_tag",
    "Plan Tag Change",
    "Creates, updates or deletes a tag. A tag can't be renamed.",
    { action, name: z.string().min(1).max(127), folder, color: z.enum(COLORS).optional(), comments: z.string().max(1023).optional() },
    async ({ action: verb, name: wanted, folder: input, ...fields }) => draft("tag", verb, wanted, (await container(input)).folder, defined(fields)),
  );

  const requireZones = async (values: string[], target: string) => {
    const zones = values.filter((zone) => zone !== "any");
    if (!zones.length) return;
    const known = new Set((await client.list(NETWORK.zones, { folder: target })).map((zone) => zone.name));
    const unknown = zones.filter((zone) => !known.has(zone));
    if (unknown.length) throw new Error(`Unknown zones in ${target}: ${unknown.join(", ")}.`);
  };

  const ruleWarnings = async (rule: Item, target: string): Promise<string[]> => {
    const has = (key: string) => Array.isArray(rule[key]) && (rule[key] as unknown[]).includes("any");
    const [source, destination, service] = await Promise.all([
      openAddresses(rule.source, target),
      openAddresses(rule.destination, target),
      openServices(rule.service, target),
    ]);
    const open = [
      ...(source.open || rule.negate_source === true ? ["source"] : []),
      ...(destination.open || rule.negate_destination === true ? ["destination"] : []),
      ...(has("application") ? ["application"] : []),
      ...(service ? ["service"] : []),
    ];
    const allow = rule.action === "allow" && rule.disabled !== true;
    const wide = open.length >= 3 || (open.includes("source") && open.includes("destination"));
    return [
      ...(allow && wide ? [`Very broad: any (or almost) in ${open.join(", ")}`] : []),
      ...(allow && !rule.profile_setting ? ["Allowed traffic is not inspected (no security profile)"] : []),
      ...(allow ? dynamicWarning([...new Set([...source.dynamic, ...destination.dynamic])]) : []),
      ...(rule.log_setting ? [] : ["No logs are sent (no log profile)"]),
    ];
  };

  planTool(
    "plan_security_rule",
    "Plan Security Rule Change",
    "Creates, updates or deletes a security rule. Lists replace the current value. A new rule needs from, to, source, destination, application, service and rule_action; it goes to the bottom of its section unless `place` says otherwise. Without log_setting a new rule sends no logs, so use the profile of its neighbours.",
    {
      action,
      name,
      folder,
      from: names.optional(),
      to: names.optional(),
      source: names.optional(),
      destination: names.optional(),
      source_user: names.optional(),
      application: names.optional(),
      service: names.optional(),
      category: names.optional(),
      rule_action: z.enum(["allow", "deny", "drop", "reset-client", "reset-server", "reset-both"]).optional(),
      disabled: z.boolean().optional(),
      log_setting: z.string().optional().describe("Log forwarding profile"),
      profile_group: z.string().optional().describe("Security profile group"),
      description,
      tag: tags,
      position: z.enum(["pre", "post"]).default("pre").describe("Section for a new rule"),
      place: placement.optional().describe("Where to put a new rule"),
    },
    async ({ action: verb, name: wanted, folder: input, rule_action, profile_group, position, place, description: text, ...rest }) => {
      const target = (await container(input)).folder;
      const fields = defined({
        ...rest,
        description: text,
        action: rule_action,
        profile_setting: profile_group === undefined ? undefined : { group: [profile_group] },
      });
      if (verb !== "create" && place) throw new Error("Use plan_rule_move to move an existing rule.");
      if (verb !== "delete") {
        await requireAddresses([...(rest.source ?? []), ...(rest.destination ?? [])], target);
        await requireServices(rest.service ?? [], target);
        await requireZones([...(rest.from ?? []), ...(rest.to ?? [])], target);
      }
      if (verb !== "create") return draft("security-rule", verb, wanted, target, fields, { warnings: ruleWarnings });

      const missing = ["from", "to", "source", "destination", "application", "service", "action"].filter((key) => fields[key] === undefined);
      if (missing.length) throw new Error(`A new rule needs: ${missing.map((key) => (key === "action" ? "rule_action" : key)).join(", ")}.`);
      return draft("security-rule", verb, wanted, target, { source_user: ["any"], category: ["any"], log_end: true, ...fields }, {
        warnings: ruleWarnings,
        position,
        place: place && (await resolvePlacement("security-rule", place, target, position)),
      });
    },
  );

  planTool(
    "plan_nat_rule",
    "Plan NAT Rule Change",
    "Creates, updates or deletes a NAT rule. Zones and addresses are those of the original packet. A new rule needs from, to, source and destination; it goes to the bottom of its section, behind broader rules, and only a person can move it, in the SCM panel. NAT alone allows no traffic: that takes a security rule.",
    {
      action,
      name,
      folder,
      from: names.optional(),
      to: z.string().min(1).optional().describe("Destination zone, before translation"),
      to_interface: z.string().min(1).optional(),
      source: names.optional(),
      destination: names.optional(),
      service: z.string().min(1).optional().describe('One service or service group; "any" for a new rule by default'),
      source_translation: z
        .union([
          z.literal("none"),
          z.object({
            type: z.enum(["interface", "shared", "pool", "static"]).describe("interface: address of an interface; shared: many hosts behind these addresses (ports change); pool: one address per host; static: fixed 1:1"),
            interface: z.string().min(1).optional().describe("Only for type interface"),
            addresses: names.optional().describe("New source addresses. For interface: at most one, when it has several"),
            bidirectional: z.boolean().optional().describe("Only for static: also translate incoming traffic"),
          }),
        ])
        .optional(),
      destination_translation: z
        .union([z.literal("none"), z.object({ address: z.string().min(1), port: z.number().int().min(1).max(65535).optional() })])
        .optional(),
      disabled: z.boolean().optional(),
      description,
      tag: tags,
      position: z.enum(["pre", "post"]).default("pre").describe("Section for a new rule"),
    },
    async ({ action: verb, name: wanted, folder: input, to, source_translation, destination_translation, position, description: text, ...rest }) => {
      const target = (await container(input)).folder;
      const fields = defined({
        ...rest,
        to: to === undefined ? undefined : [to],
        description: text,
        source_translation: source_translation === "none" || !source_translation ? undefined : sourceTranslation(source_translation),
        destination_translation:
          destination_translation === "none" || !destination_translation
            ? undefined
            : defined({ translated_address: destination_translation.address, translated_port: destination_translation.port }),
      });
      if (verb !== "delete") {
        const translated = [
          ...(typeof source_translation === "object" ? (source_translation.addresses ?? []) : []),
          ...(typeof destination_translation === "object" ? [destination_translation.address] : []),
        ];
        if (translated.includes("any")) throw new Error('Traffic can\'t be translated to "any".');
        await requireAddresses([...(rest.source ?? []), ...(rest.destination ?? []), ...translated], target);
        if (rest.service === "application-default") throw new Error('A NAT rule needs a service or "any", not "application-default".');
        await requireServices(rest.service ? [rest.service] : [], target);
        await requireZones([...(rest.from ?? []), ...(to ? [to] : [])], target);
      }
      const warnings = async (rule: Item): Promise<string[]> => {
        const isStatic = (rule.source_translation as { static_ip?: { bi_directional?: unknown } } | undefined)?.static_ip;
        const redirects = rule.destination_translation ?? rule.dynamic_destination_translation;
        return [
          ...(!rule.source_translation && !redirects ? ["No translation: matching traffic is excluded from NAT"] : []),
          ...(isStatic?.bi_directional === "yes" ? ["Also translates incoming traffic, from any zone"] : []),
          ...(redirects && (await openAddresses(rule.destination, target)).open ? ["Redirects traffic to (almost) every address"] : []),
          ...(verb === "create" ? ["Goes last. If a broader rule is above it, move it in SCM"] : []),
        ];
      };
      // Whichever translation is given, or "none", takes the place of the old one of any type.
      const replaces = [
        ...(source_translation ? ["source_translation"] : []),
        ...(destination_translation ? ["destination_translation", "dynamic_destination_translation"] : []),
      ];
      if (verb !== "create") return draft("nat-rule", verb, wanted, target, fields, { warnings, replaces });

      const missing = ["from", "to", "source", "destination"].filter((key) => fields[key] === undefined);
      if (missing.length) throw new Error(`A new rule needs: ${missing.join(", ")}.`);
      return draft("nat-rule", verb, wanted, target, { service: "any", nat_type: "ipv4", ...fields }, {
        warnings,
        position,
      });
    },
  );

  /** Whether a rule covers (almost) every source and destination. */
  const coversEverything = async (rule: Item, target: string): Promise<boolean> => {
    const [source, destination] = await Promise.all([openAddresses(rule.source, target), openAddresses(rule.destination, target)]);
    return (source.open || rule.negate_source === true) && (destination.open || rule.negate_destination === true);
  };
  const requireNames = async (kind: string, path: string, values: string[], target: string) => {
    if (!values.length) return;
    const known = new Set((await client.list(path, { folder: target })).map((item) => item.name));
    const unknown = values.filter((value) => !known.has(value));
    if (unknown.length) throw new Error(`Unknown ${kind} in ${target}: ${unknown.join(", ")}.`);
  };

  planTool(
    "plan_decryption_rule",
    "Plan Decryption Rule Change",
    "Creates, updates or deletes a decryption rule: which TLS traffic the firewall opens and inspects, or leaves alone. Lists replace the current value. A new rule needs from, to, source, destination and rule_action; it goes to the bottom of its section unless `place` says otherwise.",
    {
      action,
      name,
      folder,
      from: names.optional(),
      to: names.optional(),
      source: names.optional(),
      destination: names.optional(),
      source_user: names.optional(),
      service: names.optional(),
      category: names.optional().describe("URL categories"),
      rule_action: z.enum(["decrypt", "no-decrypt"]).optional(),
      inbound_certificates: names.optional().describe("For traffic to your own servers: their certificates. Without it the rule is for outgoing traffic (SSL forward proxy)"),
      profile: z.string().min(1).optional().describe("Decryption profile"),
      log_setting: z.string().optional().describe("Log forwarding profile"),
      log_success: z.boolean().optional().describe("Log successful TLS handshakes"),
      log_fail: z.boolean().optional().describe("Log failed TLS handshakes"),
      disabled: z.boolean().optional(),
      description,
      tag: tags,
      position: z.enum(["pre", "post"]).default("pre").describe("Section for a new rule"),
      place: placement.optional().describe("Where to put a new rule"),
    },
    async ({ action: verb, name: wanted, folder: input, rule_action, inbound_certificates, position, place, description: text, ...rest }) => {
      const target = (await container(input)).folder;
      const fields = defined({
        ...rest,
        description: text,
        action: rule_action,
        type: inbound_certificates && { ssl_inbound_inspection: { certificates: inbound_certificates } },
      });
      if (verb !== "create" && place) throw new Error("Use plan_rule_move to move an existing rule.");
      if (verb !== "delete") {
        if (rest.service?.includes("application-default")) throw new Error('A decryption rule needs services or "any", not "application-default".');
        await requireAddresses([...(rest.source ?? []), ...(rest.destination ?? [])], target);
        await requireServices(rest.service ?? [], target);
        await requireZones([...(rest.from ?? []), ...(rest.to ?? [])], target);
        await requireNames("decryption profile", SECURITY_PROFILES["decryption-profiles"], rest.profile ? [rest.profile] : [], target);
        await requireNames("certificates", IDENTITY.certificates, inbound_certificates ?? [], target);
      }
      const warnings = async (rule: Item): Promise<string[]> => {
        const active = rule.disabled !== true;
        const decrypts = active && rule.action === "decrypt";
        const inbound = (rule.type as Item | undefined)?.ssl_inbound_inspection !== undefined;
        const categories = Array.isArray(rule.category) ? rule.category : [];
        const everything = active && (!categories.length || categories.includes("any")) && (await coversEverything(rule, target));
        return [
          ...(everything ? [decrypts ? "Very broad: decrypts (almost) all traffic" : "Very broad: exempts (almost) all traffic from decryption"] : []),
          ...(decrypts && !inbound ? ["Clients must trust the firewall's CA; apps with pinned certificates stop working"] : []),
          ...(decrypts && !rule.profile ? ["No decryption profile: weak TLS and bad certificates are not blocked"] : []),
          ...(rule.log_setting ? [] : ["No logs are sent (no log profile)"]),
        ];
      };
      if (verb !== "create") return draft("decryption-rule", verb, wanted, target, fields, { warnings, replaces: inbound_certificates ? ["type"] : [] });

      const missing = ["from", "to", "source", "destination", "action"].filter((key) => fields[key] === undefined);
      if (missing.length) throw new Error(`A new rule needs: ${missing.map((key) => (key === "action" ? "rule_action" : key)).join(", ")}.`);
      const defaults = { source_user: ["any"], service: ["any"], category: ["any"], type: { ssl_forward_proxy: {} }, log_fail: true };
      return draft("decryption-rule", verb, wanted, target, { ...defaults, ...fields }, {
        warnings,
        position,
        place: place && (await resolvePlacement("decryption-rule", place, target, position)),
      });
    },
  );

  planTool(
    "plan_pbf_rule",
    "Plan Policy-Based Forwarding Change",
    "Creates, updates or deletes a policy-based forwarding (PBF) rule, which sends matching traffic to a given interface and next hop instead of following the routing table. Lists replace the current value. A new rule needs from_zones or from_interfaces, source, destination and forwarding; it goes last, and only a person can move it, in the SCM panel.",
    {
      action,
      name,
      folder,
      from_zones: names.optional(),
      from_interfaces: names.optional(),
      source: names.optional(),
      destination: names.optional(),
      source_user: names.optional(),
      application: names.optional(),
      service: names.optional(),
      forwarding: z
        .union([
          z.literal("discard"),
          z.literal("no-pbf"),
          z.object({
            egress_interface: z.string().min(1),
            next_hop: z.string().min(1).optional().describe("IP address or domain name"),
            monitor_ip: z.string().optional().describe("Address to ping; default: the next hop"),
            monitor_profile: z.string().min(1).optional(),
            disable_if_unreachable: z.boolean().optional().describe("Fall back to the routing table while the monitored address doesn't answer"),
          }),
        ])
        .optional()
        .describe('"discard" drops the traffic; "no-pbf" leaves it to the routing table'),
      symmetric_return: z.boolean().optional().describe("Send replies back through the interface the traffic came from"),
      disabled: z.boolean().optional(),
      description,
      tag: tags,
    },
    async ({ action: verb, name: wanted, folder: input, from_zones, from_interfaces, forwarding, symmetric_return, description: text, ...rest }) => {
      const target = (await container(input)).folder;
      if (from_zones && from_interfaces) throw new Error("Give from_zones or from_interfaces, not both.");
      let forward: Item | undefined;
      if (typeof forwarding === "object") {
        const { egress_interface, next_hop, monitor_ip, monitor_profile, disable_if_unreachable } = forwarding;
        for (const ip of [monitor_ip, next_hop && /^[\d.:]+$/.test(next_hop) ? next_hop : undefined]) {
          if (ip !== undefined && !isIP(ip)) throw new Error(`"${ip}" is not a valid IP address.`);
        }
        const monitor = defined({ profile: monitor_profile, disable_if_unreachable, ip_address: monitor_ip });
        forward = defined({
          egress_interface,
          nexthop: next_hop && (isIP(next_hop) ? { ip_address: next_hop } : { fqdn: next_hop }),
          monitor: Object.keys(monitor).length ? monitor : undefined,
        });
      }
      const fields = defined({
        ...rest,
        description: text,
        from: from_zones ? { zone: from_zones } : from_interfaces ? { interface: from_interfaces } : undefined,
        action: forward ? { forward } : forwarding === "discard" ? { discard: {} } : forwarding === "no-pbf" ? { no_pbf: {} } : undefined,
      });
      if (verb !== "delete") {
        if (rest.service?.includes("application-default")) throw new Error('A PBF rule needs services or "any", not "application-default".');
        await requireAddresses([...(rest.source ?? []), ...(rest.destination ?? [])], target);
        await requireServices(rest.service ?? [], target);
        await requireZones(from_zones ?? [], target);
      }
      const warnings = async (rule: Item): Promise<string[]> => {
        const to = rule.action as { forward?: { monitor?: Item }; discard?: unknown } | undefined;
        const acts = rule.disabled !== true && (to?.forward !== undefined || to?.discard !== undefined);
        return [
          ...(acts && (await coversEverything(rule, target)) ? [`Very broad: ${to?.discard !== undefined ? "drops" : "redirects"} (almost) all traffic from these zones or interfaces`] : []),
          ...(rule.disabled !== true && to?.forward ? ["Bypasses the routing table for matching traffic"] : []),
          ...(rule.disabled !== true && to?.forward && to.forward.monitor?.disable_if_unreachable !== true ? ["Stays in effect when the next hop is down"] : []),
          ...(verb === "create" ? ["Goes last. If a broader rule is above it, move it in SCM"] : []),
        ];
      };
      if (verb === "create") {
        const missing = ["from", "source", "destination", "action"].filter((key) => fields[key] === undefined);
        const shown: Record<string, string> = { from: "from_zones or from_interfaces", action: "forwarding" };
        if (missing.length) throw new Error(`A new rule needs: ${missing.map((key) => shown[key] ?? key).join(", ")}.`);
        if (symmetric_return !== undefined) fields.enforce_symmetric_return = { enabled: symmetric_return };
        return draft("pbf-rule", verb, wanted, target, { source_user: ["any"], application: ["any"], service: ["any"], ...fields }, { warnings });
      }
      // The rule may have its own list of next hops for replies, which has to stay.
      const current = verb === "update" && symmetric_return !== undefined ? (await own("pbf-rule", wanted, target)).item : undefined;
      if (current) fields.enforce_symmetric_return = { ...(current.enforce_symmetric_return as Item | undefined), enabled: symmetric_return };
      return draft("pbf-rule", verb, wanted, target, fields, { warnings, current });
    },
  );

  const placementNames = new Map<string, string>();
  const placementText = ({ destination, destination_rule }: Placement) =>
    ({ top: "top of the section", bottom: "bottom of the section", before: "before rule", after: "after rule" })[destination] +
    (destination_rule ? ` ${JSON.stringify(placementNames.get(destination_rule))}` : "");
  const resolvePlacement = async (resource: Movable, { where, rule }: z.infer<typeof placement>, target: string, position: string): Promise<Placement> => {
    if (rule === undefined) return { destination: where };
    const reference = await own(resource, rule, target);
    if (reference.position !== position) throw new Error(`"${rule}" is in the ${reference.position} section, not ${position}.`);
    placementNames.set(String(reference.item.id), rule);
    return { destination: where, destination_rule: String(reference.item.id) };
  };

  planTool(
    "plan_rule_move",
    "Plan Rule Move",
    "Moves a security or decryption rule within its section (pre or post) of the folder. The first matching rule wins, so check with get_rules what the move overtakes.",
    { rulebase: z.enum(["security", "decryption"]).default("security"), name: z.string().min(1), folder, place: placement },
    async ({ rulebase, name: wanted, folder: input, place }) => {
      const resource: Movable = `${rulebase}-rule`;
      const target = (await container(input)).folder;
      if (place.rule === wanted) throw new Error("A rule can't be moved relative to itself.");
      const { item, position } = await own(resource, wanted, target);
      const resolved = await resolvePlacement(resource, place, target, position ?? "pre");
      const order = async () => (await fetchRules(client, rulebase, { folder: target })).filter((rule) => rule.folder === target).map((rule) => rule.id);
      const before = await order();
      const title = `Move ${LABELS[resource]} ${JSON.stringify(wanted)} in ${target}`;
      return {
        title,
        folder: target,
        changes: [`New place: ${placementText(resolved)} (${position}-rules)`],
        impact: [await reach(target), NOT_LIVE],
        warnings: ["The first matching rule wins"],
        verify: async () => {
          await unchanged(resource, item)();
          if (JSON.stringify(await order()) !== JSON.stringify(before)) throw new Error("Rule order changed after the plan was made. Nothing was changed; create a new plan.");
        },
        run: (writer) => writer.moveRule(resource, String(item.id), position ?? "pre", resolved),
      };
    },
  );

  type Relation = (changed: string) => Promise<"included" | "above" | "outside">;
  const unconfirmed = ({ title, job }: Change) => `${title} (push job ${job} started earlier, success not confirmed)`;

  const concerns = (change: Change, entry: PendingChange) => change.folder === entry.location && change.title.includes(JSON.stringify(entry.name));

  /** What a push will send according to SCM itself, or undefined when SCM doesn't say. */
  const fromScm = async (relation: Relation, session: readonly Change[]) => {
    let all;
    try {
      all = await pending.list();
    } catch {
      return undefined;
    }
    const account = await plans.account();
    const groups = new Map<string, { kind: string; location: string; names: string[] }>();
    const notes: string[] = [];
    /** Exactly what the user approves, including times: an object edited again must not pass as the same change. */
    const approved: unknown[] = [];
    let others = 0;
    for (const entry of all) {
      const { account: author, location, operation, type, name: changed } = entry;
      const inFolder = await relation(location);
      // Snippets and global settings aren't in the folder tree, so it's unclear which firewalls they reach.
      const unclear = inFolder === "above" || (inFolder === "outside" && !(await locations.isKnown(location)));
      if (inFolder === "outside" && !unclear) continue;
      const line = `${operation} ${type} ${JSON.stringify(changed)} in ${location}`;
      if (!author.toLowerCase().split(/[\s,;]+/).includes(account.toLowerCase())) {
        if (!session.some((change) => concerns(change, entry))) {
          others++;
          continue;
        }
        approved.push(entry);
        notes.push(`May be pushed too: ${line}, changed here and then by ${author}`);
        continue;
      }
      approved.push(entry);
      if (unclear) notes.push(`May be pushed too: ${line}`);
      else {
        const kind = `${operation} ${type}`;
        const key = JSON.stringify([kind, location]);
        const group = groups.get(key) ?? { kind, location, names: [] };
        group.names.push(JSON.stringify(changed));
        groups.set(key, group);
      }
    }
    const count = [...groups.values()].reduce((sum, { names }) => sum + names.length, 0);
    // One line per kind of change keeps a large push reviewable.
    const changes = [...groups.values()].map(({ kind, location, names }) =>
      names.length === 1 ? `${kind} ${names[0]} in ${location}` : `${kind} in ${location}: ${names.join(", ")}`,
    );
    let unlisted = 0;
    for (const change of session) {
      if ((await relation(change.folder)) === "outside") continue;
      if (change.job) notes.push(unconfirmed(change));
      else if (!all.some((entry) => concerns(change, entry))) unlisted++;
    }
    // Normal for a change that was undone; otherwise SCM's list can't be complete.
    if (unlisted) notes.push(`Changes made here that SCM doesn't list as pending: ${unlisted}. Fine if you undid them`);
    return {
      changes: [
        count ? `Sends ${count === 1 ? "1 change" : `${count} changes`}: ${changes[0]}` : "Sends no changes: nothing of this account is pending here",
        ...changes.slice(1),
        ...(others ? [`Stays pending: ${others} by other accounts`] : []),
      ],
      notes,
      approved,
    };
  };

  /** Fallback: only what this process changed itself. */
  const fromSession = async (relation: Relation, session: readonly Change[]) => {
    const changes: string[] = [];
    const notes = ["FULL LIST UNKNOWN. Check it in SCM: Configuration > Operations > Config Version Snapshots", "Older unpushed changes of this account are pushed too"];
    for (const change of session) {
      const label = change.job ? unconfirmed(change) : change.title;
      const where = await relation(change.folder);
      if (where === "included") changes.push(label);
      if (where === "above") notes.push(`May be pushed too: ${label}`);
    }
    return { changes: changes.length ? changes : ["No changes from this session"], notes, approved: [] };
  };

  planTool(
    "plan_push",
    "Plan Push",
    "Pushes the candidate configuration to the firewalls. This is what changes live traffic. Covers only changes made by this service account, including unpushed ones from earlier sessions; changes made by people stay pending.",
    { folders: z.array(z.string()).min(1).max(10), description: z.string().min(5).max(255).describe("Why, with the ticket number if there is one. Saved in the version history.") },
    async ({ folders, description: text }) => {
      const targets = [...new Set(await Promise.all(folders.map(async (input) => (await container(input)).folder)))];
      await plans.settlePushes(client);
      const unpushed = plans.unpushed();
      const covered = new Set((await Promise.all(targets.map((target) => locations.subtree(target)))).flatMap((tree) => [...tree]));
      // Only the firewalls of this push: others are often pushed at the same time by someone else.
      const versions = async () => {
        const running = await client.list("/config/operations/v1/config-versions/running");
        return JSON.stringify(running.filter(({ device }) => covered.has(String(device))));
      };
      const before = await versions();
      const relation = async (changed: string): Promise<"included" | "above" | "outside"> => {
        if (covered.has(changed)) return "included";
        const tree = await locations.subtree(changed);
        return targets.some((target) => tree.has(target)) ? "above" : "outside";
      };
      const { changes, notes, approved } = (await fromScm(relation, unpushed)) ?? (await fromSession(relation, unpushed));
      const listed = JSON.stringify([changes, notes, approved]);
      return {
        title: `PUSH to firewalls in ${targets.join(", ")}`,
        changes: [...changes, `Push description: ${JSON.stringify(text)}`],
        impact: await Promise.all(targets.map(reach)),
        warnings: ["CHANGES LIVE TRAFFIC", ...notes],
        tooLarge: "Review and push it in SCM, or choose fewer folders.",
        verify: async () => {
          const now = (await fromScm(relation, plans.unpushed())) ?? (await fromSession(relation, plans.unpushed()));
          if (JSON.stringify(plans.unpushed()) !== JSON.stringify(unpushed) || JSON.stringify([now.changes, now.notes, now.approved]) !== listed) {
            throw new Error("The list of changes is no longer the one the user approved. Nothing was pushed; create a new plan.");
          }
          if ((await versions()) !== before) throw new Error("Someone pushed a configuration to these firewalls after the plan was made. Nothing was pushed; create a new plan.");
        },
        run: async (writer) => {
          const result = await writer.push(targets, text);
          plans.markPushing([...covered], String(result.job_id ?? "unknown"));
          return { ...result, next: "Call get_push_result with this job_id until its state is no longer running, and tell the user the result for every firewall." };
        },
      };
    },
  );

  registerTool(
    context,
    "apply_plan",
    "Apply Plan",
    "[MODIFIES CONFIG] Carries out one plan. The server shows the user the exact change and does nothing without their confirmation. Everything except a push stays in the candidate configuration and does not affect traffic.",
    { plan_id: z.uuid() },
    { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
    ({ plan_id }) => plans.apply(plan_id),
  );
}
