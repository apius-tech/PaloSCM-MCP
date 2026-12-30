import { isIP } from "node:net";
import { z } from "zod";
import type { Item } from "../api/client.js";
import { coversIp } from "./search.js";
import { readTool, type Context } from "./shared.js";

const POLL_MS = 1_500;
const MAX_POLLS = 30;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const isObject = (value: unknown): value is Item => typeof value === "object" && value !== null && !Array.isArray(value);
const present = (item: Item): Item => Object.fromEntries(Object.entries(item).filter(([, value]) => !["", "N/A", undefined].includes(value as string)));

/** Routes of the advanced routing engine, { router: { prefix: [route] } }, without its internal counters. */
export function flattenRoutes(result: Item): Item[] {
  return Object.entries(result).flatMap(([router, prefixes]) =>
    Object.values(isObject(prefixes) ? prefixes : {}).flatMap((routes) =>
      (Array.isArray(routes) ? (routes as Item[]) : []).map((route) => ({
        router,
        prefix: route.prefix,
        protocol: route.protocol,
        selected: route.selected === true,
        installed: route.installed === true,
        distance: route.distance,
        metric: route.metric,
        uptime: route.uptime,
        next_hops: ((route.nexthops ?? []) as Item[]).map((hop) =>
          present({ interface: hop.interfaceName, ip: hop.ip, active: hop.active === true, blackhole: hop.blackhole }),
        ),
      })),
    ),
  );
}

const PROTOCOLS: Record<string, string> = { B: "bgp", C: "connected", H: "local", O: "ospf", R: "rip", S: "static" };
/** Routes of the older routing engine in the same form. In its flags, "A" is an active route and the next letter the protocol. */
export function legacyRoutes(result: Item): Item[] {
  return (Array.isArray(result.entry) ? (result.entry as Item[]) : []).map((route) => {
    const flags = String(route.flags ?? "").trim();
    const active = flags.startsWith("A");
    const letter = [...flags.slice(active ? 1 : 0)].find((flag) => flag in PROTOCOLS);
    return present({
      router: route.virtualRouter,
      prefix: route.destination,
      protocol: letter && PROTOCOLS[letter],
      selected: active,
      flags,
      metric: route.metric,
      next_hops: [present({ interface: route.interface, ip: route.nexthop === "0.0.0.0" ? undefined : route.nexthop })],
    });
  });
}

/** Physical state and logical configuration of each interface in one record. */
export function mergeInterfaces(result: Item): Item[] {
  const entries = (part: unknown): Item[] => {
    const entry = isObject(part) ? part.entry : undefined;
    return Array.isArray(entry) ? entry : isObject(entry) ? [entry] : [];
  };
  const { hw, ifnet } = (isObject(result.result) ? result.result : result) as Item;
  const all = new Map<string, Item>();
  for (const { name, state, speed, duplex, mac } of entries(hw)) all.set(String(name), { name, state, speed, duplex, mac });
  for (const { name, ip, addr6, zone, fwd, tag, "dyn-addr": dynamic } of entries(ifnet)) {
    all.set(String(name), { name, ...all.get(String(name)), ip, ipv6: addr6, dynamic_ip: dynamic, zone, forwarding: fwd, vlan: tag || undefined });
  }
  return [...all.values()].map(present);
}

export function registerLiveTools(context: Context, pollMs = POLL_MS): void {
  const { client, locations } = context;

  /** Has the firewall run one fixed show command and waits for the answer. */
  const ask = async (command: "routes" | "interfaces", serial: string, extra: Item = {}): Promise<unknown> => {
    const { job_id } = (await client.search(command, { devices: [serial], ...extra })) as { job_id?: unknown };
    if (typeof job_id !== "string" || !UUID.test(job_id)) throw new Error("SCM did not start the job.");
    for (let poll = 0; poll < MAX_POLLS; poll++) {
      await new Promise((resolve) => setTimeout(resolve, pollMs));
      const { state, results } = (await client.get(`/operations/v1/device/jobs/${job_id}`)) as { state?: string; results?: Item[] };
      const details = results?.[0]?.details as { msg?: string; result?: unknown } | undefined;
      if (state === "complete") return details?.result;
      if (state === "fail" || state === "failed") throw new Error(`The firewall refused: ${details?.msg ?? "no reason given"}`);
    }
    throw new Error("The firewall did not answer in time. Is it connected to SCM?");
  };

  readTool(
    context,
    "get_live_state",
    "Get Live State",
    "Current routing table or interface state, read from the firewall itself rather than from its configuration. Takes a few seconds. View Only Administrator is not enough for it.",
    {
      type: z.enum(["routes", "interfaces"]),
      firewall: z.string().describe("Firewall hostname or serial number"),
      route_to: z.string().optional().describe("Only for routes: an IP address; returns the routes that cover it, most specific first"),
      filter: z.string().optional().describe("Keep only items containing this text anywhere (case-insensitive)"),
      limit: z.number().int().min(1).max(500).default(100),
      offset: z.number().int().min(0).default(0),
    },
    async ({ type, firewall, route_to, filter, limit, offset }) => {
      if (route_to !== undefined && (type !== "routes" || !isIP(route_to))) throw new Error("route_to goes with type routes and must be an IP address.");
      const { query } = await locations.resolve(firewall);
      if (!query.device) throw new Error(`"${firewall}" is a folder, not a firewall.`);
      const serial = String(query.device);

      let items: Item[];
      if (type === "interfaces") {
        const result = await ask(type, serial);
        if (!isObject(result)) throw new Error("The firewall returned no interfaces.");
        items = mergeInterfaces(result);
      } else {
        const advanced = await ask(type, serial, { advanced: true }).catch((error: Error) => error);
        items = isObject(advanced) && !(advanced instanceof Error) ? flattenRoutes(advanced) : [];
        if (!items.length) {
          // The older routing engine answers another command.
          const legacy = await ask(type, serial);
          items = isObject(legacy) ? legacyRoutes(legacy) : [];
          if (!items.length) throw advanced instanceof Error ? advanced : new Error("The firewall returned no routes.");
        }
      }
      if (route_to) {
        const length = ({ prefix }: Item) => Number(String(prefix).split("/")[1]);
        items = items.filter(({ prefix }) => coversIp({ ip_netmask: prefix }, route_to)).sort((a, b) => length(b) - length(a) || Number(b.selected) - Number(a.selected));
      }
      if (filter) items = items.filter((item) => JSON.stringify(item).toLowerCase().includes(filter.toLowerCase()));
      const end = offset + limit;
      return { total: items.length, ...(end < items.length ? { next_offset: end } : {}), items: items.slice(offset, end) };
    },
  );
}
