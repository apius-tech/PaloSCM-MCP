import type { Item } from "../api/client.js";

/** Plain names for the fields a person approves. Fields without one are shown under their API name. */
const LABELS: Record<string, string> = {
  ip_netmask: "Address",
  ip_range: "Address",
  ip_wildcard: "Address",
  fqdn: "Address",
  static: "Members",
  dynamic: "Dynamic filter",
  members: "Members",
  port: "Port",
  source_port: "Source port",
  override: "Timeouts",
  color: "Color",
  comments: "Comments",
  description: "Description",
  tag: "Tags",
  action: "Action",
  from: "From zone",
  source: "Source",
  negate_source: "Everything except the source",
  source_user: "Users",
  to: "To zone",
  destination: "Destination",
  negate_destination: "Everything except the destination",
  application: "Application",
  service: "Service",
  to_interface: "To interface",
  source_translation: "New source",
  destination_translation: "New destination",
  dynamic_destination_translation: "New destination",
  nat_type: "NAT type",
  category: "URL category",
  disabled: "Disabled",
  profile_setting: "Security profile",
  log_setting: "Log profile",
  log_start: "Log at session start",
  log_end: "Log at session end",
};
const ORDER = [...new Set(Object.values(LABELS))];
/** Already in the title, or internal to SCM. An update never changes them. */
const HIDDEN = new Set(["id", "name", "folder", "position", "policy_type"]);

/** Address types share a label, so the value has to say which one it is. */
const ADDRESS_KINDS: Record<string, string> = { ip_netmask: "", ip_range: "range ", ip_wildcard: "wildcard ", fqdn: "domain " };

interface Typed {
  kind: string;
  value: unknown;
}
const isTyped = (value: unknown): value is Typed => typeof value === "object" && value !== null && "kind" in value && "value" in value;

type View = Map<string, unknown>;

/** Whether `item` has no fields besides `keys`, so that showing these hides nothing. */
const only = (item: Item, ...keys: string[]) => Object.keys(item).every((key) => keys.includes(key));

/** A NAT translation in plain words. Shapes without a plain form are returned as they are. */
function translation(key: string, value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  const [[type, content] = [], ...rest] = Object.entries(value);
  if (key === "destination_translation") {
    const { translated_address: address, translated_port: port } = value as Item;
    if (!address || !only(value as Item, "translated_address", "translated_port")) return value;
    return port === undefined ? address : { kind: "", value: [address, { kind: "port ", value: port } satisfies Typed] };
  }
  if (key !== "source_translation" || rest.length || content === null || typeof content !== "object") return value;
  const { translated_address: address, interface_address, bi_directional } = content as Item;
  if (type === "dynamic_ip_and_port" && interface_address && only(content, "interface_address")) {
    const { interface: name, ip } = interface_address as Item;
    if (name && only(interface_address as Item, "interface", "ip")) return { kind: "address of interface ", value: ip === undefined ? name : [name, ip] };
  }
  if (!address) return value;
  if (type === "dynamic_ip_and_port" && only(content, "translated_address")) return { kind: "shared address ", value: address };
  if (type === "dynamic_ip" && only(content, "translated_address")) return { kind: "one address each from ", value: address };
  if (type === "static_ip" && only(content, "translated_address", "bi_directional") && ["yes", "no", undefined].includes(bi_directional as string)) {
    return { kind: bi_directional === "yes" ? "fixed, both directions: " : "fixed: ", value: address };
  }
  return value;
}

function view(item: Item): View {
  const entries = Object.entries(item)
    .filter(([key, value]) => !HIDDEN.has(key) && value !== undefined)
    // A service nests its fields: { tcp: { port, source_port, override } }.
    .flatMap(([key, value]): Array<[string, unknown]> => {
      if (key !== "protocol" || value === null || typeof value !== "object") return [[key, value]];
      return Object.entries(value).flatMap(([protocol, fields]) =>
        Object.entries((fields ?? {}) as Item).map(([field, content]): [string, unknown] => [
          field,
          field === "port" ? ({ kind: `${protocol} `, value: content } satisfies Typed) : content,
        ]),
      );
    })
    .map(([key, value]): [string, unknown] => {
      if (key in ADDRESS_KINDS) return [LABELS[key], { kind: ADDRESS_KINDS[key], value } satisfies Typed];
      if (key.endsWith("translation")) return [LABELS[key] ?? key, translation(key, value)];
      const group = (value as { group?: unknown } | null)?.group;
      return [LABELS[key] ?? key, key === "profile_setting" && Array.isArray(group) ? group : value];
    });
  const rank = (label: string) => (ORDER.includes(label) ? ORDER.indexOf(label) : ORDER.length);
  return new Map(entries.sort(([a], [b]) => rank(a) - rank(b)));
}

function show(value: unknown): string {
  if (value === undefined) return "none";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (isTyped(value)) return value.kind + show(value.value);
  if (Array.isArray(value)) return value.length ? value.map(show).join(", ") : "none";
  // Quote free text so it can't pass for another part of the approval dialog.
  return typeof value === "string" && (/^[\w.:/$-]+$/.test(value) || /^[\d,-]+$/.test(value)) ? value : JSON.stringify(value);
}

/** One line per field that differs; for lists, what is added and removed. */
export function diff(before: Item, after: Item): string[] {
  const [old, now] = [view(before), view(after)];
  return [...new Set([...old.keys(), ...now.keys()])].flatMap((label) => {
    const [from, to] = [old.get(label), now.get(label)];
    if (JSON.stringify(from) === JSON.stringify(to)) return [];
    if (Array.isArray(from) && Array.isArray(to)) {
      const added = to.filter((item) => !from.includes(item));
      const removed = from.filter((item) => !to.includes(item));
      // Short lists read better as a plain before and after.
      if (added.length + removed.length && from.length + to.length > 4) {
        const parts = [added.length ? `add ${show(added)}` : "", removed.length ? `remove ${show(removed)}` : ""];
        return [`${label}: ${parts.filter(Boolean).join("; ")} (${to.length} after the change)`];
      }
    }
    return [`${label}: ${show(from)} → ${show(to)}`];
  });
}

export const describe = (item: Item): string[] => [...view(item)].map(([label, value]) => `${label}: ${show(value)}`);
