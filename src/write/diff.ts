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
