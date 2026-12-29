import { z } from "zod";
import type { Item } from "../api/client.js";
import { readTool, type Context } from "./shared.js";

const SEVERITIES = ["Critical", "High", "Warning", "Informational"] as const;
const PRODUCTS = ["NGFW", "Posture", "Prisma Access"] as const;
const SUMMARY_PAGE = 100;
const SUMMARY_MAX_PAGES = 20;

interface SearchResult {
  header: { pagination: { total_count: number; page_count: number } };
  data: Item[];
}

const filters = {
  status: z.enum(["Raised", "Cleared", "any"]).default("Raised").describe("Raised = still open"),
  severity: z.array(z.enum(SEVERITIES)).optional(),
  product: z.array(z.enum(PRODUCTS)).optional().describe("Posture = best-practice findings, NGFW = firewall health"),
  code: z.string().regex(/^[A-Z0-9_]+$/).optional().describe("Incident code from summarize_incidents"),
  raised_last_days: z.number().int().min(1).max(180).optional().describe("Default: the last 180 days, the most SCM returns"),
};
type Filters = z.infer<z.ZodObject<typeof filters>>;

const time = (value: unknown) => (typeof value === "number" && value > 0 ? new Date(value).toISOString() : undefined);

/** Drops empty values and translation keys, which make up most of an incident record. */
export function prune(value: unknown): unknown {
  if (Array.isArray(value)) {
    const items = value.map(prune).filter((item) => item !== undefined);
    return items.length ? items : undefined;
  }
  if (value === null || value === "") return undefined;
  if (typeof value !== "object") return value;
  const entries = Object.entries(value)
    .filter(([key]) => !key.includes("_locale_"))
    .map(([key, item]) => [key, key.endsWith("_time") ? time(item) : prune(item)] as const)
    .filter(([, item]) => item !== undefined);
  return entries.length ? Object.fromEntries(entries) : undefined;
}

function affected(incident: Item): string[] {
  const objects = [incident.primary_impacted_objects, incident.related_impacted_objects].flatMap(
    (group) => ((group as { generic_objects?: Item[] } | null)?.generic_objects ?? []),
  );
  return [...new Set(objects.map((object) => `${object.type}: ${object.name ?? object.id}`))];
}

export function registerIncidentTools(context: Context): void {
  const { client, region } = context;
  const headers = () => {
    if (!region) throw new Error("Set SCM_REGION to your tenant's data region (e.g. de, uk, americas). SCM returns an empty list for a wrong region.");
    return { "X-PANW-Region": region };
  };

  const search = (options: Filters, page: number, size: number) => {
    const rules: Item[] = [];
    if (options.status !== "any") rules.push({ property: "status", operator: "in", values: [options.status] });
    if (options.severity?.length) rules.push({ property: "severity", operator: "in", values: options.severity });
    if (options.product?.length) rules.push({ property: "product", operator: "in", values: options.product });
    if (options.code) rules.push({ property: "code", operator: "in", values: [options.code] });
    if (options.raised_last_days) rules.push({ property: "raised_time", operator: "last_n_days", values: [options.raised_last_days] });
    return client.search(
      "incidents",
      { filter: { rules }, pagination: { page_size: size, page_number: page, order_by: [{ property: "updated_time", order: "desc" }] } },
      { headers: headers() },
    ) as Promise<SearchResult>;
  };

  readTool(
    context,
    "summarize_incidents",
    "Summarize Incidents",
    "Counts SCM incidents by code, severity and product, with one example title each. Start here: there can be hundreds of open incidents, mostly posture findings. Pass a code to list_incidents for the details.",
    filters,
    async (options) => {
      const first = await search(options, 1, SUMMARY_PAGE);
      const { total_count, page_count } = first.header.pagination;
      const pages = Array.from({ length: Math.min(page_count, SUMMARY_MAX_PAGES) - 1 }, (_, index) => index + 2);
      const incidents = [...first.data];
      for (let i = 0; i < pages.length; i += 5) {
        const batch = await Promise.all(pages.slice(i, i + 5).map((page) => search(options, page, SUMMARY_PAGE)));
        incidents.push(...batch.flatMap((result) => result.data));
      }
      const groups = new Map<string, { code: unknown; severity: unknown; product: unknown; count: number; latest?: string; example: unknown }>();
      for (const { code, title, severity, product, updated_time } of incidents) {
        const key = JSON.stringify([code, severity, product]);
        const group = groups.get(key) ?? { code, severity, product, count: 0, latest: time(updated_time), example: title };
        group.count++;
        groups.set(key, group);
      }
      const order = (severity: unknown) => SEVERITIES.indexOf(severity as (typeof SEVERITIES)[number]);
      return {
        region,
        total: total_count,
        ...(incidents.length < total_count ? { counted: incidents.length } : {}),
        groups: [...groups.values()].sort((a, b) => order(a.severity) - order(b.severity) || b.count - a.count),
      };
    },
  );

  readTool(
    context,
    "list_incidents",
    "List Incidents",
    "SCM incidents, most recently updated first, with the objects they affect. Use get_incident for the description and remediation.",
    { ...filters, page: z.number().int().min(1).default(1), page_size: z.number().int().min(1).max(100).default(20) },
    async ({ page, page_size, ...options }) => {
      const { header, data } = await search(options, page, page_size);
      return {
        region,
        total: header.pagination.total_count,
        ...(page < header.pagination.page_count ? { next_page: page + 1 } : {}),
        items: data.map((incident) => ({
          incident_id: incident.incident_id,
          title: incident.title,
          code: incident.code,
          severity: incident.severity,
          status: incident.status,
          product: incident.product,
          category: incident.category,
          raised: time(incident.raised_time),
          updated: time(incident.updated_time),
          cleared: time(incident.cleared_time),
          acknowledged: incident.acknowledged,
          affected: affected(incident),
        })),
      };
    },
  );

  readTool(
    context,
    "get_incident",
    "Get Incident",
    "Description, evidence, remediation and related alerts of one incident.",
    { incident_id: z.string().regex(/^[A-Za-z0-9_-]+$/).describe("incident_id from list_incidents") },
    async ({ incident_id }) => {
      const body = (await client.get(`/incidents/v1/details/${incident_id}`, {}, { headers: headers() })) as { data?: Item[] } | Item;
      const incident = "header" in body || Array.isArray(body.data) ? (body.data as Item[] | undefined)?.[0] : body;
      if (!incident) throw new Error(`Incident ${incident_id} was not found in region "${region}".`);
      return prune(incident);
    },
  );
}
