import { z } from "zod";
import type { Item } from "../api/client.js";
import { location, page, paging, readTool, type Context } from "./shared.js";

const CLEANUP = "/posture/config-cleanup/v1/zerohit-rules";
const OPTIMIZER = "/posture/policy-optimizer/v1/security-rules";
// The two APIs name the same manager differently.
const CLEANUP_MANAGER = "SCM";
const OPTIMIZER_MANAGER = "cloud_managed";
const PAGE_SIZE = 200;

const optionalLocation = location
  .optional()
  .describe("Folder or firewall (its folder is used). Only rules defined directly in that folder are listed; omit for all folders.");
const listing = { filter: paging.filter, names_only: paging.names_only, limit: paging.limit, offset: paging.offset };

export function registerPostureTools(context: Context): void {
  const { client, locations } = context;
  const folderOf = async (input?: string) => (input === undefined ? undefined : (await locations.resolve(input)).folder);

  readTool(
    context,
    "get_zero_hit_rules",
    "Get Zero-Hit Rules",
    "Security rules without any traffic hits (Config Cleanup), longest unused first. Hits are counted since created_time, which is the import date for rules migrated to SCM, so a low days_with_zero_hits proves little. Never propose removing a rule on this alone.",
    {
      location: optionalLocation,
      min_days: z.number().int().min(0).default(0).describe("Only rules with no hits for at least this many days"),
      ...listing,
    },
    async ({ location: input, min_days, ...options }) => {
      const query = { manager_hostname: CLEANUP_MANAGER, location: await folderOf(input) };
      const rules: Item[] = [];
      let analyzed: unknown;
      for (;;) {
        const { result } = (await client.get(CLEANUP, { ...query, limit: PAGE_SIZE, offset: rules.length })) as {
          result: { status: string; data?: Item[] | null; total: number; lastAnalysisTime?: string };
        };
        if (result.status !== "success") throw new Error(`Config Cleanup analysis is not ready (status: ${result.status}). Try again later.`);
        analyzed = result.lastAnalysisTime;
        rules.push(...(result.data ?? []));
        if (!result.data?.length || rules.length >= result.total) break;
      }
      const days = (rule: Item) => Number(rule.days_with_zero_hits ?? 0);
      const shown = rules
        .filter((rule) => days(rule) >= min_days)
        .sort((a, b) => days(b) - days(a))
        .map(({ location: folder, ...rule }) => ({ ...rule, folder }));
      return { last_analysis: analyzed, ...page(shown, { ...options, own_only: false }) };
    },
  );

  readTool(
    context,
    "list_optimizable_rules",
    "List Optimizable Rules",
    "Overly broad security rules analysed by Policy Optimizer, with traffic and session counts, busiest first. This list can't tell whether a rule has recommendations: check with get_rule_recommendations.",
    { location: optionalLocation, ...listing },
    async ({ location: input, ...options }) => {
      const rules = await client.list(OPTIMIZER, { manager_hostname: OPTIMIZER_MANAGER, location: await folderOf(input) });
      const shown = rules
        .sort((a, b) => Number(b.sessions ?? 0) - Number(a.sessions ?? 0))
        // recommendation_count is always 0 in the list, even for rules that have some.
        .map(({ location: folder, recommendation_count, manager_hostname, platform, ...rule }) => ({ ...rule, folder }));
      if (!options.names_only) return page(shown, { ...options, own_only: false });
      const { items, ...rest } = page(shown, { ...options, names_only: false, own_only: false });
      return { ...rest, items: items.map(({ id, name, folder }: Item) => ({ id, name, folder })) };
    },
  );

  readTool(
    context,
    "get_rule_recommendations",
    "Get Rule Recommendations",
    "Narrower rules that Policy Optimizer proposes in place of one broad rule, based on observed traffic. Traffic outside the analysed period is not covered.",
    { rule_id: z.uuid().describe("id from list_optimizable_rules") },
    ({ rule_id }) => client.get(`${OPTIMIZER}/${rule_id}`, { manager_hostname: OPTIMIZER_MANAGER }),
  );
}
