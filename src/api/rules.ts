import type { Item, Query, ScmClient } from "./client.js";
import { RULEBASES } from "./resources.js";

export type Rulebase = keyof typeof RULEBASES;

/**
 * Every rule of a rulebase in evaluation order. A folder needs one query per
 * position; a firewall query ignores `position` and returns the whole rulebase,
 * so asking twice would duplicate every rule.
 */
export async function fetchRules(client: ScmClient, rulebase: Rulebase, scope: Query): Promise<Item[]> {
  const path = RULEBASES[rulebase];
  const load = async (position: "pre" | "post") =>
    (await client.list(path, { ...scope, position })).map((rule) => ({ position, ...rule }));
  const rules = scope.device ? await load("pre") : (await Promise.all([load("pre"), load("post")])).flat();
  return rules.map((rule, index) => ({ order: index + 1, ...rule }));
}
