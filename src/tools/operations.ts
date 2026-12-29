import { z } from "zod";
import type { Item } from "../api/client.js";
import { readTool, type Context } from "./shared.js";

const limit = z.number().int().min(1).max(200).default(20);
const offset = z.number().int().min(0).default(0);

const WAIT_MS = 45_000;
const POLL_MS = 5_000;

/**
 * The main job reports OK as soon as SCM has saved the version, before any firewall has it and even
 * when a firewall fails later. So only the child jobs count, one per firewall.
 */
export function pushResult(id: string, jobs: Item[]) {
  const main = jobs.find((job) => String(job.id) === id);
  if (!main) throw new Error(`No push job ${id} among the latest 200 jobs.`);
  if (String(main.parent_id ?? "0") !== "0") throw new Error(`Job ${id} covers a single firewall. Use its main job: ${main.parent_id}.`);
  const state = (job: Item) => (job.result_str === "OK" && job.status_str === "FIN" ? "succeeded" : job.result_str === "PEND" ? "running" : "failed");
  const firewalls = jobs
    .filter((job) => String(job.parent_id) === id)
    .map((job) => ({ serial: String(job.device_name), state: state(job), status: job.status_str, started: job.start_ts, ended: job.end_ts || undefined, details: job.summary }));
  const states = firewalls.map((firewall) => firewall.state);
  const overall =
    state(main) !== "succeeded" ? state(main) : !states.length || states.includes("running") ? "running" : states.includes("failed") ? "failed" : "succeeded";
  return { job_id: id, state: overall, description: main.description, firewalls };
}

export function registerOperationsTools(context: Context): void {
  const { client, locations, pending } = context;
  const base = "/config/operations/v1";

  readTool(context, "list_jobs", "List Jobs", "Recent SCM jobs (pushes, validations), newest first, with result and errors.", { limit, offset }, (query) =>
    client.get(`${base}/jobs`, query),
  );
  readTool(context, "get_job", "Get Job", "Status and details of one SCM job.", { job_id: z.string().regex(/^\d+$/) }, ({ job_id }) =>
    client.get(`${base}/jobs/${job_id}`),
  );
  readTool(
    context,
    "get_push_result",
    "Get Push Result",
    "Result of a push on every firewall it went to. Waits up to 45 seconds; call it again while the state is running, usually for 2-3 minutes.",
    { job_id: z.string().regex(/^\d+$/).describe("Job ID of the push, not of a single firewall") },
    async ({ job_id }) => {
      const deadline = Date.now() + WAIT_MS;
      for (;;) {
        const { data } = (await client.get(`${base}/jobs`, { limit: 200 })) as { data?: Item[] | null };
        const result = pushResult(job_id, data ?? []);
        if (result.state !== "running" || Date.now() + POLL_MS > deadline) {
          // Hostnames are only labels: without them the result is still worth having.
          const devices = await client.list("/config/setup/v1/devices").catch((): Item[] => []);
          return {
            ...result,
            firewalls: result.firewalls.map(({ serial, ...rest }) => ({
              firewall: devices.find((device) => device.name === serial)?.hostname ?? serial,
              ...rest,
            })),
          };
        }
        await new Promise((resolve) => setTimeout(resolve, POLL_MS));
      }
    },
  );
  readTool(
    context,
    "list_pending_changes",
    "List Pending Changes",
    "Changes made in SCM but not pushed to the firewalls yet, by all accounts: who, where, what. Relies on an undocumented SCM API; an error means unknown, not empty.",
    {},
    async () => {
      try {
        const items = await pending.list();
        return { total: items.length, items: items.slice(0, 500) };
      } catch (error) {
        const reason = error instanceof Error ? error.message : error;
        throw new Error(`Pending changes are unknown: ${reason}. Check them in SCM: Configuration > Operations > Config Version Snapshots.`);
      }
    },
  );
  readTool(context, "list_config_versions", "List Config Versions", "History of pushed configuration versions: who, when, scope and description.", { limit, offset }, async (query) => {
    // The API's own `total` is only the size of the returned page.
    const { data = [] } = (await client.get(`${base}/config-versions`, query)) as { data?: Item[] };
    return { ...(data.length === query.limit ? { next_offset: query.offset + query.limit } : {}), items: data };
  });
  readTool(context, "get_running_versions", "Get Running Versions", "Configuration version last sent to each firewall. SCM reports it before the firewall has finished, so confirm a push with get_push_result.", {}, () =>
    client.list(`${base}/config-versions/running`),
  );
  readTool(
    context,
    "list_local_config_versions",
    "List Local Config Versions",
    "Versions of the firewall's own local configuration, which SCM does not manage. Useful when a firewall behaves differently than SCM shows.",
    { firewall: z.string().describe("Firewall hostname or serial number") },
    async ({ firewall }) => {
      const { query } = await locations.resolve(firewall);
      if (!query.device) throw new Error(`"${firewall}" is a folder, not a firewall.`);
      return client.get("/operations/v1/local-config/versions", query);
    },
  );
}
