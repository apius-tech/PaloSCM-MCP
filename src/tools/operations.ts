import { z } from "zod";
import type { Item } from "../api/client.js";
import { readTool, type Context } from "./shared.js";

const limit = z.number().int().min(1).max(200).default(20);
const offset = z.number().int().min(0).default(0);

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
  readTool(context, "get_running_versions", "Get Running Versions", "Configuration version each firewall is running now. A firewall behind the others has missed a push.", {}, () =>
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
