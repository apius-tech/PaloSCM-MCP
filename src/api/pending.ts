import type { Item, ScmClient } from "./client.js";
import type { PanelHost } from "./transport.js";

const VERSIONS = "/config/operations/v1/config-versions";
const PANEL_VERSIONS = "/api/sase/config/v1.0/audit/config-versions";
const PANEL_HOSTS = 20;
const TIMEOUT_MS = 10_000;

export interface PendingChange {
  account: string;
  /** Folder, or the serial number of a firewall, or the name of a snippet or global section. */
  location: string;
  operation: string;
  type: string;
  name: string;
  time?: string;
}

/**
 * Candidate changes nobody has pushed yet. The public API can't list them, so this reads the API
 * behind SCM's own "Config Version Snapshots" page. It is undocumented and may change without
 * notice: anything unexpected is an error, never an empty list.
 */
export class PendingChanges {
  private host?: PanelHost;

  constructor(
    private readonly client: ScmClient,
    private readonly region?: string,
  ) {}

  async list(): Promise<PendingChange[]> {
    if (!this.region) throw new Error("SCM_REGION is not set");
    const { data } = (await this.client.get(VERSIONS, { limit: 1 })) as { data?: Item[] };
    const latest = data?.[0];
    if (typeof latest?.id !== "number") throw new Error("SCM did not report its latest configuration version");
    // Checked every time: a host that doesn't know the latest version would answer for an older one.
    if (!this.host || !(await this.knows(this.host, latest).catch(() => false))) this.host = await this.findHost(latest, this.region);

    const answer = (await this.client.get(`${PANEL_VERSIONS}/compare/version`, { from: latest.id }, this.options(this.host))) as {
      result?: { "@status"?: unknown; result?: unknown };
    } | null;
    const result = answer?.result?.["@status"] === "success" ? answer.result.result : undefined;
    if (result === "No changes found") return [];
    const entry = (result as { entry?: unknown } | undefined)?.entry;
    const entries = Array.isArray(entry) ? entry : entry ? [entry] : [];
    if (!entries.length) throw new Error("SCM returned the pending changes in an unknown format");
    return entries.map(parse);
  }

  /** The panel of a tenant runs on one of several numbered hosts. The right one knows our latest version. */
  private findHost(latest: Item, region: string): Promise<PanelHost> {
    const attempts = Array.from({ length: PANEL_HOSTS }, async (_, index) => {
      const host: PanelHost = `panel-${index + 1}.${region}`;
      if (!(await this.knows(host, latest))) throw new Error("Not this tenant's host");
      return host;
    });
    return Promise.any(attempts).catch(() => {
      throw new Error("SCM's panel API did not answer");
    });
  }

  private async knows(host: PanelHost, latest: Item): Promise<boolean> {
    const fingerprint = (item?: Item) => JSON.stringify([item?.id, item?.date, item?.admin, item?.description]);
    const versions = await this.client.get(PANEL_VERSIONS, { limit: 1, offset: 0 }, this.options(host));
    return Array.isArray(versions) && fingerprint(versions[0]) === fingerprint(latest);
  }

  private readonly options = (host: PanelHost) => ({ host, timeoutMs: TIMEOUT_MS, retry: false });
}

function parse(entry: Item): PendingChange {
  const { admin, loc, operations, objecttype, objectname, timestamp } = entry;
  const fields = [admin, loc, operations, objecttype, objectname];
  if (!fields.every((field): field is string => typeof field === "string" && field !== "")) {
    throw new Error("SCM returned the pending changes in an unknown format");
  }
  const [account, location, operation, type, name] = fields;
  return { account, location, operation, type, name, ...(typeof timestamp === "string" ? { time: timestamp } : {}) };
}
