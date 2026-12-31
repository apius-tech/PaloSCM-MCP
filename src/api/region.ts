import { parseRegion } from "../config.js";
import type { Item, ScmClient } from "./client.js";

type App = "strata_cloud_manager" | "logging_service";
const INSTANCES = "/subscription/v1/instances";

/**
 * Data region of the tenant, e.g. "de". SCM answers a wrong region with empty results, not an
 * error, so it is never guessed: it comes from SCM_REGION or from the tenant's own SCM instance.
 */
export class Region {
  private readonly detected = new Map<App, Promise<string>>();

  constructor(
    private readonly client: ScmClient,
    private readonly configured?: string,
  ) {}

  /** Region of SCM itself, or of another app of the tenant. */
  get(app: App = "strata_cloud_manager"): Promise<string> {
    if (this.configured) return Promise.resolve(this.configured);
    let region = this.detected.get(app);
    if (!region) {
      region = this.detect(app).catch((error: unknown) => {
        this.detected.delete(app); // let the next call retry
        throw new Error(`Could not detect the tenant's region (${error instanceof Error ? error.message : error}). Set SCM_REGION, e.g. to de, uk or americas.`);
      });
      this.detected.set(app, region);
    }
    return region;
  }

  private async detect(app: App): Promise<string> {
    // This endpoint answers HTTP 415 to clients that accept Brotli, as fetch does by default.
    const instances = (await this.client.get(INSTANCES, {}, { host: "sase", headers: { "Accept-Encoding": "gzip" } })) as Item[] | null;
    if (!Array.isArray(instances)) throw new Error("unexpected answer");
    // Other apps of the same tenant, such as DLP, can run in another region.
    const regions = new Set(instances.filter(({ app_id }) => app_id === app).map(({ region }) => region));
    const [region] = regions;
    if (regions.size !== 1 || typeof region !== "string") throw new Error(`${regions.size} regions found`);
    const parsed = parseRegion(region);
    if (!parsed) throw new Error("empty region");
    return parsed;
  }
}
