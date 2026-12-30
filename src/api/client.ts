import { Transport, type Item, type Options, type Query } from "./transport.js";

export type { Item, Query } from "./transport.js";

const PAGE_SIZE = 1000;
const READ_PATH = /^(\/(v\d+\.\d+|[A-Za-z0-9_-]+))+$/;

/**
 * Searches that the API only offers as POST. Each one is a fixed path that reads
 * data; callers pick a name and can never supply a path of their own.
 */
const SEARCHES = {
  incidents: "/incidents/v1/search",
  // These start a show command on a firewall; the answer is read from its job.
  routes: "/operations/v1/jobs/route-table",
  interfaces: "/operations/v1/jobs/device-interfaces",
} as const;

/**
 * Read-only SCM client. It can send GET to any resource and POST only to the fixed
 * paths in SEARCHES. Keep it that way: every write goes through ScmWriter.
 */
export class ScmClient {
  constructor(private readonly transport = new Transport()) {}

  /** GET one resource. Secrets in the response are already masked. */
  get(path: string, query: Query = {}, options: Options = {}): Promise<unknown> {
    if (!READ_PATH.test(path)) return Promise.reject(new Error(`Refused unsafe API path: ${path}`));
    return this.transport.send("GET", path, { ...options, query });
  }

  /** Runs one of the allowed POST searches. */
  search(name: keyof typeof SEARCHES, body: unknown, options: Options = {}): Promise<unknown> {
    if (!Object.hasOwn(SEARCHES, name)) return Promise.reject(new Error(`Unknown search: ${name}`));
    return this.transport.send("POST", SEARCHES[name], { ...options, body: JSON.stringify(body) });
  }

  /** GET every page of a list endpoint. */
  async list(path: string, query: Query = {}): Promise<Item[]> {
    const items: Item[] = [];
    for (;;) {
      const body = (await this.get(path, { ...query, limit: PAGE_SIZE, offset: items.length })) as
        | Item[]
        | { data?: Item[] | null; total?: number };
      // Some endpoints ignore paging and answer with a bare array.
      if (Array.isArray(body)) return body;
      const page = body.data ?? [];
      items.push(...page);
      // `total` alone can't be trusted: some endpoints report just the size of this page.
      if (page.length === 0 || (page.length < PAGE_SIZE && items.length >= (body.total ?? 0))) return items;
    }
  }
}
