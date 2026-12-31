import type { Item } from "../api/client.js";
import type { Transport } from "../api/transport.js";

/** The only resources that can be changed. Add one here deliberately, with its own plan tool. */
const WRITABLE = {
  address: "/config/objects/v1/addresses",
  "address-group": "/config/objects/v1/address-groups",
  service: "/config/objects/v1/services",
  "service-group": "/config/objects/v1/service-groups",
  tag: "/config/objects/v1/tags",
  "security-rule": "/config/security/v1/security-rules",
  "nat-rule": "/config/network/v1/nat-rules",
  "decryption-rule": "/config/security/v1/decryption-rules",
  "pbf-rule": "/config/network/v1/pbf-rules",
} as const;
export type Resource = keyof typeof WRITABLE;
/** SCM can't move NAT and PBF rules. */
export type Movable = "security-rule" | "decryption-rule";

export interface Placement {
  destination: "top" | "bottom" | "before" | "after";
  destination_rule?: string;
}

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

function itemPath(resource: Resource, id: string): string {
  if (!UUID.test(id)) throw new Error(`Refused invalid ${resource} id: ${id}`);
  return `${WRITABLE[resource]}/${id}`;
}

/** Changes SCM. Only `Plans.apply` may use it, after the user has confirmed the exact change. */
export class ScmWriter {
  constructor(private readonly transport: Transport) {}

  private send(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown, query = {}): Promise<unknown> {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    // Reads mask secrets as "***"; writing that back would destroy the real value.
    if (payload?.includes('"***"')) throw new Error("Refused to write a masked secret back to SCM.");
    return this.transport.send(method, path, { query, body: payload, mutates: true });
  }

  async create(resource: Resource, body: Item, position?: string): Promise<Item> {
    return (await this.send("POST", WRITABLE[resource], body, { position })) as Item;
  }

  async update(resource: Resource, id: string, body: Item): Promise<void> {
    await this.send("PUT", itemPath(resource, id), body);
  }

  async remove(resource: Resource, id: string): Promise<void> {
    await this.send("DELETE", itemPath(resource, id));
  }

  async moveRule(resource: Movable, id: string, rulebase: string, placement: Placement): Promise<void> {
    await this.send("POST", `${itemPath(resource, id)}:move`, { ...placement, rulebase });
  }

  /** The service account, whose changes a push covers. */
  account(): Promise<string> {
    return this.transport.account();
  }

  /** Pushes only changes made by this service account; without `admin` SCM would push everyone's. */
  async push(folders: string[], description: string): Promise<Item> {
    const admin = [await this.account()];
    return (await this.send("POST", "/config/operations/v1/config-versions/candidate:push", { folders, description, admin })) as Item;
  }
}
