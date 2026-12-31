import type { Item, Query, ScmClient } from "./client.js";

const CACHE_MS = 5 * 60_000;

export interface Location {
  /** Folder name, or the firewall's serial number. */
  name: string;
  /** The folder itself, or the folder the firewall sits in. */
  folder: string;
  query: Query;
}

/**
 * Turns what a person types into an API scope. SCM answers an unknown folder with
 * an empty list instead of an error, so names must be checked before any query.
 */
export class Locations {
  private cache?: { at: number; folders: Item[]; devices: Item[] };

  constructor(private readonly client: ScmClient) {}

  private async load() {
    if (!this.cache || Date.now() - this.cache.at > CACHE_MS) {
      const [folders, devices] = await Promise.all([
        this.client.list("/config/setup/v1/folders"),
        this.client.list("/config/setup/v1/devices"),
      ]);
      this.cache = { at: Date.now(), folders, devices };
    }
    return this.cache;
  }

  async isKnown(folder: string): Promise<boolean> {
    return (await this.load()).folders.some(({ name }) => name === folder);
  }

  /** The folder and everything below it. */
  async subtree(folder: string): Promise<Set<string>> {
    const { folders } = await this.load();
    const below = new Set([folder]);
    for (let grown = true; grown; ) {
      grown = false;
      for (const { name, parent } of folders) {
        if (below.has(String(parent)) && !below.has(String(name))) {
          below.add(String(name));
          grown = true;
        }
      }
    }
    return below;
  }

  /** Folders (not firewalls) in the subtree, starting with the folder itself. */
  async foldersUnder(folder: string): Promise<string[]> {
    const [below, { folders }] = await Promise.all([this.subtree(folder), this.load()]);
    const firewalls = new Set(folders.filter(({ type }) => type === "on-prem").map(({ name }) => String(name)));
    return [...below].filter((name) => !firewalls.has(name));
  }

  /** Firewalls that inherit configuration from this folder, at any depth. */
  async firewallsUnder(folder: string): Promise<string[]> {
    return (await this.devicesUnder(folder)).map((device) => String(device.hostname ?? device.name));
  }

  async serialsUnder(folder: string): Promise<string[]> {
    return (await this.devicesUnder(folder)).map((device) => String(device.name));
  }

  private async devicesUnder(folder: string): Promise<Item[]> {
    const [below, { devices }] = await Promise.all([this.subtree(folder), this.load()]);
    return devices.filter((device) => below.has(String(device.folder)));
  }

  async resolve(input: string): Promise<Location> {
    const wanted = input.trim().toLowerCase();
    const matches = (...values: unknown[]) => values.some((value) => typeof value === "string" && value.toLowerCase() === wanted);
    const { folders, devices } = await this.load();

    const containers = folders.filter((folder) => folder.type !== "on-prem");
    const folder = containers.find((f) => matches(f.name)) ?? containers.find((f) => matches(f.display_name));
    if (folder) return { name: String(folder.name), folder: String(folder.name), query: { folder: String(folder.name) } };

    const found = devices.filter((device) => matches(device.name, device.hostname, device.display_name));
    if (found.length === 1) {
      const [{ name, folder: parent }] = found;
      return { name: String(name), folder: String(parent), query: { device: String(name) } };
    }

    const names = (items: Item[]) => items.map((item) => `${item.hostname} (${item.name})`).join(", ");
    if (found.length > 1) throw new Error(`"${input}" matches several firewalls: ${names(found)}. Use the hostname or serial number.`);
    throw new Error(
      `Unknown folder or firewall "${input}". Folders: ${containers.map((f) => f.name).join(", ")}. Firewalls: ${names(devices)}.`,
    );
  }
}
