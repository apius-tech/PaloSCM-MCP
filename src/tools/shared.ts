import type { Region } from "../api/region.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Item, ScmClient } from "../api/client.js";
import type { Location, Locations } from "../api/locations.js";
import type { PendingChanges } from "../api/pending.js";

export interface Context {
  server: McpServer;
  client: ScmClient;
  locations: Locations;
  pending: PendingChanges;
  /** Data region of the tenant, e.g. "de". */
  region: Region;
}

export const location = z.string().min(1).describe('Folder (e.g. "Branch-FW", "All") or firewall hostname/serial. Results include inherited items.');

export const paging = {
  filter: z.string().optional().describe("Keep only items containing this text anywhere (case-insensitive)"),
  own_only: z.boolean().default(false).describe("Only items defined in this folder itself (for a firewall: in its folder), without inherited ones"),
  names_only: z.boolean().default(false).describe("Return only names and where each item is defined"),
  limit: z.number().int().min(1).max(500).default(50),
  offset: z.number().int().min(0).default(0),
};

export interface PageOptions {
  filter?: string;
  own_only: boolean;
  names_only: boolean;
  limit: number;
  offset: number;
}

export function page(items: Item[], options: PageOptions, scope?: Location) {
  const text = options.filter?.toLowerCase();
  const matching = items.filter(
    (item) =>
      (!options.own_only || (!item.snippet && (item.folder === scope?.folder || item.device === scope?.name))) &&
      (!text || JSON.stringify(item).toLowerCase().includes(text)),
  );
  const end = options.offset + options.limit;
  const shown = matching.slice(options.offset, end);
  return {
    total: matching.length,
    ...(end < matching.length ? { next_offset: end } : {}),
    items: options.names_only ? shown.map(({ name, folder, snippet, device }) => ({ name, folder, snippet, device })) : shown,
  };
}

interface Hints {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
}

/** Registers a tool; errors become tool errors instead of crashing the server. */
export function registerTool<Shape extends z.ZodRawShape>(
  { server }: Context,
  name: string,
  title: string,
  description: string,
  shape: Shape,
  hints: Hints,
  handler: (args: z.infer<z.ZodObject<Shape>>) => Promise<unknown>,
): void {
  const callback = async (args: unknown) => {
    try {
      const result = await handler(args as z.infer<z.ZodObject<Shape>>);
      return { content: [{ type: "text" as const, text: JSON.stringify(result) }] };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return { isError: true, content: [{ type: "text" as const, text: `Error: ${message}` }] };
    }
  };
  server.registerTool(
    name,
    { title, description, inputSchema: z.object(shape), annotations: { title, ...hints, openWorldHint: true } },
    callback as never,
  );
}

export function readTool<Shape extends z.ZodRawShape>(
  context: Context,
  name: string,
  title: string,
  description: string,
  shape: Shape,
  handler: (args: z.infer<z.ZodObject<Shape>>) => Promise<unknown>,
): void {
  registerTool(context, name, title, `[READ-ONLY] ${description}`, shape, { readOnlyHint: true, destructiveHint: false, idempotentHint: true }, handler);
}
