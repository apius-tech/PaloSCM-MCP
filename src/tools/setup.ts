import { z } from "zod";
import type { Item } from "../api/client.js";
import { page, paging, readTool, type Context } from "./shared.js";

export function registerSetupTools(context: Context): void {
  const { client } = context;

  readTool(context, "list_folders", "List Folders", "Folder hierarchy. Configuration in a parent folder is inherited by everything below it.", {}, async () =>
    (await client.list("/config/setup/v1/folders")).map(({ name, display_name, parent, type }) => ({ name, display_name, parent, type })),
  );

  readTool(
    context,
    "list_devices",
    "List Firewalls",
    "Firewalls managed by SCM: folder, IP, connection, PAN-OS version and HA state.",
    { include_licenses: z.boolean().default(false).describe("Add licence names and expiry dates") },
    async ({ include_licenses }) =>
      (await client.list("/config/setup/v1/devices")).map((device) => ({
        hostname: device.hostname,
        serial: device.name,
        folder: device.folder,
        model: device.model,
        ip_address: device.ip_address,
        connected: device.is_connected,
        software_version: device.software_version,
        ha_state: device.ha_state,
        ha_peer_serial: device.ha_peer_serial,
        ...(include_licenses
          ? {
              licenses: ((device.installed_licenses ?? device.available_licensess ?? []) as Item[]).map(
                ({ feature, expires, expired }) => ({ feature, expires, expired }),
              ),
            }
          : {}),
      })),
  );

  readTool(context, "list_snippets", "List Snippets", "Configuration snippets and the folders they are attached to.", { filter: paging.filter, limit: paging.limit, offset: paging.offset }, async (options) =>
    page(await client.list("/config/setup/v1/snippets"), { own_only: false, names_only: false, ...options }),
  );
}
