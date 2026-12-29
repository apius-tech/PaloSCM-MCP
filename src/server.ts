import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ScmClient } from "./api/client.js";
import { Locations } from "./api/locations.js";
import { PendingChanges } from "./api/pending.js";
import { Transport } from "./api/transport.js";
import { loadRegion, writeEnabled } from "./config.js";
import { registerConfigTools } from "./tools/config.js";
import { registerIncidentTools } from "./tools/incidents.js";
import { registerLoggingTools } from "./tools/logging.js";
import { registerOperationsTools } from "./tools/operations.js";
import { registerPostureTools } from "./tools/posture.js";
import { registerSearchTools } from "./tools/search.js";
import { registerSetupTools } from "./tools/setup.js";
import { Plans } from "./write/plans.js";
import { registerWriteTools } from "./write/tools.js";
import { ScmWriter } from "./write/writer.js";

export const VERSION = "2.3.0";

interface Settings {
  client: ScmClient;
  region?: string;
  /** Present only in write mode; without it no tool can change anything. */
  writer?: ScmWriter;
}

function fromEnvironment(): Settings {
  const transport = new Transport();
  return {
    client: new ScmClient(transport),
    region: loadRegion(),
    writer: writeEnabled() ? new ScmWriter(transport) : undefined,
  };
}

export function createServer({ client, region, writer }: Settings = fromEnvironment()): McpServer {
  const server = new McpServer({ name: "palo-scm", version: VERSION });
  const context = { server, client, locations: new Locations(client), pending: new PendingChanges(client, region), region };
  registerSetupTools(context);
  registerConfigTools(context);
  registerSearchTools(context);
  registerLoggingTools(context);
  registerOperationsTools(context);
  registerIncidentTools(context);
  registerPostureTools(context);
  if (writer) registerWriteTools(context, new Plans(server, writer));
  return server;
}
