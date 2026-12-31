import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ScmClient } from "./api/client.js";
import { Locations } from "./api/locations.js";
import { PendingChanges } from "./api/pending.js";
import { Transport } from "./api/transport.js";
import { Region } from "./api/region.js";
import { loadRegion } from "./config.js";
import { registerConfigTools } from "./tools/config.js";
import { registerIncidentTools } from "./tools/incidents.js";
import { registerLiveTools } from "./tools/live.js";
import { registerLoggingTools } from "./tools/logging.js";
import { registerLogTools } from "./tools/logs.js";
import { registerOperationsTools } from "./tools/operations.js";
import { registerPostureTools } from "./tools/posture.js";
import { registerSearchTools } from "./tools/search.js";
import { registerSetupTools } from "./tools/setup.js";
import { INSTRUCTIONS, registerStartTools } from "./tools/start.js";
import { Plans } from "./write/plans.js";
import { registerWriteTools } from "./write/tools.js";
import { ScmWriter } from "./write/writer.js";

export const VERSION = "4.3.0";

interface Settings {
  client: ScmClient;
  /** Overrides the detected region. */
  region?: string;
  writer: ScmWriter;
}

function fromEnvironment(): Settings {
  const transport = new Transport();
  return {
    client: new ScmClient(transport),
    region: loadRegion(),
    writer: new ScmWriter(transport),
  };
}

export function createServer({ client, region: configured, writer }: Settings = fromEnvironment()): McpServer {
  const server = new McpServer({ name: "apius-scm", version: VERSION }, { instructions: INSTRUCTIONS });
  const region = new Region(client, configured);
  const context = { server, client, locations: new Locations(client), pending: new PendingChanges(client, region), region };
  registerStartTools(context);
  registerSetupTools(context);
  registerConfigTools(context);
  registerSearchTools(context);
  registerLoggingTools(context);
  registerOperationsTools(context);
  registerLiveTools(context);
  registerIncidentTools(context);
  registerPostureTools(context);
  registerLogTools(context);
  registerWriteTools(context, new Plans(server, writer));
  return server;
}
