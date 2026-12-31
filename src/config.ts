import { execFile } from "node:child_process";
import { delimiter } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

/** A setting, or "" when it is missing. Some clients pass the placeholder of an empty field, e.g. "${user_config.region}". */
function setting(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name]?.trim() ?? "";
  return /^\$\{[^}]*\}$/.test(value) ? "" : value;
}

export interface Credentials {
  tsgId: string;
  clientId: string;
  clientSecret: string;
}

/** SCM answers a wrong region with empty results, not an error, so there is no default. */
export function loadRegion(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const region = setting(env, "SCM_REGION").toLowerCase();
  if (!region) return undefined;
  if (!/^[a-z][a-z-]*$/.test(region)) throw new Error("SCM_REGION must be a region name such as de or americas.");
  return region;
}

// Apps started from the macOS desktop don't have Homebrew in PATH, where `op` usually is.
const PATH = [process.env.PATH, ...(process.platform === "darwin" ? ["/opt/homebrew/bin", "/usr/local/bin"] : [])].filter(Boolean).join(delimiter);

const KEYCHAIN_SERVICE = "PaloSCM-MCP";

async function readSecret(command: string, args: string[]): Promise<string> {
  try {
    const { stdout } = await run(command, args, { timeout: 30_000, env: { ...process.env, PATH } });
    return stdout.trim();
  } catch {
    // The original error can echo the command line; keep the message generic.
    return "";
  }
}

/** Secret source, in order: SCM_CLIENT_SECRET, SCM_SECRET_OP_REF (1Password), macOS keychain. */
export async function loadCredentials(env: NodeJS.ProcessEnv = process.env): Promise<Credentials> {
  const tsgId = setting(env, "SCM_TSG_ID");
  const clientId = setting(env, "SCM_CLIENT_ID");
  if (!/^\d+$/.test(tsgId)) throw new Error("SCM_TSG_ID is missing or not a number.");
  if (!clientId) throw new Error("SCM_CLIENT_ID is missing.");

  let clientSecret = setting(env, "SCM_CLIENT_SECRET");
  const opRef = setting(env, "SCM_SECRET_OP_REF");
  if (!clientSecret && opRef) {
    if (!opRef.startsWith("op://")) throw new Error("SCM_SECRET_OP_REF must start with op://");
    clientSecret = await readSecret("op", ["read", opRef]);
    if (!clientSecret) throw new Error("Could not read the client secret from 1Password. Unlock 1Password (approve its prompt) and try again.");
  }
  if (!clientSecret && process.platform === "darwin") {
    clientSecret = await readSecret("security", ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", clientId, "-w"]);
  }
  if (!clientSecret) {
    throw new Error(`No client secret: set SCM_CLIENT_SECRET or SCM_SECRET_OP_REF, or add a "${KEYCHAIN_SERVICE}" keychain item.`);
  }
  return { tsgId, clientId, clientSecret };
}
