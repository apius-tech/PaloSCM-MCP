import { execFile } from "node:child_process";
import { delimiter } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

/** The settings need attention. `missing` means nothing has been set up yet. */
export class ConfigError extends Error {
  constructor(message: string, readonly missing = false) {
    super(message);
  }
}
const NEXT = "Call get_started for the steps.";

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

export function parseRegion(value: string): string | undefined {
  const region = value.trim().toLowerCase();
  if (!region) return undefined;
  if (!/^[a-z][a-z-]*$/.test(region)) throw new Error("SCM_REGION must be a region name such as de or americas.");
  return region;
}

/** Overrides the region that SCM reports for the tenant. */
export function loadRegion(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return parseRegion(setting(env, "SCM_REGION"));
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

/**
 * The TSG ID is part of the client ID; SCM_TSG_ID is only needed to work in another tenant.
 * Secret source, in order: SCM_CLIENT_SECRET (the secret or an op:// reference), SCM_SECRET_OP_REF, macOS keychain.
 */
export async function loadCredentials(env: NodeJS.ProcessEnv = process.env): Promise<Credentials> {
  const clientId = setting(env, "SCM_CLIENT_ID");
  if (!clientId) throw new ConfigError(`The client ID (SCM_CLIENT_ID) is missing. ${NEXT}`, true);
  const tsgId = setting(env, "SCM_TSG_ID") || (/@(\d+)\.iam\.panserviceaccount\.com$/.exec(clientId)?.[1] ?? "");
  if (!/^\d+$/.test(tsgId)) throw new ConfigError(`The client ID (SCM_CLIENT_ID) must look like name@1234567890.iam.panserviceaccount.com. Copy it whole from SCM, or set SCM_TSG_ID to the number of the tenant. ${NEXT}`);

  let clientSecret = setting(env, "SCM_CLIENT_SECRET");
  let opRef = setting(env, "SCM_SECRET_OP_REF");
  if (clientSecret.startsWith("op://")) [opRef, clientSecret] = [clientSecret, ""];
  if (!clientSecret && opRef) {
    if (!opRef.startsWith("op://")) throw new ConfigError("SCM_SECRET_OP_REF must start with op://");
    clientSecret = await readSecret("op", ["read", opRef]);
    if (!clientSecret) throw new ConfigError("Could not read the client secret from 1Password. Unlock 1Password (approve its prompt) and try again.");
  }
  if (!clientSecret && process.platform === "darwin") {
    clientSecret = await readSecret("security", ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", clientId, "-w"]);
  }
  if (!clientSecret) {
    throw new ConfigError(`The client secret (SCM_CLIENT_SECRET) is missing. ${NEXT}`);
  }
  return { tsgId, clientId, clientSecret };
}
