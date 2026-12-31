import { loadCredentials, type Credentials } from "../config.js";
import { redact } from "./redact.js";

const TOKEN_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token";
export const HOSTS = {
  strata: "https://api.strata.paloaltonetworks.com",
  sase: "https://api.sase.paloaltonetworks.com",
} as const;
/** One of the numbered hosts behind the SCM web panel, e.g. "panel-3.de". See pending.ts. */
export type PanelHost = `panel-${number}.${string}`;
/** The log API of a region, e.g. "logs-de". See tools/logs.ts. */
export type LogsHost = `logs-${string}`;
export type Host = keyof typeof HOSTS | PanelHost | LogsHost;

/** Regions that the log API names differently. */
const LOG_REGIONS: Record<string, string> = { americas: "us", europe: "eu" };

function origin(host: Host): string {
  if (Object.hasOwn(HOSTS, host)) return HOSTS[host as keyof typeof HOSTS];
  const [, logs] = /^logs-([a-z]{2,20})$/.exec(host) ?? [];
  if (logs) return `https://pa-${Object.hasOwn(LOG_REGIONS, logs) ? LOG_REGIONS[logs] : logs}01.api.prismaaccess.com`;
  const [, number, region] = /^panel-(\d{1,2})\.([a-z][a-z-]{0,30})$/.exec(host) ?? [];
  if (!region) throw new Error(`Unknown API host: ${host}`);
  return `https://paas-${number}.prod.${region}.panorama.paloaltonetworks.com`;
}

export type Query = Record<string, string | number | undefined>;
export type Item = Record<string, unknown>;

export interface Options {
  host?: Host;
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Set to false to fail on the first network error or 5xx. */
  retry?: boolean;
}

const TIMEOUT_MS = 30_000;
const RETRYABLE = new Set([429, 502, 503, 504]);
const SAFE_PATH = /^(\/(v\d+\.\d+|[A-Za-z0-9_-]+))+(:[a-z]+)?$/;

export type Method = "GET" | "POST" | "PUT" | "DELETE";

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function errorText(status: number, body: string): string {
  let detail = body.slice(0, 300);
  try {
    const json = JSON.parse(body);
    const first = json._errors?.[0];
    detail = [first?.message, first?.details?.errorType, json.error?.message, json.errorMessage]
      .filter((part) => typeof part === "string" && part)
      .join(" — ") || detail;
  } catch {
    // Not JSON: keep the start of the raw body.
  }
  const hint = status === 403 ? " (the service account's role doesn't allow this)" : "";
  return `SCM API returned HTTP ${status}${hint}: ${detail}`;
}

/** SCM answers a wrong ID or secret with 401, and a tenant the account doesn't belong to with 500. */
function loginError(status: number, tsgId: string): string {
  const reason =
    status === 401
      ? "SCM doesn't accept this client ID and secret. Copy both again; if the secret is lost, reset it in SCM."
      : status === 500
        ? `Probably the account has no access to tenant ${tsgId}. Check the number in the client ID or SCM_TSG_ID, and that the account has a role.`
        : "Try again in a moment.";
  return `SCM login failed (HTTP ${status}). ${reason} Call get_started for help.`;
}

/** OAuth login and HTTP. Tools never use it directly: they get ScmClient or ScmWriter. */
export class Transport {
  private credentials?: Promise<Credentials>;
  private token?: { value: string; expiresAt: number };
  private tokenRequest?: Promise<string>;

  constructor(
    private readonly load: () => Promise<Credentials> = () => loadCredentials(),
    private readonly retryDelayMs = 500,
  ) {}

  private async requestToken(): Promise<string> {
    this.credentials ??= this.load();
    let credentials: Credentials;
    try {
      credentials = await this.credentials;
    } catch (error) {
      this.credentials = undefined; // let the next call retry, e.g. after unlocking 1Password
      throw error;
    }
    const { tsgId, clientId, clientSecret } = credentials;
    const response = await fetch(TOKEN_URL, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: {
        Authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ grant_type: "client_credentials", scope: `tsg_id:${tsgId}` }),
    });
    if (!response.ok) {
      this.credentials = undefined;
      throw new ApiError(response.status, loginError(response.status, tsgId));
    }
    const body = (await response.json()) as { access_token: string; expires_in?: number };
    this.token = { value: body.access_token, expiresAt: Date.now() + ((body.expires_in ?? 900) - 60) * 1000 };
    return body.access_token;
  }

  /** Login of the service account, which SCM records as the author of changes. */
  async account(): Promise<string> {
    await this.accessToken();
    return (await this.credentials!).clientId;
  }

  /** Roles of the service account in any scope, as named in its access token. Empty when the token doesn't say. */
  async roles(): Promise<string[]> {
    const token = await this.accessToken();
    try {
      const { access } = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString()) as { access?: Record<string, string[]> };
      // Every account has "base".
      return [...new Set(Object.values(access ?? {}).flat())].filter((role) => role !== "base").map(String);
    } catch {
      return [];
    }
  }

  private accessToken(): Promise<string> {
    if (this.token && Date.now() < this.token.expiresAt) return Promise.resolve(this.token.value);
    this.tokenRequest ??= this.requestToken().finally(() => {
      this.tokenRequest = undefined;
    });
    return this.tokenRequest;
  }

  /**
   * One authenticated request. `mutates` marks calls that change SCM: after a network
   * error or 5xx it's unknown whether they ran, so they are never repeated.
   */
  async send(
    method: Method,
    path: string,
    { query = {}, body: payload, mutates = false, ...options }: Options & { query?: Query; body?: string; mutates?: boolean } = {},
  ): Promise<unknown> {
    if (!SAFE_PATH.test(path)) throw new Error(`Refused unsafe API path: ${path}`);
    const url = new URL(origin(options.host ?? "strata") + path);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }

    const lastAttempt = options.retry === false ? 0 : 2;
    let reauthenticated = false;
    for (let attempt = 0; ; attempt++) {
      const token = await this.accessToken();
      const tenant: Record<string, string> = options.host?.startsWith("logs-") ? { "Prisma-Tenant": (await this.credentials!).tsgId } : {};
      let response: Response;
      let body: string;
      try {
        response = await fetch(url, {
          method,
          redirect: "error",
          signal: AbortSignal.timeout(options.timeoutMs ?? TIMEOUT_MS),
          headers: {
            ...options.headers,
            ...tenant,
            Authorization: `Bearer ${token}`,
            Accept: "application/json",
            ...(payload === undefined ? {} : { "Content-Type": "application/json" }),
          },
          body: payload,
        });
        body = await response.text();
      } catch (error) {
        if (mutates) {
          throw new Error("The connection failed while changing SCM, so the change may or may not have been made. Check the current state before trying again.");
        }
        if (attempt >= lastAttempt) throw new Error(`SCM API unreachable: ${error instanceof Error ? error.message : error}`);
        await this.backoff(attempt);
        continue;
      }
      if (response.ok) return redact(body ? JSON.parse(body) : null);
      if (response.status === 401 && !reauthenticated) {
        reauthenticated = true;
        this.token = undefined;
        continue;
      }
      const repeatable = mutates ? response.status === 429 : RETRYABLE.has(response.status);
      if (!repeatable || attempt >= lastAttempt) throw new ApiError(response.status, errorText(response.status, body));
      await this.backoff(attempt);
    }
  }

  private backoff(attempt: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, this.retryDelayMs * 2 ** attempt));
  }
}
