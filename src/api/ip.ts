import { isIP } from "node:net";

export interface AddressValue {
  version: 4 | 6;
  first: string;
  /** Prefix length of a subnet. */
  prefix?: number;
  /** End of a range. */
  last?: string;
}

/** Parses "ip", "ip/prefix" or "ip-ip". Anything else, including a dotted netmask, is undefined. */
export function parseAddress(value: string): AddressValue | undefined {
  const match = /^([^/-]+)(?:\/(\d{1,3})|-([^/-]+))?$/.exec(value);
  if (!match) return undefined;
  const [, first, prefix, last] = match;
  const version = isIP(first);
  if (version !== 4 && version !== 6) return undefined;
  if (last !== undefined) return isIP(last) === version ? { version, first, last } : undefined;
  if (prefix === undefined) return { version, first };
  return Number(prefix) <= (version === 4 ? 32 : 128) ? { version, first, prefix: Number(prefix) } : undefined;
}

const ipv4Number = (ip: string) => ip.split(".").reduce((sum, octet) => sum * 256 + Number(octet), 0);

/**
 * True when an address value is "any" in practice, e.g. 0.0.0.0/0 or one of its halves.
 * A value that can't be read counts too: better one warning too many than a missing one.
 */
export function isHuge(value: string): boolean {
  const address = parseAddress(value);
  if (!address) return true;
  const { version, first, prefix, last } = address;
  if (prefix !== undefined) return prefix < (version === 4 ? 8 : 16);
  if (last === undefined) return false;
  if (version === 4) return ipv4Number(last) - ipv4Number(first) >= 2 ** 24;
  return first.split(":")[0].toLowerCase() !== last.split(":")[0].toLowerCase();
}
