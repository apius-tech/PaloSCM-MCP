/** Number of ports in a value such as "443" or "80,8000-8100", or undefined when it isn't valid. */
export function countPorts(value: string): number | undefined {
  let count = 0;
  for (const part of value.split(",")) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!match) return undefined;
    const [first, last] = [Number(match[1]), Number(match[2] ?? match[1])];
    if (last > 65535 || first > last) return undefined;
    count += last - first + 1;
  }
  return count;
}

/** True when a service is "any" in practice. A value that can't be read counts too. */
export const isWide = (ports: string): boolean => (countPorts(ports) ?? Infinity) >= 32_768;
