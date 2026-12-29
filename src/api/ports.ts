/** Number of different ports in a value such as "443" or "80,8000-8100", or undefined when it isn't valid. */
export function countPorts(value: string): number | undefined {
  const ranges: Array<[number, number]> = [];
  for (const part of value.split(",")) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!match) return undefined;
    const [first, last] = [Number(match[1]), Number(match[2] ?? match[1])];
    if (last > 65535 || first > last) return undefined;
    ranges.push([first, last]);
  }
  let count = 0;
  let covered = -1; // highest port counted so far
  for (const [first, last] of ranges.sort(([a], [b]) => a - b)) {
    count += Math.max(0, last - Math.max(first, covered + 1) + 1);
    covered = Math.max(covered, last);
  }
  return count;
}

/** True when a service is "any" in practice. A value that can't be read counts too. */
export const isWide = (ports: string): boolean => (countPorts(ports) ?? Infinity) >= 32_768;
