import { getDb } from "../db/index.js";

/**
 * Host identities from the Magnus inventory, for case correlation.
 *
 * Sources name one machine differently: Embermend and Magnus by node ID, Wazuh and Tailscale
 * by host name, network sources by address. A case is keyed by its anchor entity, so without
 * these aliases a node's vulnerability, a Wazuh alert on its host name and an IDS alert on its
 * address open three cases. The inventory (`security_targets`, synced from Magnus) records a
 * node's ID, name, host name and agent address; an anchor matching exactly one current node
 * also looks for an open case under that node's other names. Derived only: stored events,
 * entities and fingerprints are never rewritten.
 */

export interface InventoryTarget {
  id: string;
  name: string;
  hostname: string;
  baseUrl: string;
}

const MAX_MATCHES = 2;

/** The agent address in a target's base URL (`https://10.0.0.5:4001`, `https://[fd00::5]:4001`). */
export function targetAddress(baseUrl: string): string | undefined {
  let host: string;
  try {
    host = new URL(baseUrl).hostname;
  } catch {
    return undefined;
  }
  const address = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  return /^[0-9.]+$/.test(address) || address.includes(":") ? address.toLowerCase() : undefined;
}

/** Every `type:canonical` key a target is known by: its node ID, name and host name as hosts, its agent address as an IP. */
export function targetKeys(target: InventoryTarget): string[] {
  const keys = [target.id, target.name, target.hostname]
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean)
    .map((value) => `host:${value}`);
  const address = targetAddress(target.baseUrl);
  if (address) keys.push(`ip:${address}`);
  return [...new Set(keys)];
}

/**
 * The case keys for an anchor: its own key first (a new case is created under it, exactly as
 * before), then the keys of the one inventory target it names. An anchor naming no target, or
 * more than one (a reused host name or address), gets only its own key, so separate machines
 * are never merged.
 */
export function anchorKeys(type: string, canonical: string, targets: readonly InventoryTarget[]): string[] {
  const own = `${type}:${canonical}`;
  const matching = targets.filter((target) => targetKeys(target).includes(own));
  if (matching.length !== 1) return [own];
  return [own, ...targetKeys(matching[0]!).filter((key) => key !== own)];
}

/** The inventory targets an anchor may name: current nodes only, never a removed or skipped node (its tombstone has a zero `syncedAt`). */
export async function inventoryTargetsFor(type: string, canonical: string): Promise<InventoryTarget[]> {
  if (type !== "host" && type !== "ip") return [];
  const current = { syncedAt: { gt: new Date(0) } };
  const where =
    type === "host"
      ? {
          ...current,
          OR: [
            { id: { equals: canonical, mode: "insensitive" as const } },
            { name: { equals: canonical, mode: "insensitive" as const } },
            { hostname: { equals: canonical, mode: "insensitive" as const } },
          ],
        }
      : {
          ...current,
          OR: [
            ...[canonical, `[${canonical}]`].flatMap((host) => [
              { baseUrl: { startsWith: `https://${host}:`, mode: "insensitive" as const } },
              { baseUrl: { startsWith: `https://${host}/`, mode: "insensitive" as const } },
              { baseUrl: { equals: `https://${host}`, mode: "insensitive" as const } },
            ]),
          ],
        };
  return getDb().securityTarget.findMany({
    where,
    select: { id: true, name: true, hostname: true, baseUrl: true },
    take: MAX_MATCHES,
  });
}

/** `anchorKeys` with the anchor's inventory targets read from the database. */
export async function inventoryAnchorKeys(type: string, canonical: string): Promise<string[]> {
  return anchorKeys(type, canonical, await inventoryTargetsFor(type, canonical));
}
