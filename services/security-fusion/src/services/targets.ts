import { isRehearsal, securityWritesEnabled } from "../config/rehearsal.js";
import { magnusRequest } from "@cindertrace/integrations";
import { responseConfigured } from "../config/runtime.js";
import {
  securityInventoryExportSchema,
  type SecurityInventorySkipped,
} from "@cindertrace/contracts";
import { z } from "zod";
import { getDb } from "../db/index.js";
import { HttpError } from "../middleware/error-handler.js";
import { incMetric, setMetricGauge } from "../routes/metrics.js";

type InventoryState = {
  status: "pending" | "healthy" | "degraded" | "error";
  lastAttemptAt: Date | null;
  lastSuccessAt: Date | null;
  lastError: string | null;
  targetCount: number | null;
  skipped: Array<SecurityInventorySkipped & { known: boolean }>;
};
const SKIPPED_SHOWN = 500;
const initialState = (): InventoryState => ({
  status: "pending",
  lastAttemptAt: null,
  lastSuccessAt: null,
  lastError: null,
  targetCount: null,
  skipped: [],
});
// One API process writes the inventory; its last sync is the state reported here.
let inventory = initialState();

/** Test seam: forget the last sync, as a restart would. */
export function resetInventoryState(): void {
  inventory = initialState();
}

function countByReason(skipped: Array<{ reason: string }>): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of skipped) counts[item.reason] = (counts[item.reason] ?? 0) + 1;
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)));
}

/** "degraded: 2 nodes skipped (agent_tls_required: 2)"; "all" when no node was exported. */
export function skippedMessage(skipped: Array<{ reason: string }>, exported: number): string {
  const reasons = Object.entries(countByReason(skipped))
    .map(([reason, count]) => `${reason}: ${count}`)
    .join(", ");
  const n = skipped.length;
  return `degraded: ${exported === 0 ? "all " : ""}${n} node${n === 1 ? "" : "s"} skipped (${reasons})`;
}

/**
 * The Magnus inventory sync as reported by /inventory, /overview, /summary and /metrics.
 * Disabled integrations are never reported healthy.
 */
export function inventoryStatus(env: NodeJS.ProcessEnv = process.env) {
  const configured = Boolean(env["MAGNUS_INVENTORY_URL"]);
  const paused = !securityWritesEnabled(env);
  const state = configured && !paused ? inventory : initialState();
  const status = !configured ? "unconfigured" : paused ? "paused" : state.status;
  const skippedByReason = countByReason(state.skipped);
  return {
    status,
    message:
      state.skipped.length > 0
        ? skippedMessage(state.skipped, state.targetCount ?? 0)
        : status === "error"
          ? state.lastError
          : null,
    lastAttemptAt: state.lastAttemptAt?.toISOString() ?? null,
    lastSuccessAt: state.lastSuccessAt?.toISOString() ?? null,
    lastError: state.lastError,
    targetCount: state.targetCount,
    skippedCount: state.skipped.length,
    skippedByReason,
    skipped: state.skipped.slice(0, SKIPPED_SHOWN),
  };
}
export type InventoryStatus = ReturnType<typeof inventoryStatus>;
/** The summary without node names, for VIEWER and service summaries. */
export function inventorySummary(env: NodeJS.ProcessEnv = process.env) {
  const { skipped: _skipped, ...summary } = inventoryStatus(env);
  return summary;
}

/** Fixed, body-free failure text: the sync never stores what Magnus answered. */
function failureCode(error: unknown): string {
  if (error instanceof InventoryError) return error.message;
  if (error instanceof z.ZodError || error instanceof SyntaxError) return "inventory response invalid";
  return "inventory unreachable";
}
class InventoryError extends Error {}

function recordFailure(attemptAt: Date, message: string): void {
  inventory = {
    ...inventory,
    status: "error",
    lastAttemptAt: attemptAt,
    lastError: message,
    skipped: [],
  };
  incMetric("inventorySyncFailures");
  setMetricGauge("inventoryDegraded", 1);
}

export async function syncTargets(): Promise<void> {
  if (isRehearsal()) return;
  const url = process.env["MAGNUS_INVENTORY_URL"];
  if (!url) return;
  const attemptAt = new Date();
  setMetricGauge("inventoryLastAttemptSeconds", attemptAt.getTime() / 1000);
  let data: z.infer<typeof securityInventoryExportSchema>["data"];
  let skipped: SecurityInventorySkipped[];
  try {
    const r = await fetch(url, {
      headers: {
        Authorization: `Bearer ${process.env["MAGNUS_INVENTORY_TOKEN"]}`,
      },
      signal: AbortSignal.timeout(10000),
      redirect: "error",
    });
    if (!r.ok) throw new InventoryError(`inventory HTTP ${r.status}`);
    const raw = await r.text();
    if (Buffer.byteLength(raw) > 2_000_000)
      throw new InventoryError("inventory too large");
    const parsed = securityInventoryExportSchema.parse(JSON.parse(raw));
    // A node both exported and skipped is treated as skipped: never more eligible than Magnus says.
    const skippedById = new Map<string, SecurityInventorySkipped>();
    for (const item of parsed.skipped ?? [])
      if (!skippedById.has(item.id)) skippedById.set(item.id, item);
    skipped = [...skippedById.values()];
    data = parsed.data.filter((node) => !skippedById.has(node.id));
    for (const node of data) {
      if (new URL(node.baseUrl).protocol !== "https:")
        throw new InventoryError("agent TLS required");
    }
  } catch (error) {
    recordFailure(attemptAt, failureCode(error));
    throw error;
  }
  const syncedAt = new Date();
  const skippedIds = skipped.map((x) => x.id);
  const known = await getDb().$transaction(async (tx) => {
    for (const node of data)
      await tx.securityTarget.upsert({
        where: { id: node.id },
        create: { ...node, syncedAt, skippedReason: null, skippedAt: null },
        update: { ...node, syncedAt, skippedReason: null, skippedAt: null },
      });
    // Skipped nodes keep their record and reason but stay ineligible for new actions;
    // release of existing containment still finds them.
    const byReason = new Map<string, string[]>();
    for (const item of skipped)
      byReason.set(item.reason, [...(byReason.get(item.reason) ?? []), item.id]);
    for (const [reason, ids] of byReason)
      await tx.securityTarget.updateMany({
        where: { id: { in: ids } },
        data: { syncedAt: new Date(0), skippedReason: reason, skippedAt: syncedAt },
      });
    // Retain tombstones for emergency release, but make them ineligible for new actions.
    await tx.securityTarget.updateMany({
      where: { id: { notIn: [...data.map((x) => x.id), ...skippedIds] } },
      data: { syncedAt: new Date(0), skippedReason: null, skippedAt: null },
    });
    return skippedIds.length
      ? new Set(
          (
            await tx.securityTarget.findMany({
              where: { id: { in: skippedIds } },
              select: { id: true },
            })
          ).map((x) => x.id),
        )
      : new Set<string>();
  });
  const allSkipped = skipped.length > 0 && data.length === 0;
  inventory = {
    status: allSkipped ? "error" : skipped.length ? "degraded" : "healthy",
    lastAttemptAt: attemptAt,
    // Every node skipped is a sync problem, not a fresh inventory.
    lastSuccessAt: allSkipped ? inventory.lastSuccessAt : syncedAt,
    lastError: allSkipped ? "no targetable nodes" : null,
    targetCount: data.length,
    skipped: skipped.map((item) => ({ ...item, known: known.has(item.id) })),
  };
  setMetricGauge("inventoryTargets", data.length);
  setMetricGauge("inventorySkippedTargets", skipped.length);
  setMetricGauge("inventoryDegraded", skipped.length ? 1 : 0);
  if (skipped.length) {
    const message = skippedMessage(skipped, data.length);
    console.warn(`[WARN] Magnus inventory ${message}; skipped nodes are ineligible for new containment actions`);
  }
  if (allSkipped) {
    incMetric("inventorySyncFailures");
    return;
  }
  setMetricGauge("inventoryLastSuccessSeconds", syncedAt.getTime() / 1000);
}
export async function agentHealth(
  baseUrl: string,
): Promise<{
  services: Array<{ name?: string; status?: string }>;
  wazuh?: { installed: boolean; serviceStatus: string };
  responseCapable?: boolean;
}> {
  if (!responseConfigured())
    throw new HttpError(
      503,
      "RESPONSE_UNCONFIGURED",
      "Magnus response is not configured",
    );
  const node = await getDb().securityTarget.findFirst({ where: { baseUrl } });
  if (!node)
    throw new HttpError(
      409,
      "TARGET_NOT_READY",
      "Target is not in the inventory",
    );
  const raw = await magnusRequest(
    `/targets/${encodeURIComponent(node.id)}/health`,
  );
  return z
    .object({
      data: z.object({
        responseCapable: z.boolean().optional(),
        services: z.array(
          z.object({
            name: z.string().optional(),
            status: z.string().optional(),
          }),
        ),
        wazuh: z
          .object({ installed: z.boolean(), serviceStatus: z.string() })
          .optional(),
      }),
    })
    .parse(raw).data;
}
export async function readyTarget(id: string, release = false) {
  const node = await getDb().securityTarget.findUnique({ where: { id } });
  if (!release && node?.skippedReason)
    throw new HttpError(
      409,
      "TARGET_NOT_READY",
      `Magnus skipped this target (${node.skippedReason}); it is ineligible for new actions`,
    );
  if (!node || (!release && Date.now() - node.syncedAt.getTime() > 86400000))
    throw new HttpError(
      409,
      "TARGET_NOT_READY",
      "Target inventory unavailable or older than 24 hours",
    );
  return node;
}
export async function validateActionTarget(
  action: { nodeId: string; kind: string; serviceName: string | null },
  release = false,
) {
  const node = await readyTarget(action.nodeId, release);
  if (release) return node;
  const health = await agentHealth(node.baseUrl);
  if (health.responseCapable !== true)
    throw new HttpError(
      503,
      "RESPONSE_UNCONFIGURED",
      "Target has not enabled its managed response adapter",
    );
  if (action.kind === "service_restart") {
    const allowed = (process.env["SECURITY_FUSION_RESTART_ALLOWLIST"] ?? "")
      .split(",")
      .map((x) => x.trim());
    const normalizedService = action.serviceName?.replace(/\.service$/, "");
    // The general systemd snapshot is capped at 30 rows. Wazuh has its own
    // freshly collected unit state and can otherwise be omitted alphabetically.
    const active =
      normalizedService === "wazuh-agent" && health.wazuh
        ? health.wazuh.installed && health.wazuh.serviceStatus === "active"
        : health.services.some(
            (s) =>
              s.name?.replace(/\.service$/, "") === normalizedService &&
              s.status === "active",
          );
    if (!action.serviceName || !allowed.includes(action.serviceName) || !active)
      throw new HttpError(
        403,
        "SERVICE_RESTART_BLOCKED",
        "Service must be allowlisted and currently active",
      );
  } else {
    const tags = JSON.parse(node.tags) as string[];
    const meta = JSON.parse(node.metadata) as Record<string, unknown>;
    const protectedIds = (process.env["SECURITY_PROTECTED_TARGET_IDS"] ?? "")
      .split(",")
      .filter(Boolean);
    if (
      protectedIds.includes(node.id) ||
      tags.some((t) =>
        ["control-plane", "network-infrastructure"].includes(t),
      ) ||
      meta["securityIsolationPolicy"] !== "allow" ||
      meta["securityIsolationCapable"] !== true ||
      meta["securityAegisChannelVerified"] !== true
    )
      throw new HttpError(
        403,
        "ISOLATION_BLOCKED",
        "Isolation requires explicit policy, capability and verified recovery channel",
      );
  }
  return node;
}
