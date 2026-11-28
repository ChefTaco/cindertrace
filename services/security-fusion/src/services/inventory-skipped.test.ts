// End to end over the inventory sync: a mocked Magnus export, an in-memory target table,
// the HTTP routes HiveXUI and monitoring read, and target eligibility for new actions
// versus release of existing containment.
import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Hono } from "hono";
import { SignJWT } from "jose";

type Row = {
  id: string;
  name: string;
  hostname: string;
  baseUrl: string;
  tags: string;
  metadata: string;
  syncedAt: Date;
  skippedReason: string | null;
  skippedAt: Date | null;
};
type IdWhere = { id?: string | { in?: string[]; notIn?: string[] }; skippedReason?: { not: null } };
const store = vi.hoisted(() => ({ rows: new Map<string, Row>() }));
const bridge = vi.hoisted(() => ({ request: vi.fn() }));
const matches = (row: Row, where: IdWhere = {}) => {
  if (where.skippedReason && row.skippedReason === null) return false;
  const id = where.id;
  if (id === undefined) return true;
  if (typeof id === "string") return row.id === id;
  if (id.in && !id.in.includes(row.id)) return false;
  if (id.notIn && id.notIn.includes(row.id)) return false;
  return true;
};
const securityTarget = {
  upsert: async ({ where, create, update }: { where: { id: string }; create: Row; update: Partial<Row> }) => {
    const current = store.rows.get(where.id);
    const next = current ? { ...current, ...update } : { ...create };
    store.rows.set(where.id, next);
    return next;
  },
  updateMany: async ({ where, data }: { where: IdWhere; data: Partial<Row> }) => {
    let count = 0;
    for (const row of store.rows.values())
      if (matches(row, where)) {
        Object.assign(row, data);
        count += 1;
      }
    return { count };
  },
  findUnique: async ({ where }: { where: { id: string } }) => {
    const row = store.rows.get(where.id);
    return row ? { ...row } : null;
  },
  findFirst: async ({ where }: { where: { baseUrl: string } }) =>
    [...store.rows.values()].find((row) => row.baseUrl === where.baseUrl) ?? null,
  findMany: async ({ where }: { where?: IdWhere } = {}) =>
    [...store.rows.values()]
      .filter((row) => matches(row, where))
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((row) => ({ ...row })),
};
const db = {
  securityTarget,
  $transaction: async <T>(work: (tx: typeof db) => Promise<T>) => work(db),
  $queryRaw: async () => [{ "?column?": 1 }],
  securityFusionCase: { findMany: async () => [], groupBy: async () => [] },
  securityFusionSourceState: { findMany: async () => [] },
  securityFusionAction: { count: async () => 0 },
};
vi.mock("../db/index.js", () => ({ getDb: () => db }));
vi.mock("@cindertrace/integrations", () => ({ magnusRequest: bridge.request }));

const { syncTargets, readyTarget, validateActionTarget, resetInventoryState } =
  await import("./targets.js");
const { securityFusionRouter } = await import("../routes/security-fusion.js");
const { app: server } = await import("../server.js");
const { securityBrowserResponseSchema } = await import("@cindertrace/contracts/browser");

const node = (id: string) => ({
  id,
  name: `node ${id}`,
  hostname: `${id}.example.com`,
  baseUrl: `https://${id}.example.com:4100`,
  tags: "[]",
  metadata: "{}",
});
let magnus: () => Response;
const answer = (body: unknown) => () => new Response(JSON.stringify(body), { status: 200 });
const metricsToken = "metrics-token-for-inventory-test";

async function bearer(role: string) {
  return new SignJWT({ userId: "user", role })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuer("cindertrace-test")
    .setAudience("cindertrace-api")
    .setIssuedAt()
    .setExpirationTime("60s")
    .sign(new TextEncoder().encode("x".repeat(64)));
}
const { errorHandler } = await import("../middleware/error-handler.js");
const router = new Hono();
router.onError(errorHandler);
router.route("/api/v1/security-fusion", securityFusionRouter);
async function get(path: string, role = "OPERATOR") {
  const response = await router.request("/api/v1/security-fusion" + path, {
    headers: { Authorization: `Bearer ${await bearer(role)}` },
  });
  expect(response.status, path).toBe(200);
  const body = await response.json();
  securityBrowserResponseSchema("security-fusion" + path).parse(body);
  return body.data;
}
async function metrics(): Promise<string> {
  const response = await server.request("/metrics", { headers: { Authorization: `Bearer ${metricsToken}` } });
  expect(response.status).toBe(200);
  return response.text();
}
const notReady = (id: string) =>
  validateActionTarget({ nodeId: id, kind: "service_restart", serviceName: "fixture.service" });
const release = (id: string) =>
  validateActionTarget({ nodeId: id, kind: "host_isolation", serviceName: null }, true);

beforeEach(() => {
  store.rows.clear();
  resetInventoryState();
  bridge.request.mockReset();
  vi.stubEnv("MAGNUS_INVENTORY_URL", "https://magnus.example.com/api/v1/security-integration/inventory");
  vi.stubEnv("MAGNUS_INVENTORY_TOKEN", "inventory-token");
  vi.stubEnv("SECURITY_WRITES_ENABLED", "true");
  vi.stubEnv("MAGNUS_RESPONSE_URL", "https://magnus.example.com/response");
  vi.stubEnv("MAGNUS_RESPONSE_SECRET", "test-bridge-secret-".repeat(3));
  vi.stubEnv("CINDERTRACE_TEST_BEARER_SECRET", "x".repeat(64));
  vi.stubEnv("METRICS_TOKEN_SHA256", createHash("sha256").update(metricsToken).digest("hex"));
  vi.stubGlobal("fetch", vi.fn(async () => magnus()));
  vi.spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Magnus inventory with skipped nodes", () => {
  it("keeps skipped nodes ineligible, reports a degraded sync and recovers", async () => {
    // 1. Healthy: both nodes exported (older Magnus: no skipped field at all).
    magnus = answer({ data: [node("a"), node("b")] });
    await syncTargets();
    const healthy = await get("/inventory");
    expect(healthy).toMatchObject({ status: "healthy", message: null, targetCount: 2, skippedCount: 0, skipped: [] });
    expect((await readyTarget("a")).id).toBe("a");
    const firstSuccess = healthy.lastSuccessAt;
    expect(firstSuccess).toEqual(expect.any(String));

    // 2. Magnus loses its agent TLS configuration: every node skipped.
    magnus = answer({
      data: [],
      skipped: [
        { id: "a", name: "node a", reason: "agent_tls_required" },
        { id: "b", name: "node b", reason: "agent_tls_required" },
      ],
    });
    await syncTargets();
    const down = await get("/inventory");
    expect(down).toMatchObject({
      status: "error",
      message: "degraded: all 2 nodes skipped (agent_tls_required: 2)",
      lastError: "no targetable nodes",
      lastSuccessAt: firstSuccess, // not a fresh, successful sync
      targetCount: 0,
      skippedCount: 2,
      skippedByReason: { agent_tls_required: 2 },
      skipped: [
        { id: "a", name: "node a", reason: "agent_tls_required", known: true },
        { id: "b", name: "node b", reason: "agent_tls_required", known: true },
      ],
    });
    expect(console.warn).toHaveBeenCalledWith(expect.stringContaining("degraded: all 2 nodes skipped"));
    // Recorded as skipped with its reason, not gone.
    expect(store.rows.get("a")).toMatchObject({ skippedReason: "agent_tls_required", syncedAt: new Date(0) });
    expect(store.rows.get("a")!.skippedAt).toBeInstanceOf(Date);
    // Ineligible for new actions, before any agent health call; release still works.
    await expect(notReady("a")).rejects.toMatchObject({ code: "TARGET_NOT_READY", status: 409 });
    await expect(readyTarget("b")).rejects.toThrow("Magnus skipped this target (agent_tls_required)");
    expect(bridge.request).not.toHaveBeenCalled();
    await expect(release("a")).resolves.toMatchObject({ id: "a" });
    await expect(readyTarget("b", true)).resolves.toMatchObject({ id: "b" });
    // The VIEWER-readable overview carries the state without node names.
    const overview = await get("/overview", "VIEWER");
    expect(overview.inventory).toMatchObject({ status: "error", skippedCount: 2, message: down.message });
    expect(overview.inventory).not.toHaveProperty("skipped");
    let text = await metrics();
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets 2$/m);
    expect(text).toMatch(/^security_fusion_inventory_degraded 1$/m);
    expect(text).toMatch(/^security_fusion_inventory_targets 0$/m);
    expect(text).toMatch(/^security_fusion_inventory_sync_failures [1-9]\d*$/m);
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets_by_reason\{reason="agent_tls_required"\} 2$/m);

    // 3. Partly back: one node exported, one invalid, one Cindertrace has never seen.
    magnus = answer({
      data: [node("a")],
      skipped: [
        { id: "b", name: "", reason: "invalid_target" },
        { id: "c", name: "node c", reason: "agent_tls_required" },
      ],
    });
    await syncTargets();
    const partial = await get("/inventory");
    expect(partial).toMatchObject({
      status: "degraded",
      message: "degraded: 2 nodes skipped (agent_tls_required: 1, invalid_target: 1)",
      lastError: null,
      targetCount: 1,
      skipped: [
        { id: "b", reason: "invalid_target", known: true },
        { id: "c", reason: "agent_tls_required", known: false },
      ],
    });
    expect(partial.lastSuccessAt).not.toBe(firstSuccess);
    expect((await readyTarget("a")).skippedReason).toBeNull();
    await expect(readyTarget("b")).rejects.toThrow("invalid_target");
    expect(store.rows.has("c")).toBe(false);

    // 4. Recovered: every node exported again.
    magnus = answer({ data: [node("a"), node("b")], skipped: [] });
    await syncTargets();
    expect(await get("/inventory")).toMatchObject({ status: "healthy", message: null, skippedCount: 0, skippedByReason: {} });
    for (const id of ["a", "b"]) {
      expect(store.rows.get(id)).toMatchObject({ skippedReason: null, skippedAt: null });
      await expect(readyTarget(id)).resolves.toMatchObject({ id });
    }
    text = await metrics();
    expect(text).toMatch(/^security_fusion_inventory_degraded 0$/m);
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets 0$/m);
    expect(text).not.toContain("skipped_targets_by_reason");
  });

  it("tombstones a node Magnus no longer lists without calling it skipped", async () => {
    magnus = answer({ data: [node("a"), node("b")] });
    await syncTargets();
    magnus = answer({ data: [node("a")], skipped: [] });
    await syncTargets();
    expect(store.rows.get("b")).toMatchObject({ skippedReason: null, syncedAt: new Date(0) });
    await expect(readyTarget("b")).rejects.toThrow("older than 24 hours");
    await expect(readyTarget("b", true)).resolves.toMatchObject({ id: "b" });
    expect((await get("/inventory")).status).toBe("healthy");
  });

  it("treats a node both exported and skipped as skipped", async () => {
    magnus = answer({ data: [node("a")] });
    await syncTargets();
    magnus = answer({ data: [node("a")], skipped: [{ id: "a", name: "node a", reason: "agent_tls_required" }] });
    await syncTargets();
    expect((await get("/inventory")).status).toBe("error");
    await expect(readyTarget("a")).rejects.toThrow("Magnus skipped");
  });

  it("accepts a skip reason Magnus adds later, blocks the node and counts it as other", async () => {
    magnus = answer({ data: [node("a"), node("b")] });
    await syncTargets();
    magnus = answer({ data: [node("a")], skipped: [{ id: "b", name: "node b", reason: "agent_retired" }] });
    await syncTargets();
    await expect(readyTarget("b")).rejects.toThrow("Magnus skipped this target (agent_retired)");
    expect(await get("/inventory")).toMatchObject({
      status: "degraded",
      message: "degraded: 1 node skipped (other: 1)",
      skippedByReason: { other: 1 },
      skipped: [{ id: "b", reason: "agent_retired" }],
    });
  });

  it("bounds reason series and message length whatever Magnus sends", async () => {
    const skipped = Array.from({ length: 2000 }, (_, index) => ({
      id: `n${index}`,
      name: `node ${index}`,
      reason: `r${index}_${"x".repeat(56)}`,
    }));
    magnus = answer({ data: [node("a")], skipped: [...skipped, { id: "t", name: "t", reason: "agent_tls_required" }] });
    await syncTargets();
    const status = await get("/inventory");
    expect(status.skippedByReason).toEqual({ agent_tls_required: 1, other: 2000 });
    expect(status.message).toBe("degraded: 2001 nodes skipped (agent_tls_required: 1, other: 2000)");
    expect(status.skipped).toHaveLength(500);
    expect((await get("/overview", "VIEWER")).inventory.message.length).toBeLessThanOrEqual(300);
    const series = (await metrics()).split("\n").filter((line) => line.includes("skipped_targets_by_reason"));
    expect(series).toEqual([
      'security_fusion_inventory_skipped_targets_by_reason{reason="agent_tls_required"} 1',
      'security_fusion_inventory_skipped_targets_by_reason{reason="other"} 2000',
    ]);
    for (const call of vi.mocked(console.warn).mock.calls) expect(String(call[0]).length).toBeLessThan(400);
  });

  it("keeps reporting the skipped nodes when a later sync fails, also after a restart", async () => {
    magnus = answer({ data: [node("a"), node("b")] });
    await syncTargets();
    magnus = answer({ data: [node("a")], skipped: [{ id: "b", name: "node b", reason: "agent_tls_required" }] });
    await syncTargets();
    magnus = () => new Response("upstream detail", { status: 503 });
    await expect(syncTargets()).rejects.toThrow("inventory HTTP 503");
    const expected = {
      status: "error",
      message: "inventory HTTP 503; last known: degraded: 1 node skipped (agent_tls_required: 1)",
      lastError: "inventory HTTP 503",
      skippedCount: 1,
      skippedByReason: { agent_tls_required: 1 },
      skipped: [{ id: "b", name: "node b", reason: "agent_tls_required", known: true }],
    };
    expect(await get("/inventory")).toMatchObject(expected);
    let text = await metrics();
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets 1$/m);
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets_by_reason\{reason="agent_tls_required"\} 1$/m);
    // A restart forgets the in-memory list; a failing first sync rebuilds it from the database.
    resetInventoryState();
    await expect(syncTargets()).rejects.toThrow("inventory HTTP 503");
    expect(await get("/inventory")).toMatchObject(expected);
    text = await metrics();
    expect(text).toMatch(/^security_fusion_inventory_skipped_targets 1$/m);
    await expect(readyTarget("b")).rejects.toThrow("Magnus skipped");
    await expect(readyTarget("b", true)).resolves.toMatchObject({ id: "b" });
  });

  it("reports a failed sync as an error with a fixed message and keeps the targets", async () => {
    magnus = answer({ data: [node("a")] });
    await syncTargets();
    magnus = () => new Response("upstream detail", { status: 500 });
    await expect(syncTargets()).rejects.toThrow("inventory HTTP 500");
    expect(await get("/inventory")).toMatchObject({ status: "error", message: "inventory HTTP 500", lastError: "inventory HTTP 500" });
    magnus = answer({ data: [node("a")], skipped: [{ id: "x", name: "x", reason: "Not An Identifier" }] });
    await expect(syncTargets()).rejects.toThrow();
    expect((await get("/inventory")).lastError).toBe("inventory response invalid");
    expect((await readyTarget("a")).id).toBe("a");
  });

  it("never reports a disabled or paused integration healthy", async () => {
    vi.stubEnv("MAGNUS_INVENTORY_URL", "");
    expect((await get("/inventory")).status).toBe("unconfigured");
    vi.stubEnv("MAGNUS_INVENTORY_URL", "https://magnus.example.com/inventory");
    expect((await get("/inventory")).status).toBe("pending");
    vi.stubEnv("SECURITY_WRITES_ENABLED", "false");
    expect((await get("/inventory")).status).toBe("paused");
  });
});
