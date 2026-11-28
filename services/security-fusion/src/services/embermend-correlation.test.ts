import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SecurityFusionEvent } from "@cindertrace/contracts";
import { anchorKeys, targetAddress, targetKeys, type InventoryTarget } from "./host-aliases.js";

type Row = Record<string, any>;
const compound = new Set(["type_canonical", "source_canonical", "eventId_entityId", "caseId_entityId"]);
function matches(row: Row, where: Row = {}): boolean {
  return Object.entries(where).every(([key, expected]) => {
    if (compound.has(key)) return matches(row, expected);
    if (key === "OR") return (expected as Row[]).some((branch) => matches(row, branch));
    if (expected instanceof Date) return row[key]?.getTime() === expected.getTime();
    if (expected && typeof expected === "object") {
      const value = row[key];
      const fold = (text: unknown) => (expected.mode === "insensitive" ? String(text).toLowerCase() : String(text));
      if ("in" in expected) return expected.in.includes(value);
      if ("gt" in expected) return value > expected.gt;
      if ("equals" in expected) return fold(value) === fold(expected.equals);
      if ("startsWith" in expected) return fold(value).startsWith(fold(expected.startsWith));
      if ("contains" in expected) return String(value).includes(expected.contains);
    }
    return row[key] === expected;
  });
}

/** In-memory entity, case and inventory tables; every other model returns empty defaults. */
function fakeDb(targets: Array<InventoryTarget & { syncedAt?: Date }> = []) {
  let sequence = 0;
  const tables: Record<string, Row[]> = {
    securityFusionEntity: [],
    securityFusionEntityAlias: [],
    securityFusionEventEntity: [],
    securityFusionCaseEntity: [],
    securityFusionCase: [],
    securityTarget: targets.map((target) => ({ syncedAt: new Date("2026-11-28T00:00:00Z"), ...target })),
  };
  const table = (model: string) => {
    const rows = tables[model]!;
    return {
      findUnique: async ({ where }: Row) => rows.find((row) => matches(row, where)) ?? null,
      findFirst: async ({ where }: Row) => rows.find((row) => matches(row, where)) ?? null,
      findMany: async ({ where, take }: Row = {}) => rows.filter((row) => matches(row, where)).slice(0, take ?? Infinity),
      count: async ({ where }: Row = {}) => rows.filter((row) => matches(row, where)).length,
      update: async ({ where }: Row) => rows.find((row) => matches(row, where)),
      upsert: async ({ where, create, update }: Row) => {
        const row = rows.find((item) => matches(item, where));
        if (row) return Object.assign(row, update);
        const created = { id: `${model}-${++sequence}`, evidenceAcceptedCount: 0, ...create };
        rows.push(created);
        return created;
      },
    };
  };
  const generic = (model: string) =>
    new Proxy({}, {
      get: (_target, method: string) => async (args: any) => {
        if (method === "findMany") return [];
        if (method === "count") return 0;
        if (method === "findUnique" || method === "findFirst") return null;
        return { id: `${model}-${++sequence}`, ...(args?.create ?? args?.data ?? {}) };
      },
    });
  const models: Record<string, unknown> = Object.fromEntries(Object.keys(tables).map((model) => [model, table(model)]));
  const db: any = new Proxy({}, {
    get: (_target, prop: string) =>
      prop === "$transaction"
        ? async (fn: (tx: unknown) => unknown) => fn(db)
        : prop === "$queryRaw"
          ? async () => []
          : (models[prop] ??= generic(prop)),
  });
  return { db, tables };
}

let current = fakeDb();
vi.mock("../db/index.js", () => ({ getDb: () => current.db }));
const { correlationFamily, ingestSecurityFusionBatch } = await import("./security-fusion-service.js");
const { inventoryTargetsFor } = await import("./host-aliases.js");

const web: InventoryTarget = { id: "node-web", name: "Web", hostname: "web-1.lab.example", baseUrl: "https://192.0.2.10:4001" };
const db1: InventoryTarget = { id: "node-db", name: "db", hostname: "db-1.lab.example", baseUrl: "https://[2001:db8::20]:4001" };
let sequence = 0;
const at = "2026-11-28T10:00:00.000Z";
function event(overrides: Partial<SecurityFusionEvent>): SecurityFusionEvent {
  const id = `event-${++sequence}`;
  return {
    schemaVersion: "1.0", eventId: id, source: "embermend", sourceEventId: id, kind: "embermend.finding.observed",
    observedAt: at, severity: "high", confidence: 0.9, summary: "fixture", entities: [], attributes: {}, evidence: [],
    ...overrides,
  };
}
const finding = (severity: SecurityFusionEvent["severity"], nodeId = "node-web") =>
  event({ severity, entities: [{ type: "service", value: "embermend-worker" }, { type: "host", value: nodeId }], attributes: { nodeId, ...(severity === "high" || severity === "critical" ? { embermendSignal: "vulnerable-host" } : {}) } });
const execution = (signal: "execution-failed" | "execution-unknown", nodeId = "node-web") =>
  event({ kind: "embermend.execution.receipt", entities: [{ type: "user", value: "operator-1" }, { type: "host", value: nodeId }], attributes: { nodeId, outcome: "failure", embermendSignal: signal } });
const wazuh = (host: string) =>
  event({ source: "wazuh", kind: "wazuh.alert.rootcheck", severity: "medium", entities: [{ type: "host", value: host }] });
const ids = (address: string) =>
  event({ source: "unifi_ids", kind: "unifi.ids.alert", severity: "high", entities: [{ type: "ip", value: address }] });
const ingest = async (events: SecurityFusionEvent[]) =>
  (await ingestSecurityFusionBatch({ schemaVersion: "1.0", collectorId: "fixture-collector", sentAt: at, events }, new Date(at))).caseIds;

beforeEach(() => {
  current = fakeDb([web, db1]);
});

describe("Embermend correlation families", () => {
  it("opens host-vulnerability and remediation-failure cases for Embermend signals only", () => {
    expect(correlationFamily(finding("critical"), new Set())).toBe("host-vulnerability");
    expect(correlationFamily(finding("high"), new Set())).toBe("host-vulnerability");
    expect(correlationFamily(finding("medium"), new Set())).toBeNull();
    expect(correlationFamily(execution("execution-failed"), new Set())).toBe("remediation-failure");
    expect(correlationFamily(execution("execution-unknown"), new Set())).toBe("remediation-failure");
    // A signal without a host entity is not keyed by a node.
    expect(correlationFamily({ ...finding("high"), entities: [] }, new Set())).toBe("security-observation");
    // Other Embermend records never select a keyword family from their action name.
    expect(correlationFamily(event({ kind: "embermend.plan.policy_authorized", severity: "low" }), new Set())).toBeNull();
    expect(correlationFamily(event({ kind: "embermend.policy.created", severity: "high" }), new Set())).toBe("security-observation");
    // The signal attribute is read only from Embermend events.
    expect(correlationFamily({ ...finding("high"), source: "hivemem", kind: "hivemem.memory.create", severity: "low" }, new Set())).toBeNull();
  });
});

describe("inventory host aliases", () => {
  it("names a node by ID, name, host name and agent address", () => {
    expect(targetKeys(web)).toEqual(["host:node-web", "host:web", "host:web-1.lab.example", "ip:192.0.2.10"]);
    expect(targetAddress(db1.baseUrl)).toBe("2001:db8::20");
    expect(targetAddress("https://web-1.lab.example:4001")).toBeUndefined();
    expect(anchorKeys("host", "web-1.lab.example", [web, db1])).toEqual(["host:web-1.lab.example", "host:node-web", "host:web", "ip:192.0.2.10"]);
    expect(anchorKeys("ip", "2001:db8::20", [web, db1])[0]).toBe("ip:2001:db8::20");
    expect(anchorKeys("ip", "2001:db8::20", [web, db1])).toContain("host:node-db");
    // Unknown or ambiguous anchors keep only their own key.
    expect(anchorKeys("host", "elsewhere", [web, db1])).toEqual(["host:elsewhere"]);
    expect(anchorKeys("host", "shared", [{ ...web, hostname: "shared" }, { ...db1, hostname: "shared" }])).toEqual(["host:shared"]);
  });

  it("reads current inventory targets only, matching names case-insensitively and addresses exactly", async () => {
    current = fakeDb([web, { ...db1, syncedAt: new Date(0) }, { id: "node-x", name: "x", hostname: "x", baseUrl: "https://192.0.2.100:4001" }]);
    expect((await inventoryTargetsFor("host", "web-1.lab.example")).map((target) => target.id)).toEqual(["node-web"]);
    expect((await inventoryTargetsFor("host", "web")).map((target) => target.id)).toEqual(["node-web"]);
    expect((await inventoryTargetsFor("ip", "192.0.2.10")).map((target) => target.id)).toEqual(["node-web"]);
    expect(await inventoryTargetsFor("host", "node-db")).toEqual([]);
    expect(await inventoryTargetsFor("user", "node-web")).toEqual([]);
  });
});

describe("Embermend events join the node's cases", () => {
  it("a high finding joins the Wazuh case on the node's host name, and a failed execution and an IDS alert on its address follow", async () => {
    const [endpointCase] = await ingest([wazuh("web-1.lab.example")]);
    expect(endpointCase).toBeDefined();
    expect(await ingest([finding("critical")])).toEqual([endpointCase]);
    expect(await ingest([execution("execution-unknown")])).toEqual([endpointCase]);
    expect(await ingest([ids("192.0.2.10")])).toEqual([endpointCase]);
    expect(current.tables["securityFusionCase"]).toHaveLength(1);
  });

  it("an Embermend case comes first and is joined by later network evidence about the node", async () => {
    const [nodeCase] = await ingest([execution("execution-failed", "node-db")]);
    expect(await ingest([ids("2001:db8::20")])).toEqual([nodeCase]);
    expect(await ingest([wazuh("DB-1.lab.example")])).toEqual([nodeCase]);
    // Another node's evidence stays in its own case.
    const [other] = await ingest([finding("high", "node-web")]);
    expect(other).not.toBe(nodeCase);
  });

  it("does not open a case for a medium finding or merge nodes the inventory does not know", async () => {
    expect(await ingest([finding("medium")])).toEqual([]);
    const [unknownNode] = await ingest([finding("high", "node-unlisted")]);
    const [wazuhCase] = await ingest([wazuh("web-1.lab.example")]);
    expect(unknownNode).toBeDefined();
    expect(wazuhCase).not.toBe(unknownNode);
  });
});
