import { isIP } from "node:net";
import type { SecurityFusionEvent } from "@cindertrace/contracts";
export const uiApplications = {
  "magnus-ui-security": "magnus_ui",
  "aegis-ui-security": "aegis_ui",
  "security-console-security": "security_console",
  "cindertrace-ui-security": "cindertrace_ui",
} as const;
export type UiSource = (typeof uiApplications)[keyof typeof uiApplications];
export type UiSources = Partial<Record<UiSource, string[]>>;
export function uiWindowStart(
  checkpoints: Array<string | undefined>,
  now: bigint,
): bigint {
  const saved = checkpoints
    .filter((value): value is string => !!value && /^\d+$/.test(value))
    .map(BigInt);
  return saved.length
    ? saved.reduce((a, b) => (a < b ? a : b))
    : now - 15n * 60n * 1_000_000_000n;
}
const outcomes = new Set([
  "auth.login_failed",
  "auth.login_succeeded",
  "auth.login_throttled",
  "auth.login_rejected",
  "auth.login_error",
  "auth.logout",
  "auth.oauth_rejected",
]);
export function parseUiSecurity(
  line: string,
  labels: Record<string, string>,
  sources: UiSources,
): SecurityFusionEvent | null {
  const app =
    uiApplications[labels["syslog_app"] as keyof typeof uiApplications];
  if (!app) return null;
  const peer = labels["syslog_source_ip"]?.replace(/^::ffff:/, "");
  if (!peer || !sources[app]?.includes(peer))
    throw Error("UI audit sender does not match configured host");
  if (line.length > 4096) throw Error("UI audit line too large");
  const start = line.indexOf("{");
  const row: unknown = JSON.parse(start < 0 ? "null" : line.slice(start));
  if (!row || typeof row !== "object") throw Error("Invalid UI audit JSON");
  const x = row as Record<string, unknown>;
  if (
    x["schemaVersion"] !== 1 ||
    x["application"] !== app ||
    typeof x["event"] !== "string" ||
    !outcomes.has(x["event"]) ||
    typeof x["eventId"] !== "string" ||
    !/^[a-f0-9-]{36}$/.test(x["eventId"]) ||
    typeof x["occurredAt"] !== "string" ||
    !Number.isFinite(Date.parse(x["occurredAt"])) ||
    !["local", "hive"].includes(String(x["method"])) ||
    !["accountLabel", "sourceLabel", "pairLabel"].every(
      (k) => typeof x[k] === "string" && /^[a-f0-9]{24}$/.test(x[k] as string),
    ) ||
    typeof x["sourceAddress"] !== "string" ||
    (x["sourceAddress"] !== "unverified" && !isIP(x["sourceAddress"]))
  )
    throw Error("Invalid UI audit record");
  const safe = {
    application: app,
    event: x["event"],
    method: x["method"],
    accountLabel: x["accountLabel"],
    sourceLabel: x["sourceLabel"],
    pairLabel: x["pairLabel"],
    sourceAddress: x["sourceAddress"],
  };
  return {
    schemaVersion: "1.0",
    eventId: `${app}:${x["eventId"]}`,
    source: app,
    sourceEventId: x["eventId"],
    kind: x["event"],
    observedAt: new Date(x["occurredAt"]).toISOString(),
    severity: x["event"] === "auth.login_failed" ? "low" : "info",
    confidence: 0.95,
    summary: `${app === "magnus_ui" ? "Magnus" : "Cindertrace"} UI ${x["event"].replace("auth.", "").replaceAll("_", " ")} (${x["method"]})`,
    entities: [
      {
        type: "account",
        value: `${app}:${x["pairLabel"]}`,
        label: `${app} account ${String(x["accountLabel"]).slice(0, 8)} from ${x["sourceAddress"]}`,
      },
      { type: "service", value: app },
      ...(x["sourceAddress"] === "unverified"
        ? []
        : [{ type: "ip" as const, value: x["sourceAddress"] }]),
    ],
    attributes: safe,
    evidence: [
      {
        sourceLocator: `loki-ui:${app}:${x["eventId"]}`,
        mediaType: "application/json",
        snapshot: safe,
      },
    ],
  };
}

/**
 * The Loki selector for UI audit lines. Where every configured forwarding host is a plain
 * IP address the query asks only for lines those hosts sent, so lines other syslog
 * senders write under the same application names are never read.
 */
export function uiSecurityQuery(sources: UiSources): string {
  const enabled = Object.entries(uiApplications).filter(
    ([, source]) => Array.isArray(sources[source]) && sources[source]!.length > 0,
  );
  const applications = enabled.map(([application]) => application).join("|");
  const hosts = [
    ...new Set(enabled.flatMap(([, source]) => sources[source] ?? [])),
  ];
  const narrow =
    hosts.length > 0 &&
    hosts.every((host) => /^[0-9a-fA-F:.]{2,45}$/.test(host) && isIP(host));
  // "[.]" keeps the pattern free of backslashes inside the quoted LogQL string.
  // A label filter matches the sender whether Loki keeps it as a stream label or as
  // structured metadata.
  const senders = narrow
    ? ` | syslog_source_ip=~"(::ffff:)?(${hosts.map((host) => host.replaceAll(".", "[.]")).join("|")})"`
    : "";
  return `{job="syslog",syslog_app=~"${applications}"}${senders}`;
}

export type UiSecurityPage = {
  events: SecurityFusionEvent[];
  /** Lines that were not accepted, by the UI source their application label names. */
  dropped: Partial<Record<UiSource, number>>;
  /** Dropped lines at the page's last timestamp: the next poll reads them again. */
  boundaryDropped: Set<string>;
};
/**
 * Read one page of UI audit lines. A line that is not an acceptable record (wrong sender,
 * too large, not the expected JSON) is dropped and counted; it never stops the lines
 * after it from being read. `counted` holds the previous page's `boundaryDropped`, so a
 * line read twice across the inclusive poll boundary is counted once.
 */
export function readUiSecurityPage(
  entries: ReadonlyArray<{
    line: string;
    labels: Record<string, string>;
    timestampNs?: bigint;
    fingerprint?: string;
  }>,
  sources: UiSources,
  counted: ReadonlySet<string> = new Set(),
): UiSecurityPage {
  const page: UiSecurityPage = { events: [], dropped: {}, boundaryDropped: new Set() };
  const last = entries.at(-1)?.timestampNs;
  for (const entry of entries) {
    try {
      const event = parseUiSecurity(entry.line, entry.labels, sources);
      if (event) page.events.push(event);
    } catch {
      const source =
        uiApplications[entry.labels["syslog_app"] as keyof typeof uiApplications];
      if (!source) continue;
      if (entry.fingerprint !== undefined && entry.timestampNs === last)
        page.boundaryDropped.add(entry.fingerprint);
      if (entry.fingerprint !== undefined && counted.has(entry.fingerprint)) continue;
      page.dropped[source] = (page.dropped[source] ?? 0) + 1;
    }
  }
  return page;
}

/** How long a source stays marked degraded after its last dropped line. */
export const UI_DROP_NOTE_MS = 15 * 60 * 1000;
/** Running count of dropped UI audit lines, and the status note for recent ones. */
export class UiDropLedger {
  private readonly totals = new Map<UiSource, { total: number; lastAt: number }>();
  record(dropped: UiSecurityPage["dropped"], now = Date.now()): void {
    for (const [source, count] of Object.entries(dropped) as Array<[UiSource, number]>) {
      const current = this.totals.get(source);
      this.totals.set(source, { total: (current?.total ?? 0) + count, lastAt: now });
    }
  }
  total(source: UiSource): number {
    return this.totals.get(source)?.total ?? 0;
  }
  /** A message while lines were dropped recently, otherwise undefined. */
  note(source: UiSource, now = Date.now()): string | undefined {
    const current = this.totals.get(source);
    if (!current || now - current.lastAt > UI_DROP_NOTE_MS) return undefined;
    return `${current.total} UI audit line${current.total === 1 ? "" : "s"} dropped since the collector started (unexpected sender or invalid record); the newest less than 15 minutes ago`;
  }
}
