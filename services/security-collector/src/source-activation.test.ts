import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
let state: string | undefined;
afterEach(() => {
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  if (state) rmSync(state, { recursive: true });
});
it.each([
  ["cindertrace_ui"],
  ["cindertrace_ui", "unifi_ids", "unifi_dns", "netflow"],
])(
  "polls only configured UI audit and reports only admitted sources (%j)",
  async (...allowed) => {
    vi.resetModules();
    vi.useFakeTimers();
    state = mkdtempSync(join(tmpdir(), "cindertrace-source-activation-"));
    for (const name of Object.keys(process.env)) vi.stubEnv(name, undefined);
    for (const [name, value] of Object.entries({
      CINDERTRACE_API_URL: "https://api.example.com",
      SECURITY_FUSION_INGEST_SECRET: "fixture-ingest-credential-".repeat(2),
      SECURITY_FUSION_STATE_DIR: state,
      LOKI_URL: "https://logs.example.com",
      LOKI_READ_TOKEN: "fixture-loki-credential-".repeat(2),
      UI_SECURITY_SOURCES_JSON: JSON.stringify({
        cindertrace_ui: ["192.0.2.2"],
      }),
    }))
      vi.stubEnv(name, value);
    const requests: string[] = [];
    let report:
      { sources: Array<{ source: string; status: string }> } | undefined;
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const url = new URL(input);
        requests.push(url.pathname);
        if (url.pathname.endsWith("/checkpoints"))
          return Response.json({
            success: true,
            allowedSources: allowed,
            data: {},
          });
        if (url.pathname.endsWith("/query_range")) {
          expect(url.searchParams.get("query")).toBe(
            '{job="syslog",syslog_app=~"cindertrace-ui-security"} | syslog_source_ip=~"(::ffff:)?(192[.]0[.]2[.]2)"',
          );
          return Response.json({ status: "success", data: { result: [] } });
        }
        if (url.pathname.endsWith("/source-status")) {
          report = JSON.parse(String(init?.body));
          return Response.json({ success: true }, { status: 202 });
        }
        throw new Error("Unexpected source request");
      }),
    );
    await import("./index.js");
    await vi.waitFor(() => expect(report).toBeDefined());
    expect(report!.sources).toEqual(
      expect.arrayContaining([{ source: "cindertrace_ui", status: "healthy" }]),
    );
    expect(report!.sources.map((x) => x.source).sort()).toEqual(
      [...allowed].sort(),
    );
    expect(
      report!.sources
        .filter((x) => x.source !== "cindertrace_ui")
        .every((x) => x.status === "unconfigured"),
    ).toBe(true);
    expect(requests).toEqual([
      "/api/v1/security-fusion/ingest/checkpoints",
      "/loki/api/v1/query_range",
      "/api/v1/security-fusion/ingest/source-status",
    ]);
  },
);

it("keeps reading UI sign-in records after a line from another sender", async () => {
  vi.resetModules();
  vi.useFakeTimers();
  state = mkdtempSync(join(tmpdir(), "cindertrace-ui-audit-poll-"));
  for (const name of Object.keys(process.env)) vi.stubEnv(name, undefined);
  for (const [name, value] of Object.entries({
    CINDERTRACE_API_URL: "https://api.example.com",
    SECURITY_FUSION_INGEST_SECRET: "fixture-ingest-credential-".repeat(2),
    SECURITY_FUSION_STATE_DIR: state,
    LOKI_URL: "https://logs.example.com",
    LOKI_READ_TOKEN: "fixture-loki-credential-".repeat(2),
    UI_SECURITY_SOURCES_JSON: JSON.stringify({ cindertrace_ui: ["192.0.2.2"] }),
  }))
    vi.stubEnv(name, value);
  const record = {
    schemaVersion: 1,
    eventId: "12345678-1234-1234-1234-123456789abc",
    occurredAt: new Date().toISOString(),
    application: "cindertrace_ui",
    event: "auth.login_failed",
    method: "local",
    accountLabel: "a".repeat(24),
    sourceLabel: "b".repeat(24),
    pairLabel: "c".repeat(24),
    sourceAddress: "198.51.100.1",
  };
  const first = BigInt(Date.now()) * 1_000_000n - 2_000_000_000n;
  const stream = (address: string, at: bigint, line: string) => ({
    stream: { job: "syslog", syslog_app: "cindertrace-ui-security", syslog_source_ip: address },
    values: [[at.toString(), line]],
  });
  let batch: { events: Array<{ sourceEventId: string }>; checkpoints?: Record<string, string> } | undefined;
  const reports: Array<{ sources: Array<{ source: string; status: string; error?: string }> }> = [];
  const starts: string[] = [];
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = new URL(input);
      if (url.pathname.endsWith("/checkpoints"))
        return Response.json({ success: true, allowedSources: ["cindertrace_ui"], data: {} });
      if (url.pathname.endsWith("/query_range")) {
        starts.push(url.searchParams.get("start")!);
        const from = BigInt(starts.at(-1)!);
        return Response.json({
          status: "success",
          data: {
            result: [
              // Another syslog sender using the same application name, then a real record.
              { at: first, line: stream("198.51.100.77", first, "<13>not a sign-in record") },
              { at: first + 1_000n, line: stream("192.0.2.2", first + 1_000n, "<13>ui " + JSON.stringify(record)) },
            ]
              .filter((entry) => entry.at >= from)
              .map((entry) => entry.line),
          },
        });
      }
      if (url.pathname.endsWith("/ingest/events")) {
        batch = JSON.parse(String(init?.body));
        return Response.json({ success: true }, { status: 202 });
      }
      if (url.pathname.endsWith("/source-status")) {
        reports.push(JSON.parse(String(init?.body)));
        return Response.json({ success: true }, { status: 202 });
      }
      throw new Error("Unexpected source request");
    }),
  );
  await import("./index.js");
  await vi.waitFor(() => expect(batch).toBeDefined(), { timeout: 4_000, interval: 100 });
  expect(batch!.events.map((event) => event.sourceEventId)).toEqual([record.eventId]);
  // The checkpoint moves past both lines, so the next poll does not start at the bad one.
  expect(batch!.checkpoints).toEqual({ cindertrace_ui: (first + 1_000n).toString() });
  await vi.advanceTimersByTimeAsync(61_000);
  await vi.waitFor(() => expect(starts.length).toBeGreaterThan(1));
  expect(starts.at(-1)).toBe((first + 1_000n).toString());
  const status = reports.at(-1)!.sources.find((entry) => entry.source === "cindertrace_ui")!;
  expect(status.status).toBe("degraded");
  expect(status.error).toContain("1 UI audit line dropped");
  expect(errors.mock.calls.flat().join(" ")).toContain("UI audit: dropped 1 line");
});
