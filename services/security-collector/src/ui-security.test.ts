import { describe, it, expect } from "vitest";
import {
  parseUiSecurity,
  readUiSecurityPage,
  UI_DROP_NOTE_MS,
  UiDropLedger,
  uiSecurityQuery,
  uiWindowStart,
} from "./ui-security.js";
const raw = {
  schemaVersion: 1,
  eventId: "12345678-1234-1234-1234-123456789abc",
  occurredAt: "2026-09-17T10:00:00Z",
  application: "magnus_ui",
  event: "auth.login_failed",
  method: "local",
  accountLabel: "a".repeat(24),
  sourceLabel: "b".repeat(24),
  pairLabel: "c".repeat(24),
  sourceAddress: "192.0.2.1",
  password: "must-not-export",
};
const labels = {
  syslog_app: "magnus-ui-security",
  syslog_source_ip: "192.0.2.2",
};
const sources = { magnus_ui: ["192.0.2.2"] };
describe("UI audit ingestion", () => {
  it("retains the oldest saved checkpoint when a new console source is enabled", () => {
    const now = 2_000_000_000_000_000_000n,
      old = now - 60n * 60n * 1_000_000_000n;
    expect(uiWindowStart([old.toString(), undefined], now)).toBe(old);
    expect(uiWindowStart([], now)).toBe(now - 15n * 60n * 1_000_000_000n);
  });
  it("supports the standalone console alone without legacy UI sources", () => {
    const event = parseUiSecurity(
      JSON.stringify({ ...raw, application: "cindertrace_ui" }),
      { ...labels, syslog_app: "cindertrace-ui-security" },
      { cindertrace_ui: ["192.0.2.2"] },
    )!;
    expect(event.source).toBe("cindertrace_ui");
    expect(event.summary).toContain("Cindertrace");
    expect(event.eventId).toBe("cindertrace_ui:" + raw.eventId);
  });
  it("preserves stable IDs and excludes unexpected secret-bearing fields", () => {
    const event = parseUiSecurity(JSON.stringify(raw), labels, sources)!;
    expect(event.source).toBe("magnus_ui");
    expect(event.kind).toBe("auth.login_failed");
    expect(event.eventId).toBe("magnus_ui:" + raw.eventId);
    expect(JSON.stringify(event)).not.toContain("must-not-export");
    expect(event.entities[0]?.type).toBe("account");
  });
  it("refuses app identity spoofing and unknown forwarding hosts", () => {
    expect(() =>
      parseUiSecurity(
        JSON.stringify(raw),
        { ...labels, syslog_source_ip: "192.0.2.3" },
        sources,
      ),
    ).toThrow("sender");
    expect(() =>
      parseUiSecurity(
        JSON.stringify({ ...raw, application: "aegis_ui" }),
        labels,
        sources,
      ),
    ).toThrow("Invalid");
  });
  it("retains successful logins as informational observations", () => {
    expect(
      parseUiSecurity(
        JSON.stringify({ ...raw, event: "auth.login_succeeded" }),
        labels,
        sources,
      )?.severity,
    ).toBe("info");
  });
  it("drops and counts lines from other senders or with invalid records and keeps reading", () => {
    const entry = (line: string, extra: Record<string, string> = {}) => ({
      line,
      labels: { ...labels, ...extra },
    });
    const next = { ...raw, eventId: "22345678-1234-1234-1234-123456789abc" };
    const page = readUiSecurityPage(
      [
        entry(JSON.stringify(raw)),
        // Another syslog sender writing under the same application name.
        entry(JSON.stringify(raw), { syslog_source_ip: "198.51.100.77" }),
        entry("<13>not json at all"),
        entry("{" + "a".repeat(5000)),
        entry(JSON.stringify({ ...raw, event: "auth.made_up" })),
        entry(JSON.stringify(next)),
        entry("unrelated line", { syslog_app: "other-app" }),
      ],
      sources,
    );
    expect(page.events.map((event) => event.sourceEventId)).toEqual([raw.eventId, next.eventId]);
    expect(page.dropped).toEqual({ magnus_ui: 4 });
  });
  it("counts a dropped line once when the next poll reads it again", () => {
    const foreign = {
      line: JSON.stringify(raw),
      labels: { ...labels, syslog_source_ip: "198.51.100.77" },
      timestampNs: 5n,
      fingerprint: "fixture-fingerprint",
    };
    const first = readUiSecurityPage([foreign], sources);
    expect(first.dropped).toEqual({ magnus_ui: 1 });
    const again = readUiSecurityPage([foreign], sources, first.boundaryDropped);
    expect(again.dropped).toEqual({});
    expect([...again.boundaryDropped]).toEqual(["fixture-fingerprint"]);
  });
  it("marks a source degraded while lines were dropped recently", () => {
    const ledger = new UiDropLedger();
    expect(ledger.note("magnus_ui", 0)).toBeUndefined();
    ledger.record({ magnus_ui: 4 }, 1_000);
    ledger.record({}, 2_000);
    expect(ledger.total("magnus_ui")).toBe(4);
    expect(ledger.note("magnus_ui", 2_000)).toContain("4 UI audit lines dropped");
    expect(ledger.note("cindertrace_ui", 2_000)).toBeUndefined();
    expect(ledger.note("magnus_ui", 1_000 + UI_DROP_NOTE_MS + 1)).toBeUndefined();
  });
  it("asks Loki only for lines from the configured hosts when they are addresses", () => {
    expect(uiSecurityQuery({ magnus_ui: ["192.0.2.2"], cindertrace_ui: ["192.0.2.3", "2001:db8::5"] })).toBe(
      '{job="syslog",syslog_app=~"magnus-ui-security|cindertrace-ui-security"} | syslog_source_ip=~"(::ffff:)?(192[.]0[.]2[.]2|192[.]0[.]2[.]3|2001:db8::5)"',
    );
    // A host that is not a plain address is never written into the query.
    expect(uiSecurityQuery({ magnus_ui: ['192.0.2.2"} or {job="x'] })).toBe(
      '{job="syslog",syslog_app=~"magnus-ui-security"}',
    );
    expect(uiSecurityQuery({ aegis_ui: [], magnus_ui: ["192.0.2.2"] })).toContain('syslog_app=~"magnus-ui-security"');
  });
});
