import type { SecurityFusionEvent } from "@cindertrace/contracts";
import { createSocket } from "node:dgram";
import type { AddressInfo } from "node:net";
import { afterEach, expect, it } from "vitest";
import { BoundedSecurityEventQueue } from "./runtime-security.js";
import { listenUdp, readUdpListenerConfig, type UdpListener } from "./udp-listener.js";

const open: UdpListener[] = [];
afterEach(() => {
  for (const listener of open.splice(0)) listener.socket.close();
});

function event(eventId: string): SecurityFusionEvent {
  return {
    schemaVersion: "1.0",
    eventId,
    source: "unifi_ids",
    sourceEventId: eventId,
    kind: "test.event",
    observedAt: "2026-08-07T20:00:00.000Z",
    severity: "info",
    confidence: 1,
    summary: `Event ${eventId}`,
    entities: [],
    attributes: {},
    evidence: [],
  };
}

it("refuses to listen beyond loopback without a list of allowed senders", () => {
  const enabled = { SECURITY_FUSION_UDP_ENABLED: "true" };
  expect(readUdpListenerConfig(enabled, 1000).bind).toBe("127.0.0.1");
  for (const bind of ["0.0.0.0", "192.0.2.10", "collector.example.com"])
    expect(() => readUdpListenerConfig({ ...enabled, SECURITY_FUSION_BIND: bind }, 1000)).toThrow(
      "SECURITY_FUSION_UDP_SENDERS",
    );
  expect(() =>
    readUdpListenerConfig({ ...enabled, SECURITY_FUSION_BIND: "0.0.0.0", SECURITY_FUSION_UDP_SENDERS: "192.0.2.1" }, 1000),
  ).not.toThrow();
  // The inputs are off by default, and then the bind address is not judged.
  expect(readUdpListenerConfig({ SECURITY_FUSION_BIND: "0.0.0.0" }, 1000).enabled).toBe(false);
});

it("accepts loopback senders only by default, and only listed senders with a list", () => {
  const local = readUdpListenerConfig({ SECURITY_FUSION_UDP_ENABLED: "true" }, 1000);
  expect(local.accepts("127.0.0.1")).toBe(true);
  expect(local.accepts("192.0.2.1")).toBe(false);
  const listed = readUdpListenerConfig(
    {
      SECURITY_FUSION_UDP_ENABLED: "true",
      SECURITY_FUSION_BIND: "0.0.0.0",
      SECURITY_FUSION_UDP_SENDERS: "192.0.2.1, 198.51.100.0/24 2001:db8::/32",
    },
    1000,
  );
  expect(listed.accepts("192.0.2.1")).toBe(true);
  expect(listed.accepts("::ffff:192.0.2.1")).toBe(true);
  expect(listed.accepts("198.51.100.200")).toBe(true);
  expect(listed.accepts("2001:db8::7")).toBe(true);
  expect(listed.accepts("192.0.2.2")).toBe(false);
  expect(listed.accepts("127.0.0.1")).toBe(false);
  expect(listed.accepts("not-an-address")).toBe(false);
  for (const value of ["gateway.example.com", "192.0.2.1/33", "192.0.2.1/24/1", "2001:db8::/129"])
    expect(() =>
      readUdpListenerConfig({ SECURITY_FUSION_UDP_ENABLED: "true", SECURITY_FUSION_UDP_SENDERS: value }, 1000),
    ).toThrow("IP addresses or CIDR ranges");
});

it("gives datagram inputs a quarter of the queue unless a budget is set", () => {
  expect(readUdpListenerConfig({}, 10_000).maxQueuedEvents).toBe(2_500);
  expect(readUdpListenerConfig({ SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS: "50" }, 10_000).maxQueuedEvents).toBe(50);
  for (const value of ["0", "10001", "many"])
    expect(() => readUdpListenerConfig({ SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS: value }, 10_000)).toThrow(
      "SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS",
    );
});

it("keeps a flood of datagram events from filling the queue for other sources", () => {
  const queue = new BoundedSecurityEventQueue(8);
  const results = Array.from({ length: 6 }, (_, index) => queue.enqueue(event(`udp-${index}`), 2));
  expect(results).toEqual(["accepted", "accepted", "full", "full", "full", "full"]);
  // Other sources still have their places.
  for (let index = 0; index < 6; index++) expect(queue.enqueue(event(`poll-${index}`))).toBe("accepted");
  expect(queue.enqueue(event("poll-6"))).toBe("full");
  // Sent events give their places back.
  expect(queue.take(2).map((taken) => taken.eventId)).toEqual(["udp-0", "udp-1"]);
  expect(queue.enqueue(event("udp-9"), 2)).toBe("accepted");
});

async function sendTo(port: number, text: string): Promise<void> {
  const sender = createSocket("udp4");
  await new Promise<void>((resolve, reject) =>
    sender.send(text, port, "127.0.0.1", (error) => (error ? reject(error) : resolve())),
  );
  sender.close();
}
async function listening(listener: UdpListener): Promise<number> {
  open.push(listener);
  await new Promise<void>((resolve) => listener.socket.once("listening", () => resolve()));
  return (listener.socket.address() as AddressInfo).port;
}

it("discards and counts datagrams from senders that are not allowed, before parsing them", async () => {
  const received: string[] = [];
  const reports: number[] = [];
  const refusing = listenUdp({
    port: 0,
    // The test sender is 127.0.0.1, which this list does not name.
    config: { bind: "127.0.0.1", accepts: readUdpListenerConfig({ SECURITY_FUSION_UDP_SENDERS: "192.0.2.1" }, 100).accepts },
    onDatagram: (message) => received.push(message.toString()),
    onRefused: (total) => reports.push(total),
  });
  const refusingPort = await listening(refusing);
  for (let index = 0; index < 3; index++) await sendTo(refusingPort, "forged alert");
  await expect.poll(() => refusing.refused()).toBe(3);
  expect(received).toEqual([]);
  // Reported once, not once for each datagram.
  expect(reports).toEqual([1]);

  const accepting = listenUdp({
    port: 0,
    config: { bind: "127.0.0.1", accepts: readUdpListenerConfig({}, 100).accepts },
    onDatagram: (message, address) => received.push(`${address} ${message.toString()}`),
  });
  await sendTo(await listening(accepting), "real alert");
  await expect.poll(() => received).toEqual(["127.0.0.1 real alert"]);
  expect(accepting.refused()).toBe(0);
});
