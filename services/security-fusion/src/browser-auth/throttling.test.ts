import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  ACQUIRE_SCRIPT,
  createAuthProtection,
  FAILURE_SCRIPT,
  NOTE_REFUSAL_SCRIPT,
  READ_SCRIPT,
  RELEASE_SCRIPT,
} from "./throttling.js";

/** A small stand-in for the Redis scripts the limiter runs. */
function memoryStore() {
  const counts = new Map<string, number>();
  const bump = (key: string, by: number) => {
    const next = Math.max(0, (counts.get(key) ?? 0) + by);
    if (next === 0) counts.delete(key);
    else counts.set(key, next);
    return next;
  };
  const store = {
    eval: vi.fn(async (script: string, keyCount: number, ...args: Array<string | number>) => {
      const keys = args.slice(0, keyCount).map(String);
      const argv = args.slice(keyCount).map(Number);
      if (script === READ_SCRIPT) return keys.map((key) => counts.get(key) ?? 0);
      if (script === FAILURE_SCRIPT) return keys.map((key) => bump(key, 1));
      if (script === ACQUIRE_SCRIPT) {
        const [total = "", mine = ""] = keys;
        if ((counts.get(total) ?? 0) >= argv[0]! || (counts.get(mine) ?? 0) >= argv[1]!) return 0;
        bump(total, 1);
        bump(mine, 1);
        return 1;
      }
      if (script === RELEASE_SCRIPT) {
        for (const key of keys) bump(key, -1);
        return 0;
      }
      if (script === NOTE_REFUSAL_SCRIPT) {
        if (counts.has(keys[0]!)) return 0;
        counts.set(keys[0]!, 1);
        return 1;
      }
      throw new Error("unexpected script");
    }),
    del: vi.fn(async (...keys: string[]) => {
      for (const key of keys) counts.delete(key);
    }),
  };
  const sleep = vi.fn(async (_milliseconds: number) => undefined);
  return { store, counts, sleep, begin: createAuthProtection(store, sleep) };
}
type Begin = ReturnType<typeof createAuthProtection>;
/** One sign-in that ends in a wrong password (or, with `ok`, a right one). */
async function attempt(begin: Begin, source: string, username: string, ok = false) {
  const permit = await begin(source, username);
  if (permit.allowed) {
    if (ok) await permit.clearSuccessfulPair();
    else await permit.recordFailure();
  }
  await permit.release();
  return permit;
}
async function failures(total: number) {
  const { begin, sleep } = memoryStore();
  const allowed: boolean[] = [];
  for (let index = 0; index < total; index++)
    allowed.push((await attempt(begin, "198.51.100.1", "alice@example.com")).allowed);
  return { allowed, sleep };
}
beforeEach(() => vi.stubEnv("SESSION_SECRET", "s".repeat(64)));
afterEach(() => vi.unstubAllEnvs());

it("refuses the sixth attempt after five failures for one source and account", async () => {
  const { allowed, sleep } = await failures(6);
  expect(allowed).toEqual([true, true, true, true, true, false]);
  expect(sleep.mock.calls.map(([milliseconds]) => milliseconds)).toEqual([250, 500, 1000, 2000]);
});

it("keeps the default limit when explicitly off", async () => {
  vi.stubEnv("RELAX_AUTH_LIMITS", "false");
  const { allowed } = await failures(6);
  expect(allowed[5]).toBe(false);
});

it("allows repeated failures without delay when relaxed", async () => {
  vi.stubEnv("RELAX_AUTH_LIMITS", "true");
  const { allowed, sleep } = await failures(50);
  expect(allowed.every(Boolean)).toBe(true);
  expect(sleep).not.toHaveBeenCalled();
});

it("still throttles beyond the relaxed ceiling", async () => {
  vi.stubEnv("RELAX_AUTH_LIMITS", "true");
  const { allowed } = await failures(10_001);
  expect(allowed[9_999]).toBe(true);
  expect(allowed[10_000]).toBe(false);
});

it("still bounds concurrent password checks when relaxed", async () => {
  vi.stubEnv("RELAX_AUTH_LIMITS", "true");
  const { begin } = memoryStore();
  const permits = [];
  for (let index = 0; index < 257; index++)
    permits.push(await begin("198.51.100.1", "alice@example.com"));
  expect(permits[255]?.allowed).toBe(true);
  expect(permits[256]?.allowed).toBe(false);
  expect(permits[256]?.retryAfterSeconds).toBe(1);
});

it("never counts sign-ins that succeed", async () => {
  const { begin, counts } = memoryStore();
  for (let index = 0; index < 40; index++)
    expect((await attempt(begin, "198.51.100.1", `user${index % 3}@example.com`, true)).allowed).toBe(true);
  expect(counts.size).toBe(0);
  // Failures still count: the twenty-first attempt after twenty failures from one source is refused.
  const allowed: boolean[] = [];
  for (let index = 0; index < 21; index++)
    allowed.push((await attempt(begin, "198.51.100.1", `other${index}@example.com`)).allowed);
  expect(allowed.slice(0, 20).every(Boolean)).toBe(true);
  expect(allowed[20]).toBe(false);
});

it("does not refuse an account because other addresses failed to sign in to it", async () => {
  const { begin, sleep } = memoryStore();
  // Far more failed attempts at one account than any limit, spread over many addresses.
  for (let address = 1; address <= 60; address++)
    for (let index = 0; index < 4; index++)
      expect((await attempt(begin, `198.51.100.${address}`, "admin")).allowed).toBe(true);
  sleep.mockClear();
  const owner = await begin("203.0.113.9", "Admin");
  expect(owner.allowed).toBe(true);
  // The account is slowed by a bounded amount, never refused.
  expect(sleep).toHaveBeenCalledExactlyOnceWith(2000);
  await owner.clearSuccessfulPair();
  await owner.release();
});

it("does not let a refused address stop other addresses signing in to the same account", async () => {
  const { begin } = memoryStore();
  for (let index = 0; index < 30; index++) await attempt(begin, "198.51.100.1", "admin");
  expect((await begin("198.51.100.1", "admin")).allowed).toBe(false);
  expect((await attempt(begin, "203.0.113.9", "admin", true)).allowed).toBe(true);
});

it("holds no password-check slot while a sign-in waits", async () => {
  const { store, counts } = memoryStore();
  let waiting: (() => void) | undefined;
  const begin = createAuthProtection(store, () => new Promise<void>((resolve) => (waiting = resolve)));
  await attempt(begin, "198.51.100.1", "admin");
  const slow = begin("198.51.100.1", "admin");
  await vi.waitFor(() => expect(waiting).toBeDefined());
  expect([...counts.keys()].filter((key) => key.includes(":concurrency"))).toEqual([]);
  waiting!();
  await (await slow).release();
});

it("keeps one address from holding every password-check slot", async () => {
  const { begin } = memoryStore();
  const held = [];
  for (let index = 0; index < 8; index++) held.push(await begin("198.51.100.1", `user${index}@example.com`));
  expect(held.filter((permit) => permit.allowed)).toHaveLength(2);
  const other = await begin("203.0.113.9", "admin");
  expect(other.allowed).toBe(true);
  for (const permit of [...held, other]) await permit.release();
});

it("asks for one audit record per refused address and interval", async () => {
  const { begin } = memoryStore();
  for (let index = 0; index < 5; index++) await attempt(begin, "198.51.100.1", "admin");
  const refused = [];
  for (let index = 0; index < 20; index++) refused.push(await begin("198.51.100.1", "admin"));
  expect(refused.every((permit) => !permit.allowed)).toBe(true);
  expect(refused.filter((permit) => permit.reportRefusal)).toHaveLength(1);
  expect(refused[0]?.reportRefusal).toBe(true);
});

it("fails closed when storage is unavailable", async () => {
  const broken = createAuthProtection(
    { eval: vi.fn().mockRejectedValue(Error("offline")), del: vi.fn() },
    async () => undefined,
  );
  await expect(broken("198.51.100.1", "admin")).rejects.toThrow();
});
