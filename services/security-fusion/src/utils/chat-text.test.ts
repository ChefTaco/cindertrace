import { expect, it } from "vitest";
import { caseNotificationMessage, chatLiteral } from "./chat-text.js";

/** The mention pattern chat servers in the suite apply to a message. */
const mentions = (message: string) =>
  [...message.matchAll(/@([a-z0-9._-]+)/giu)].map((match) => match[1]);

it("keeps text from events from naming people, formatting or linking", () => {
  const hostile =
    "@channel **urgent** [reset your password](https://attacker.example/reset) `x` @admin\n# heading\n> quote";
  const literal = chatLiteral(hostile);
  expect(mentions(literal)).toEqual([]);
  expect(literal.startsWith("`") && literal.endsWith("`")).toBe(true);
  // One code span on one line: nothing inside can close it or start a new block.
  expect(literal.slice(1, -1)).not.toMatch(/[`\n\r]/u);
  expect(literal).not.toContain("https://");
  expect(literal).toContain("attacker.example/reset");
});

it("removes hidden and reordering characters and bounds the length", () => {
  expect(chatLiteral("safe\u202Eevil\u200B\u0007 text")).toBe("`safeevil text`");
  const long = chatLiteral("a".repeat(1000), 50);
  expect([...long]).toHaveLength(53);
  expect(long.endsWith("…`")).toBe(true);
  expect(chatLiteral(" \n ")).toBe("`-`");
  expect(mentions(chatLiteral("\uff20all"))).toEqual([]);
});

it("builds the case notification with the title and summary as literals", () => {
  const message = caseNotificationMessage(
    {
      id: "case-fixture-1",
      severity: "high",
      title: "identity access · @all see [here](https://attacker.example)",
      summary: "Failed sign-ins\n**Security Fusion CRITICAL case resolved**\nCase: other",
    },
    "opened",
  );
  const lines = message.split("\n");
  expect(lines).toHaveLength(4);
  expect(lines[0]).toBe("**Security Fusion HIGH case opened**");
  expect(lines[3]).toBe("Case: case-fixture-1");
  expect(mentions(message)).toEqual([]);
  expect(lines[2]).toBe("`Failed sign-ins **Security Fusion CRITICAL case resolved** Case: other`");
  // Ordinary titles read as before, inside the literal.
  expect(caseNotificationMessage({ id: "c", severity: "critical", title: "malware · host-1 (192.0.2.7)", summary: "Agent alert" }, "escalated").split("\n")[1]).toBe(
    "`malware · host-1 (192.0.2.7)`",
  );
});
