import { expect, it } from "vitest";
import {
  configuredCollectorCredentials,
  MIN_COLLECTOR_SECRET_LENGTH,
} from "./security-fusion-ingest.js";

const registry = (secret: string | { secret: string }) => ({
  SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON: JSON.stringify({ "collector-a": secret }),
});

it("refuses a collector secret shorter than 32 characters in either setting", () => {
  expect(MIN_COLLECTOR_SECRET_LENGTH).toBe(32);
  for (const length of [16, 31]) {
    const short = "f".repeat(length);
    expect(() => configuredCollectorCredentials(registry(short))).toThrow("at least 32 characters");
    expect(() => configuredCollectorCredentials(registry({ secret: short }))).toThrow("at least 32 characters");
    expect(() => configuredCollectorCredentials({ SECURITY_FUSION_INGEST_SECRET: short })).toThrow("shorter than 32");
  }
});

it("accepts the secrets the installers generate", () => {
  // `npm run init` and the suite installer both write 64 hexadecimal characters.
  const generated = "f".repeat(64);
  expect(configuredCollectorCredentials(registry(generated)).get("collector-a")?.secret).toBe(generated);
  expect(configuredCollectorCredentials(registry({ secret: "f".repeat(32) })).size).toBe(1);
  expect(
    configuredCollectorCredentials({ SECURITY_FUSION_INGEST_SECRET: generated }).get("magnus-security-collector")?.secret,
  ).toBe(generated);
});
