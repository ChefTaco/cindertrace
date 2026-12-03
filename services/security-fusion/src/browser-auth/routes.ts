import { appendBrowserSecurityEvent } from "./security-events.js";
import { boundedLoginBody } from "./body.js";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import { localBrowserLoginSchema } from "@cindertrace/contracts";
import type { AppVariables } from "../types/index.js";
import { clientAddress } from "../utils/client-address.js";
import { exactBrowserOrigin } from "./origin.js";
import { logAuditEvent } from "../services/audit-service.js";
import { beginAuthentication } from "./throttling.js";
import { authenticateLocal } from "./credentials.js";
import { verifyTotp } from "./totp.js";
import { setting } from "../config/settings.js";
import { rateLimitMiddleware } from "../middleware/rate-limit.js";
import {
  authLimitsRelaxed,
  RELAXED_AUTH_ATTEMPT_CEILING,
} from "../config/auth-limits.js";
import { incMetric } from "../routes/metrics.js";
import {
  BrowserSessions,
  browserSessions,
  browserAuthEnabled,
  COOKIE_NAME,
  SESSION_DURATION,
} from "./sessions.js";

const Login = localBrowserLoginSchema;
/** Sign-in requests one client address may send in a minute, whatever their outcome. */
export const LOGIN_REQUESTS_PER_MINUTE = 30;
async function peerAddress(
  c: Context<AppVariables>,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  return (await clientAddress(c, env)) || "unverified";
}
type Admission = Awaited<ReturnType<typeof beginAuthentication>>;
type Dependencies = {
  env?: NodeJS.ProcessEnv;
  sessions?: () => Promise<BrowserSessions>;
  admission?: typeof beginAuthentication;
  /** Tests: replaces the per-address request limit on the sign-in route. */
  loginRateLimit?: MiddlewareHandler;
  audit?: (
    action: string,
    actorId: string,
    details: Record<string, unknown>,
    ipAddress?: string,
    username?: string,
  ) => Promise<void>;
};
export function browserAuthRouter(
  dependencies: Dependencies = {},
): Hono<AppVariables> {
  const router = new Hono<AppVariables>(),
    env = dependencies.env ?? process.env;
  const sessions = dependencies.sessions ?? browserSessions,
    admission = dependencies.admission ?? beginAuthentication;
  const audit: NonNullable<Dependencies["audit"]> =
    dependencies.audit ??
    (async (action, actorId, details, ipAddress, username) => {
      await logAuditEvent({
        action,
        actorId,
        ipAddress,
        targetType: "browser-session",
        targetId: actorId,
        details,
      });
      await appendBrowserSecurityEvent(
        action,
        ipAddress ?? "unverified",
        username ?? "",
        env,
      );
    });

  router.use("*", async (c, next) => {
    if (!browserAuthEnabled(env))
      return c.json({ error: "Browser authentication is not configured" }, 404);
    c.header("Cache-Control", "no-store");
    if (
      !["GET", "HEAD"].includes(c.req.method) &&
      !exactBrowserOrigin(c.req.header("Origin"), env)
    )
      return c.json({ error: "Exact browser origin required" }, 403);
    return next();
  });
  // Every sign-in request counts here, per client address, before its body is read.
  // Without Redis the route answers 503 rather than run unmetered password checks.
  const loginRateLimit =
    dependencies.loginRateLimit ??
    rateLimitMiddleware({
      max: authLimitsRelaxed(env)
        ? RELAXED_AUTH_ATTEMPT_CEILING
        : LOGIN_REQUESTS_PER_MINUTE,
      windowMs: 60_000,
      keyPrefix: "local-sign-in",
      failClosed: true,
    });
  router.post("/login", loginRateLimit, async (c) => {
    let permit: Admission | undefined;
    try {
      let raw: string;
      try {
        raw = await boundedLoginBody(c.req.raw);
      } catch {
        return c.json({ error: "Request too large" }, 413);
      }
      let body: z.infer<typeof Login>;
      try {
        body = Login.parse(JSON.parse(raw));
      } catch {
        return c.json({ error: "Invalid authentication request" }, 400);
      }
      // The socket peer, or the forwarded client behind a trusted proxy (the gateway).
      const source = await peerAddress(c, env);
      permit = await admission(source, body.username);
      const labels = {
        source: permit.sourceLabel,
        username: permit.usernameLabel,
        pair: permit.pairLabel,
      };
      if (!permit.allowed) {
        // One record when a client starts being refused, then at most one a minute:
        // a refused client must not be able to fill the audit records.
        if (permit.reportRefusal)
          await audit(
            "auth.login_throttled",
            "anonymous",
            labels,
            source,
            body.username,
          );
        else incMetric("signInRefusalsNotRecorded");
        c.header("Retry-After", String(permit.retryAfterSeconds));
        return c.json({ error: "Too many login attempts" }, 429);
      }
      const account = await authenticateLocal(body.username, body.password, env);
      if (!account) {
        await permit.recordFailure();
        await audit(
          "auth.login_failed",
          "anonymous",
          labels,
          source,
          body.username,
        );
        return c.json({ error: "Invalid credentials" }, 401);
      }
      if (account.totpSecret) {
        // The password was right; the account also needs a fresh authenticator code.
        const step = body.totp === undefined ? null : verifyTotp(account.totpSecret, body.totp);
        if (step === null || !(await (await sessions()).consumeTotpStep(account.username, step))) {
          // A missing code is the first step of a normal sign-in; a wrong one is a guess.
          if (body.totp !== undefined) await permit.recordFailure();
          await audit(
            "auth.login_failed",
            "anonymous",
            { ...labels, reason: body.totp === undefined ? "totp_required" : "totp_invalid" },
            source,
            body.username,
          );
          return c.json(
            { error: body.totp === undefined ? "Authentication code required" : "Invalid credentials", totpRequired: true },
            401,
          );
        }
      }
      const token = await (await sessions()).create(account.username),
        actorId = account.userId;
      await audit(
        "auth.login_succeeded",
        actorId,
        labels,
        source,
        body.username,
      );
      await permit.clearSuccessfulPair();
      setCookie(c, COOKIE_NAME, token, {
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
        path: "/",
        maxAge: SESSION_DURATION,
      });
      return c.json({
        ok: true,
        username: account.username,
        userId: actorId,
        role: account.role,
      });
    } catch {
      await audit(
        "auth.login_error",
        "anonymous",
        { reason: "authentication_unavailable" },
        await peerAddress(c, env).catch(() => "unverified"),
      ).catch(() => undefined);
      return c.json({ error: "Authentication temporarily unavailable" }, 503);
    } finally {
      await permit?.release().catch(() => undefined); // Redis lease expiry is the final safety net.
    }
  });
  router.get("/session", async (c) => {
    try {
      const session = await (
        await sessions()
      ).verify(getCookie(c, COOKIE_NAME) ?? "");
      if (!session) return c.json({ error: "Authentication required" }, 401);
      return c.json({
        username: session.username,
        userId:
          session.userId ?? setting(env, "CINDERTRACE_ADMIN_ACCOUNT_ID") ?? session.username,
        role: session.role,
        provider: session.provider === "oathweave" ? "oathweave" : "local",
      });
    } catch {
      return c.json({ error: "Session verification unavailable" }, 503);
    }
  });
  router.post("/logout", async (c) => {
    try {
      const service = await sessions(),
        session = await service.verify(getCookie(c, COOKIE_NAME) ?? "", false);
      if (session) {
        await service.revoke(session, c.req.query("all") === "true");
        await audit(
          "auth.logout",
          session.userId ?? setting(env, "CINDERTRACE_ADMIN_ACCOUNT_ID") ?? session.username,
          { all: c.req.query("all") === "true" },
          await peerAddress(c, env),
          session.username,
        );
      }
      setCookie(c, COOKIE_NAME, "", {
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
        path: "/",
        maxAge: 0,
      });
      return c.json({ ok: true });
    } catch {
      return c.json(
        { error: "Session revocation unavailable; retry sign out" },
        503,
      );
    }
  });
  return router;
}
