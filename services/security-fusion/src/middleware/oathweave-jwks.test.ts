import { afterEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { AppVariables } from '../types/index.js';
import { createOathweaveVerifier } from './oathweave.js';

/**
 * The identity provider's key set is read with a size bound and checked before it is used
 * (hive-common 0.12.1). An answer that is too large or is not a key set must refuse the token,
 * never accept it and never surface as an unhandled error.
 */
const issuer = 'https://identity.example.com';
const options = {
  issuer,
  audience: 'cindertrace',
  jwksUrl: `${issuer}/jwks`,
  userinfoUrl: `${issuer}/userinfo`,
};
const OVERSIZED_BYTES = 262_144 + 1;

type JwksAnswer = 'valid' | 'oversized' | 'not-a-key-set' | 'not-json';

async function fixture() {
  const keys = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(keys.publicKey)), kid: 'synthetic-key', alg: 'RS256', use: 'sig' };
  const keySet = JSON.stringify({ keys: [jwk] });
  let answer: JwksAnswer = 'valid';
  let jwksRequests = 0;
  const fetchStub = (async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === options.jwksUrl) {
      jwksRequests += 1;
      const headers = { 'content-type': 'application/json' };
      if (answer === 'valid') return new Response(keySet, { headers });
      // Still valid JSON holding the real key: only its size makes it unacceptable.
      if (answer === 'oversized')
        return new Response(JSON.stringify({ keys: [jwk], padding: 'x'.repeat(OVERSIZED_BYTES) }), { headers });
      if (answer === 'not-a-key-set') return new Response(JSON.stringify({ keys: 'synthetic' }), { headers });
      return new Response('<html>synthetic sign-in page</html>', { headers: { 'content-type': 'text/html' } });
    }
    if (url === options.userinfoUrl)
      return Response.json({ sub: 'synthetic-subject', name: 'Synthetic User' });
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
  const at = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({
    actorType: 'USER',
    clientId: 'synthetic-client',
    sessionId: 'synthetic-session',
    permissions: ['cindertrace:view'],
    roles: ['VIEWER'],
    auth_time: at - 30,
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'synthetic-key' })
    .setIssuer(issuer)
    .setSubject('synthetic-subject')
    .setAudience('cindertrace')
    .setJti('synthetic-token')
    .setIssuedAt(at)
    .setExpirationTime(at + 300)
    .sign(keys.privateKey);
  return {
    fetchStub,
    token,
    serve: (next: JwksAnswer) => {
      answer = next;
    },
    jwksRequests: () => jwksRequests,
  };
}

describe('Oathweave key set answers', () => {
  it('verifies a token against a key set fetched from the identity provider', async () => {
    const { fetchStub, token, jwksRequests } = await fixture();
    const verify = createOathweaveVerifier(options, { fetch: fetchStub });
    await expect(verify(token)).resolves.toMatchObject({
      subject: 'synthetic-subject',
      sessionId: 'synthetic-session',
      permissions: ['cindertrace:view'],
    });
    expect(jwksRequests()).toBe(1);
  });

  it.each(['oversized', 'not-a-key-set', 'not-json'] as const)(
    'refuses the token as jwks_unavailable when the key set answer is %s',
    async (answer) => {
      const { fetchStub, token, serve, jwksRequests } = await fixture();
      serve(answer);
      const verify = createOathweaveVerifier(options, { fetch: fetchStub });
      await expect(verify(token)).rejects.toMatchObject({
        name: 'OathweaveError',
        reason: 'jwks_unavailable',
        status: 503,
      });
      expect(jwksRequests()).toBeGreaterThan(0);
    },
  );
});

describe('API bearer authentication when the key set answer is unacceptable', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  /** The API's own middleware and error handler, with a verifier built from the environment. */
  async function api(fetchStub: typeof fetch) {
    vi.resetModules();
    vi.stubGlobal('fetch', fetchStub);
    vi.stubEnv('OATHWEAVE_ISSUER', issuer);
    vi.stubEnv('OATHWEAVE_JWKS_URL', options.jwksUrl);
    vi.stubEnv('OATHWEAVE_USERINFO_URL', options.userinfoUrl);
    vi.stubEnv(
      'CINDERTRACE_OATHWEAVE_IDENTITIES_JSON',
      JSON.stringify([{ issuer, subject: 'synthetic-subject', localUserId: 'synthetic-user-id', role: 'VIEWER' }]),
    );
    const { authMiddleware } = await import('./auth.js');
    const { errorHandler } = await import('./error-handler.js');
    const app = new Hono<AppVariables>();
    app.onError(errorHandler);
    app.use('*', authMiddleware);
    app.get('/api/v1/security-fusion/summary', (c) => c.json({ userId: c.get('user').userId }));
    return (token: string) =>
      app.request('/api/v1/security-fusion/summary', { headers: { Authorization: `Bearer ${token}` } });
  }

  it('answers 200 with a valid key set', async () => {
    const { fetchStub, token } = await fixture();
    const response = await (await api(fetchStub))(token);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ userId: 'synthetic-user-id' });
  });

  it.each(['oversized', 'not-a-key-set', 'not-json'] as const)(
    'answers 401 UNAUTHORIZED, not 500, when the key set answer is %s',
    async (answer) => {
      const { fetchStub, token, serve, jwksRequests } = await fixture();
      serve(answer);
      const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      try {
        const response = await (await api(fetchStub))(token);
        expect(response.status).toBe(401);
        const body = await response.text();
        expect(JSON.parse(body)).toEqual({
          success: false,
          error: { code: 'UNAUTHORIZED', message: 'Invalid or unlinked identity session' },
        });
        expect(body).not.toMatch(/stack|node_modules|at\s+\S+\s+\(/);
        expect(jwksRequests()).toBeGreaterThan(0);
      } finally {
        errors.mockRestore();
      }
    },
  );
});
