import { beforeEach, describe, expect, it } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import worker from '../../src/worker/index';
import { useFakeApis } from '../helpers/fake';
import { Client, ORIGIN, setupInstance } from '../helpers/client';

async function raw(method: string, path: string, init: { body?: string; headers?: Record<string, string> } = {}) {
  const ctx = createExecutionContext();
  const res = await worker.fetch(new Request(ORIGIN + path, { method, headers: init.headers, body: init.body }), env, ctx);
  await waitOnExecutionContext(ctx);
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}

const json = (body: unknown) => ({ body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
const form = (fields: Record<string, string>) => ({ body: new URLSearchParams(fields).toString(), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });

const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function pkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
  return { verifier, challenge };
}

const REDIRECT = 'http://localhost:33418/callback';
const PASSWORD = 'correct horse battery';

describe('OAuth sign-in for MCP', () => {
  let admin: Client;
  beforeEach(async () => {
    useFakeApis();
    admin = new Client();
    await setupInstance(admin);
  });

  const register = async (redirect_uris = [REDIRECT], extra: Record<string, unknown> = {}) =>
    raw('POST', '/api/oauth/register', json({ client_name: 'Claude', redirect_uris, ...extra }));

  async function authorizeParams(clientId: string, challenge: string, extra: Record<string, string> = {}) {
    return { client_id: clientId, redirect_uri: REDIRECT, response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', scope: 'read modify send', state: 'xyz', ...extra };
  }

  async function getCode(clientId: string, challenge: string, scopes = ['read', 'modify']) {
    const params = await authorizeParams(clientId, challenge);
    const { redirect } = await admin.post<{ redirect: string }>('/api/oauth/authorize', { params, allow: true, scopes, password: PASSWORD });
    const url = new URL(redirect);
    expect(url.origin + url.pathname).toBe(REDIRECT);
    expect(url.searchParams.get('state')).toBe('xyz');
    expect(url.searchParams.get('iss')).toBe(ORIGIN);
    return url.searchParams.get('code')!;
  }

  const exchange = (fields: Record<string, string>) => raw('POST', '/api/oauth/token', form({ grant_type: 'authorization_code', redirect_uri: REDIRECT, ...fields }));
  const mcpTools = (token: string) =>
    raw('POST', '/api/v1/mcp', {
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}` },
    });

  it('publishes discovery documents and points unauthenticated MCP clients at them', async () => {
    const pr = await raw('GET', '/.well-known/oauth-protected-resource/api/v1/mcp');
    expect(pr.body).toMatchObject({ resource: ORIGIN + '/api/v1/mcp', authorization_servers: [ORIGIN] });
    const as = await raw('GET', '/.well-known/oauth-authorization-server');
    expect(as.body).toMatchObject({ issuer: ORIGIN, code_challenge_methods_supported: ['S256'], token_endpoint: ORIGIN + '/api/oauth/token' });
    const unauth = await raw('POST', '/api/v1/mcp', json({ jsonrpc: '2.0', id: 1, method: 'ping' }));
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get('WWW-Authenticate')).toBe(`Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/api/v1/mcp"`);
  });

  it('accepts only safe redirect URIs and public clients', async () => {
    for (const bad of ['javascript:alert(1)', 'http://evil.test/cb', 'https://app.test/cb#frag', 'data:text/html,hi', 'not a url']) {
      expect((await register([bad])).body.error).toBe('invalid_redirect_uri');
    }
    expect((await register([REDIRECT], { token_endpoint_auth_method: 'client_secret_basic' })).body.error).toBe('invalid_client_metadata');
    const ok = await register([REDIRECT, 'https://claude.ai/api/mcp/auth_callback', 'cursor://anysphere.cursor-retrieval/oauth/callback']);
    expect(ok.status).toBe(201);
    expect(ok.body.client_id).toBeTypeOf('string');
  });

  it('signs an app in with PKCE and gives it exactly the approved scopes', async () => {
    const clientId = (await register()).body.client_id as string;
    const { verifier, challenge } = await pkce();
    const consent = await admin.get<{ clientName: string; redirectHost: string; requested: string[] }>(`/api/oauth/authorize?${new URLSearchParams(await authorizeParams(clientId, challenge))}`);
    expect(consent).toMatchObject({ clientName: 'Claude', redirectHost: 'localhost:33418', requested: ['read', 'modify', 'send'] });

    // Wrong password: no code.
    expect(await admin.status('POST', '/api/oauth/authorize', { params: await authorizeParams(clientId, challenge), allow: true, scopes: ['read'], password: 'nope nope nope' })).toBe(400);

    const code = await getCode(clientId, challenge);
    const token = await exchange({ code, code_verifier: verifier, client_id: clientId });
    expect(token.status).toBe(200);
    expect(token.body).toMatchObject({ token_type: 'Bearer', scope: 'read modify' });
    expect(token.headers.get('Cache-Control')).toBe('no-store');

    const tools = ((await mcpTools(token.body.access_token)).body.result.tools as { name: string }[]).map((t) => t.name);
    expect(tools).toContain('update_threads');
    expect(tools).not.toContain('send_message');

    // Single use.
    expect((await exchange({ code, code_verifier: verifier, client_id: clientId })).body.error).toBe('invalid_grant');

    // It is an ordinary API key: listed, and deleting it disconnects the app.
    const keys = await admin.get<{ id: number; name: string; scopes: string[] }[]>('/api/account/api-keys');
    expect(keys).toEqual([expect.objectContaining({ name: 'Claude', scopes: ['read', 'modify'] })]);
    await admin.request('DELETE', `/api/account/api-keys/${keys[0].id}`);
    expect((await mcpTools(token.body.access_token)).status).toBe(401);
  });

  it('refuses a wrong verifier, client, redirect or an expired code, and burns the code', async () => {
    const clientId = (await register()).body.client_id as string;
    const other = (await register()).body.client_id as string;
    const { verifier, challenge } = await pkce();

    const c1 = await getCode(clientId, challenge);
    expect((await exchange({ code: c1, code_verifier: (await pkce()).verifier, client_id: clientId })).body.error).toBe('invalid_grant');
    // The failed attempt used the code up.
    expect((await exchange({ code: c1, code_verifier: verifier, client_id: clientId })).body.error).toBe('invalid_grant');

    const c2 = await getCode(clientId, challenge);
    expect((await exchange({ code: c2, code_verifier: verifier, client_id: other })).body.error).toBe('invalid_grant');

    const c3 = await getCode(clientId, challenge);
    expect((await exchange({ code: c3, code_verifier: verifier, client_id: clientId, redirect_uri: 'http://localhost:1/other' })).body.error).toBe('invalid_grant');

    const c4 = await getCode(clientId, challenge);
    await env.DB.prepare('UPDATE oauth_codes SET expires_at = ?').bind(Date.now() - 1).run();
    expect((await exchange({ code: c4, code_verifier: verifier, client_id: clientId })).body.error).toBe('invalid_grant');

    expect((await exchange({ code: 'made-up', code_verifier: verifier, client_id: clientId })).body.error).toBe('invalid_grant');
    expect((await raw('POST', '/api/oauth/token', form({ grant_type: 'password', username: 'a', password: 'b' }))).body.error).toBe('unsupported_grant_type');
    expect(await admin.get('/api/account/api-keys')).toEqual([]);
  });

  it('never redirects to an unregistered address and keeps the consent API behind the session', async () => {
    const clientId = (await register()).body.client_id as string;
    const { challenge } = await pkce();
    const q = (extra: Record<string, string>) => `/api/oauth/authorize?${new URLSearchParams({ ...(awaitless(clientId, challenge)), ...extra })}`;
    expect(await admin.status('GET', q({ redirect_uri: 'https://evil.test/cb' }))).toBe(400);
    expect(await admin.status('GET', q({ client_id: 'unknown' }))).toBe(400);
    expect(await admin.status('GET', q({ code_challenge_method: 'plain' }))).toBe(400);
    expect(await admin.status('GET', q({ resource: 'https://other.test/api/v1/mcp' }))).toBe(400);

    // Deny goes back with access_denied and no code.
    const denied = await admin.post<{ redirect: string }>('/api/oauth/authorize', { params: awaitless(clientId, challenge), allow: false });
    expect(new URL(denied.redirect).searchParams.get('error')).toBe('access_denied');
    expect(new URL(denied.redirect).searchParams.get('code')).toBeNull();

    // No session: no consent. A cross-site POST is stopped by CSRF.
    expect((await raw('GET', q({}))).status).toBe(401);
    expect((await raw('POST', '/api/oauth/authorize', json({ params: awaitless(clientId, challenge), allow: true }))).status).toBe(403);
  });
});

// Synchronous twin of authorizeParams for building query strings.
function awaitless(clientId: string, challenge: string): Record<string, string> {
  return { client_id: clientId, redirect_uri: REDIRECT, response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', scope: 'read', state: 'xyz' };
}
