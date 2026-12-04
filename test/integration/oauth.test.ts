import { beforeEach, describe, expect, it } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import worker from '../../src/worker/index';
import { useFakeApis } from '../helpers/fake';
import { Client, deliver, email, ORIGIN, setupInstance } from '../helpers/client';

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

  const consent = async (params: Record<string, string>) =>
    admin.get<{ clientName: string; redirectHost: string; requested: string[]; mailboxes: { id: number; address: string; canSend: boolean }[] }>(
      `/api/oauth/authorize?${new URLSearchParams(params)}`,
    );

  async function getCode(clientId: string, challenge: string, scopes = ['read', 'modify'], mailboxes?: Record<number, string[]>) {
    const params = await authorizeParams(clientId, challenge);
    const picks = mailboxes ?? { [(await consent(params)).mailboxes[0].id]: scopes };
    const { redirect } = await admin.post<{ redirect: string }>('/api/oauth/authorize', { params, allow: true, mailboxes: picks });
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
    expect((await register([REDIRECT], { token_endpoint_auth_method: 'private_key_jwt' })).body.error).toBe('invalid_client_metadata');
    const ok = await register([REDIRECT, 'https://claude.ai/api/mcp/auth_callback', 'cursor://anysphere.cursor-retrieval/oauth/callback']);
    expect(ok.status).toBe(201);
    expect(ok.body.client_id).toBeTypeOf('string');
  });

  it('signs an app in with PKCE and gives it exactly the approved scopes', async () => {
    const clientId = (await register()).body.client_id as string;
    const { verifier, challenge } = await pkce();
    expect(await consent(await authorizeParams(clientId, challenge))).toMatchObject({
      clientName: 'Claude',
      redirectHost: 'localhost:33418',
      requested: ['read', 'modify', 'send'],
      mailboxes: [{ address: 'admin@example.com', canSend: true }],
    });

    // No password, but at least one inbox with at least one permission.
    expect(await admin.status('POST', '/api/oauth/authorize', { params: await authorizeParams(clientId, challenge), allow: true, mailboxes: {} })).toBe(400);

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

  it('limits the token to the chosen inboxes and to what was chosen in each', async () => {
    const boxes = await admin.get<{ id: number; domainId: number }[]>('/api/admin/mailboxes');
    const adminId = (await admin.get<{ user: { id: number } }>('/api/auth/session')).user.id;
    const a = boxes[0].id;
    const b = (await admin.post<{ id: number }>('/api/admin/mailboxes', { localPart: 'sales', domainId: boxes[0].domainId, members: [{ userId: adminId, canSend: true }] })).id;
    const c = (await admin.post<{ id: number }>('/api/admin/mailboxes', { localPart: 'support', domainId: boxes[0].domainId, members: [{ userId: adminId, canSend: false }] })).id;
    for (const to of ['admin@example.com', 'sales@example.com', 'support@example.com']) {
      await deliver(email({ subject: `Hi ${to}`, messageId: `${to}@dest.test` }), { from: 'lead@dest.test', to });
    }
    const thread = async (mailbox: number) => (await env.DB.prepare('SELECT id FROM threads WHERE mailbox_id = ?').bind(mailbox).first<{ id: number }>())!.id;

    const clientId = (await register()).body.client_id as string;
    const { verifier, challenge } = await pkce();
    const params = await authorizeParams(clientId, challenge);
    expect((await consent(params)).mailboxes).toEqual([
      { id: a, address: 'admin@example.com', canSend: true },
      { id: b, address: 'sales@example.com', canSend: true },
      { id: c, address: 'support@example.com', canSend: false },
    ]);
    // Send is refused where the user can't send, and inboxes they aren't in are refused.
    expect(await admin.status('POST', '/api/oauth/authorize', { params, allow: true, mailboxes: { [c]: ['read', 'send'] } })).toBe(400);
    expect(await admin.status('POST', '/api/oauth/authorize', { params, allow: true, mailboxes: { 999999: ['read'] } })).toBe(400);

    // Send only on A, read only on B, nothing on C.
    const code = await getCode(clientId, challenge, [], { [a]: ['send'], [b]: ['read'] });
    const token = (await exchange({ code, code_verifier: verifier, client_id: clientId })).body.access_token as string;
    const call = (method: string, path: string, body?: unknown) =>
      raw(method, '/api/v1' + path, { body: body === undefined ? undefined : JSON.stringify(body), headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` } });

    const listed = (await call('GET', '/mailboxes')).body.mailboxes as { address: string; canSend: boolean }[];
    expect(listed.map((m) => [m.address, m.canSend])).toEqual([
      ['admin@example.com', true],
      ['sales@example.com', false],
    ]);
    const send = (from: string) => call('POST', '/messages', { from, to: ['x@dest.test'], subject: 'Hi', text: 'Hi' });
    expect((await send('admin@example.com')).status).toBe(201);
    expect((await send('sales@example.com')).body.error.code).toBe('bad_from');
    expect((await send('support@example.com')).body.error.code).toBe('bad_from');

    // Reads reach B only: not A (send only) and not C (not chosen).
    expect((await call('GET', `/threads/${await thread(b)}`)).status).toBe(200);
    expect((await call('GET', `/threads/${await thread(a)}`)).status).toBe(403);
    expect((await call('GET', `/threads/${await thread(c)}`)).status).toBe(404);
    expect((await call('GET', `/threads?mailbox=${c}`)).status).toBe(404);
    const found = ((await call('GET', '/search?q=Hi')).body.threads as { mailboxId: number }[]).map((t) => t.mailboxId);
    expect(new Set(found)).toEqual(new Set([b]));
    // Organize was not granted anywhere.
    expect((await call('POST', '/threads/actions', { threadIds: [await thread(b)], action: 'read' })).status).toBe(403);

    const keys = await admin.get<{ mailboxIds: number[] | null; scopes: string[] }[]>('/api/account/api-keys');
    expect(keys[0]).toMatchObject({ mailboxIds: [a, b], scopes: ['read', 'send'] });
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