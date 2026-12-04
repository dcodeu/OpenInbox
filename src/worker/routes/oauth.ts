// OAuth 2.1 sign-in for the MCP endpoint, so an AI client connects by signing in to OpenInbox
// instead of pasting an API key. Clients register themselves (RFC 7591), send the user to the
// web app's consent page, and trade the code for an access token with PKCE (S256 only). The
// access token is an ordinary Inbox API key with the scopes the user approved, so it shows up in
// Settings > API keys and stops working the same ways. Discovery documents: wellKnown() below.
import { Hono, type Context } from 'hono';
import { z } from 'zod';
import type { AppBindings } from '../types';
import { API_SCOPES, type ApiScope } from '../../shared/constants';
import { first, run } from '../db/db';
import { badRequest, HttpError } from '../lib/errors';
import { randomToken, safeEqual, sha256Hex, toBase64Url } from '../lib/crypto';
import { newId } from '../lib/ids';
import { verifyPassword } from '../lib/password';
import { newApiKey } from '../auth/api-key';
import { clientIp, currentUser } from '../auth/middleware';
import { accountKey, assertNotLimited, clientIpKey, countUse, LOGIN_PER_ACCOUNT, recordFailure } from '../auth/rate-limit';
import { audit } from '../services/audit';
import type { UserRow } from '../services/users';
import { MAX_API_KEYS } from './account';

const CODE_TTL = 10 * 60_000;
const REGISTER_PER_IP = { max: 20, windowMs: 60 * 60_000 };
const TOKEN_PER_IP = { max: 30, windowMs: 60_000 };
// Approved by default on the consent page; send is opt-in because mail an agent reads can carry
// instructions for it.
const DEFAULT_SCOPES: ApiScope[] = ['read', 'modify'];

const mcpUrl = (origin: string) => `${origin}/api/v1/mcp`;

// Discovery (RFC 9728 and RFC 8414), served at the site root by index.ts.
export function wellKnown(req: Request): Response {
  const { origin, pathname } = new URL(req.url);
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300' } });
  if (pathname === '/.well-known/oauth-protected-resource' || pathname === '/.well-known/oauth-protected-resource/api/v1/mcp') {
    return json({ resource: mcpUrl(origin), authorization_servers: [origin], scopes_supported: API_SCOPES, bearer_methods_supported: ['header'], resource_name: 'OpenInbox' });
  }
  if (pathname === '/.well-known/oauth-authorization-server') {
    return json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/api/oauth/token`,
      registration_endpoint: `${origin}/api/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: API_SCOPES,
      authorization_response_iss_parameter_supported: true,
    });
  }
  return new Response(JSON.stringify({ error: 'not_found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
}

// https anywhere; http only to this machine (RFC 8252 loopback, used by CLI clients); app schemes
// like cursor:// for native apps. Never script-capable or local-file schemes.
const BLOCKED_SCHEMES = new Set(['javascript:', 'data:', 'file:', 'vbscript:', 'blob:', 'about:', 'http:']);
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
export function redirectUriAllowed(raw: string): boolean {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.hash || raw.length > 2000) return false;
  if (url.protocol === 'https:') return true;
  if (url.protocol === 'http:') return LOOPBACK.has(url.hostname);
  return !BLOCKED_SCHEMES.has(url.protocol);
}

function oauthError(c: Context, status: 400 | 401 | 429, error: string, description: string) {
  c.header('Cache-Control', 'no-store');
  return c.json({ error, error_description: description }, status);
}

// Public endpoints for the client: no cookie, so exempt from CSRF; any origin may call them.
export const oauthPublic = new Hono<AppBindings>();

oauthPublic.use('*', async (c, next) => {
  c.header('Access-Control-Allow-Origin', '*');
  if (c.req.method === 'OPTIONS') {
    c.header('Access-Control-Allow-Methods', 'POST, OPTIONS');
    c.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    return c.body(null, 204);
  }
  return next();
});

const registerSchema = z.object({
  redirect_uris: z.array(z.string().max(2000)).min(1).max(10),
  client_name: z.string().trim().max(100).optional(),
  token_endpoint_auth_method: z.string().optional(),
});

oauthPublic.post('/register', async (c) => {
  if ((await countUse(c.env.DB, clientIpKey('oauth_register', clientIp(c)), REGISTER_PER_IP)) !== null) {
    return oauthError(c, 429, 'too_many_requests', 'Too many client registrations from this address. Try again later.');
  }
  const parsed = registerSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return oauthError(c, 400, 'invalid_client_metadata', z.prettifyError(parsed.error));
  const input = parsed.data;
  if (input.token_endpoint_auth_method && input.token_endpoint_auth_method !== 'none') {
    return oauthError(c, 400, 'invalid_client_metadata', 'Only public clients are supported: use token_endpoint_auth_method "none" with PKCE.');
  }
  const bad = input.redirect_uris.find((u) => !redirectUriAllowed(u));
  if (bad) return oauthError(c, 400, 'invalid_redirect_uri', `Redirect URI not allowed: ${bad}. Use https, http on localhost, or an app scheme.`);
  const id = randomToken(16);
  const name = input.client_name || 'MCP client';
  const now = Date.now();
  await run(c.env.DB, 'INSERT INTO oauth_clients (id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)', id, name, JSON.stringify(input.redirect_uris), now);
  return c.json(
    {
      client_id: id,
      client_name: name,
      redirect_uris: input.redirect_uris,
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      response_types: ['code'],
      client_id_issued_at: Math.floor(now / 1000),
    },
    201,
  );
});

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

oauthPublic.post('/token', async (c) => {
  if ((await countUse(c.env.DB, clientIpKey('oauth_token', clientIp(c)), TOKEN_PER_IP)) !== null) {
    return oauthError(c, 429, 'too_many_requests', 'Too many token requests from this address. Try again in a minute.');
  }
  const form = (c.req.header('content-type') ?? '').includes('application/json') ? await c.req.json().catch(() => ({})) : await c.req.parseBody();
  const field = (k: string) => (typeof form[k] === 'string' ? (form[k] as string) : '');
  if (field('grant_type') !== 'authorization_code') return oauthError(c, 400, 'unsupported_grant_type', 'Only authorization_code is supported.');
  const code = field('code');
  const verifier = field('code_verifier');
  if (!code || !VERIFIER.test(verifier)) return oauthError(c, 400, 'invalid_request', 'Send code and a PKCE code_verifier.');
  // Deleting as we read makes the code single-use even when two requests race.
  const row = await first<{ client_id: string; user_id: number; redirect_uri: string; code_challenge: string; scopes: string; expires_at: number }>(
    c.env.DB,
    'DELETE FROM oauth_codes WHERE code_hash = ? RETURNING client_id, user_id, redirect_uri, code_challenge, scopes, expires_at',
    await sha256Hex(code),
  );
  const challenge = toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
  if (
    !row ||
    row.expires_at <= Date.now() ||
    row.client_id !== field('client_id') ||
    row.redirect_uri !== field('redirect_uri') ||
    !(await safeEqual(challenge, row.code_challenge))
  ) {
    return oauthError(c, 400, 'invalid_grant', 'The authorization code is invalid, expired or already used, or does not match this client.');
  }
  const user = await first<{ status: string }>(c.env.DB, 'SELECT status FROM users WHERE id = ?', row.user_id);
  if (user?.status !== 'active') return oauthError(c, 400, 'invalid_grant', 'This account is not active.');
  const client = await first<{ name: string }>(c.env.DB, 'SELECT name FROM oauth_clients WHERE id = ?', row.client_id);
  const scopes = JSON.parse(row.scopes) as ApiScope[];
  const { key, prefix, hash } = await newApiKey();
  const name = (client?.name ?? 'MCP client').slice(0, 60);
  await run(
    c.env.DB,
    'INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scopes, mailbox_ids, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL)',
    newId(),
    row.user_id,
    name,
    prefix,
    hash,
    row.scopes,
    Date.now(),
  );
  await audit(c.env.DB, { userId: row.user_id, action: 'account.api_key_created', target: prefix, details: { name, scopes, via: 'oauth' }, ip: clientIp(c) });
  c.header('Cache-Control', 'no-store');
  return c.json({ access_token: key, token_type: 'Bearer', scope: scopes.join(' ') });
});

// The consent page's API: needs the signed-in user (cookie, CSRF on POST).
export const oauthConsent = new Hono<AppBindings>();

const authorizeSchema = z.object({
  client_id: z.string().min(1).max(100),
  redirect_uri: z.string().min(1).max(2000),
  response_type: z.literal('code', { error: 'response_type must be code.' }),
  code_challenge: z.string().regex(/^[A-Za-z0-9_-]{43}$/, 'A PKCE code_challenge (S256) is required.'),
  code_challenge_method: z.literal('S256', { error: 'code_challenge_method must be S256.' }),
  scope: z.string().max(200).optional(),
  state: z.string().max(1000).optional(),
  resource: z.string().max(2000).optional(),
});
type AuthorizeParams = z.infer<typeof authorizeSchema>;

// The client and redirect URI are checked first and never redirected to when wrong, so a bad link
// can't bounce the user somewhere else. Everything else is checked after.
async function checkRequest(c: Context<AppBindings>, raw: Record<string, unknown>): Promise<{ params: AuthorizeParams; clientName: string }> {
  const clientId = typeof raw.client_id === 'string' ? raw.client_id : '';
  const redirect = typeof raw.redirect_uri === 'string' ? raw.redirect_uri : '';
  const client = clientId ? await first<{ name: string; redirect_uris: string }>(c.env.DB, 'SELECT name, redirect_uris FROM oauth_clients WHERE id = ?', clientId) : null;
  if (!client) throw new HttpError(400, 'invalid_client', 'This app is not registered with this OpenInbox. Connect it again from the app.');
  if (!(JSON.parse(client.redirect_uris) as string[]).includes(redirect)) throw new HttpError(400, 'invalid_redirect', 'This sign-in link has a return address the app did not register.');
  const parsed = authorizeSchema.safeParse(raw);
  if (!parsed.success) throw badRequest(parsed.error.issues[0]?.message ?? 'Invalid sign-in request.', 'invalid_request');
  const origin = new URL(c.req.url).origin;
  if (parsed.data.resource && !parsed.data.resource.startsWith(`${origin}/api/v1`)) throw badRequest('This sign-in is for a different server.', 'invalid_target');
  return { params: parsed.data, clientName: client.name };
}

const requestedScopes = (scope: string | undefined): ApiScope[] => {
  const asked = (scope ?? '').split(' ').filter((s): s is ApiScope => (API_SCOPES as readonly string[]).includes(s));
  return asked.length ? asked : DEFAULT_SCOPES;
};

function withQuery(uri: string, params: Record<string, string | undefined>): string {
  const url = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
  return url.toString();
}

oauthConsent.get('/authorize', async (c) => {
  const { params, clientName } = await checkRequest(c, c.req.query());
  return c.json({ clientName, redirectHost: new URL(params.redirect_uri).host || params.redirect_uri, requested: requestedScopes(params.scope), email: currentUser(c).email });
});

const approveSchema = z.object({
  params: z.record(z.string(), z.string()),
  allow: z.boolean(),
  scopes: z.array(z.enum(API_SCOPES)).max(API_SCOPES.length).default([]),
  password: z.string().max(256).default(''),
});

oauthConsent.post('/authorize', async (c) => {
  const input = approveSchema.parse(await c.req.json().catch(() => ({})));
  const { params } = await checkRequest(c, input.params);
  const origin = new URL(c.req.url).origin;
  if (!input.allow) return c.json({ redirect: withQuery(params.redirect_uri, { error: 'access_denied', state: params.state, iss: origin }) });

  const user = currentUser(c);
  if (!input.scopes.length) throw badRequest('Choose at least one permission.');
  // Like creating an API key by hand: the token outlives the session, so it takes the password.
  const limitKey = accountKey('oauth_consent', user.email);
  await assertNotLimited(c.env.DB, limitKey, LOGIN_PER_ACCOUNT);
  const row = await first<UserRow>(c.env.DB, 'SELECT * FROM users WHERE id = ?', user.id);
  if (!row || !(await verifyPassword(input.password, row.password_hash))) {
    await recordFailure(c.env.DB, limitKey, LOGIN_PER_ACCOUNT);
    throw new HttpError(400, 'wrong_password', 'Your password is not correct.');
  }
  const count = await first<{ n: number }>(c.env.DB, 'SELECT COUNT(*) AS n FROM api_keys WHERE user_id = ?', user.id);
  if ((count?.n ?? 0) >= MAX_API_KEYS) throw badRequest(`You can have at most ${MAX_API_KEYS} API keys and connected apps. Delete one in Settings > API keys.`);

  const code = randomToken(32);
  const now = Date.now();
  await c.env.DB.batch([
    c.env.DB.prepare('DELETE FROM oauth_codes WHERE expires_at <= ?').bind(now),
    c.env.DB.prepare('INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scopes, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(
      await sha256Hex(code),
      params.client_id,
      user.id,
      params.redirect_uri,
      params.code_challenge,
      JSON.stringify([...new Set(input.scopes)]),
      now + CODE_TTL,
    ),
  ]);
  return c.json({ redirect: withQuery(params.redirect_uri, { code, state: params.state, iss: origin }) });
});

// shortcut: registered clients are never pruned (registration is rate-limited per IP); add a daily
// cleanup of clients with no codes and no keys if the table ever grows.
