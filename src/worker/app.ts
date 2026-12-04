// The Hono API. Static assets (the web app) are served by Cloudflare before the Worker runs;
// wrangler.jsonc sends only /api/* here (run_worker_first).
import { Hono } from 'hono';
import type { AppBindings } from './types';
import type { Env } from './env';
import { errorMessage, HttpError } from './lib/errors';
import { errorResponse } from './error-response';
import { ensureMigrated } from './db/migrate';
import { logError } from './lib/log';
import { isSetupComplete, loadSettings } from './db/settings';
import { loadSession } from './auth/session';
import { csrfProtection, requireAdmin, requireUser } from './auth/middleware';
import { setup } from './routes/setup';
import { auth } from './routes/auth';
import { account } from './routes/account';
import { mail } from './routes/mail';
import { compose } from './routes/compose';
import { admin } from './routes/admin';
import { webhooks } from './routes/webhooks';
import { api } from './routes/api';
import { mcp } from './routes/mcp';
import { oauthConsent, oauthPublic } from './routes/oauth';
import { apiKeyAuth } from './auth/api-key';
import { bimi } from './routes/bimi';

export const app = new Hono<AppBindings>().basePath('/api');

app.onError(errorResponse);

app.notFound((c) => c.json({ error: { code: 'not_found', message: 'No such API route.' } }, 404));

// Security headers for every API response.
app.use('*', async (c, next) => {
  await next();
  // Drain request bodies a handler didn't read, so the HTTP connection can be reused.
  if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.raw.body && !c.req.raw.bodyUsed) {
    await c.req.raw.arrayBuffer().catch(() => undefined);
  }
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Referrer-Policy', 'no-referrer');
  c.header('X-Frame-Options', 'DENY');
  if (!c.res.headers.has('Cache-Control')) c.header('Cache-Control', 'no-store');
});

app.get('/health', (c) => c.json({ ok: true, version: __APP_VERSION__ }));

async function migrated(env: Env): Promise<void> {
  if (!env.DB) throw new HttpError(500, 'no_database', 'This Worker has no D1 database bound as DB. Redeploy it from its repository so Cloudflare creates one.');
  try {
    await ensureMigrated(env.DB);
  } catch (e) {
    logError('db.migrate_failed', e);
    throw new HttpError(500, 'migration_failed', errorMessage(e));
  }
}

app.use('*', csrfProtection);

// Session and the setup gate: until the owner claims the instance, only setup and session
// endpoints answer.
app.use('*', async (c, next) => {
  await migrated(c.env);
  c.set('settings', await loadSettings(c.env.DB));
  const path = c.req.path;
  c.set('apiKey', null);
  if (path.startsWith('/api/webhooks/') || path.startsWith('/api/bimi/')) return next();
  // The Inbox API never reads the session cookie; apiKeyAuth sets the user from the key.
  if (path.startsWith('/api/v1/')) {
    if (!(await isSetupComplete(c.env.DB))) throw new HttpError(409, 'setup_required', 'Finish setup first.');
    return next();
  }
  const s = await loadSession(c);
  c.set('user', s?.user ?? null);
  c.set('session', s?.session ?? null);
  if (!path.startsWith('/api/setup/') && path !== '/api/auth/session' && !(await isSetupComplete(c.env.DB))) {
    throw new HttpError(409, 'setup_required', 'Finish setup first.');
  }
  return next();
});

app.route('/setup', setup);
app.route('/auth', auth);
app.route('/webhooks', webhooks);
app.route('/bimi', bimi);

// Tells an MCP client that sent no valid key where to sign in (RFC 9728).
app.use('/v1/mcp', async (c, next) => {
  await next();
  if (c.res.status === 401) c.header('WWW-Authenticate', `Bearer resource_metadata="${new URL(c.req.url).origin}/.well-known/oauth-protected-resource/api/v1/mcp"`);
});
app.use('/v1/*', apiKeyAuth);
app.route('/v1/mcp', mcp);

app.route('/oauth', oauthPublic);
app.use('/oauth/authorize', requireUser);
app.route('/oauth', oauthConsent);
app.route('/v1', api);

// A forced password change still allows changing the password (and reading the session).
app.use('/account/*', async (c, next) => {
  if (c.req.path === '/api/account/password' && c.get('user') && !c.get('session')?.mfaPending) return next();
  return requireUser(c, next);
});
app.route('/account', account);

app.use('/admin/*', requireUser, requireAdmin);
app.route('/admin', admin);

app.use('*', requireUser);
app.route('/', mail);
app.route('/', compose);
