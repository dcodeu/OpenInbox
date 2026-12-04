// Turns an error thrown by a route into the API's JSON error response. Shared by the app and the
// MCP endpoint, which runs Inbox API routes in-process.
import type { Context } from 'hono';
import { HttpError } from './lib/errors';
import { EncryptionKeyError } from './lib/crypto';
import { CfError } from './cloudflare/client';
import { ProviderError } from './providers/types';
import { logError } from './lib/log';

export function errorResponse(err: Error, c: Context): Response {
  if (err instanceof HttpError) {
    if (err.status === 429 && (err.details as { retryAfter?: number })?.retryAfter) {
      c.header('Retry-After', String((err.details as { retryAfter: number }).retryAfter));
    }
    return c.json({ error: { code: err.code, message: err.message, details: err.details } }, err.status as 400);
  }
  if (err instanceof CfError) {
    return c.json({ error: { code: err.isAuth ? 'cloudflare_permission' : 'cloudflare_error', message: `Cloudflare: ${err.message}` } }, 502);
  }
  if (err instanceof ProviderError) return c.json({ error: { code: 'provider_error', message: err.message } }, 502);
  if (err instanceof EncryptionKeyError) return c.json({ error: { code: 'encryption_key', message: err.message } }, 500);
  logError('api.unhandled', err, { path: c.req.path });
  return c.json({ error: { code: 'internal', message: 'Something went wrong. Check the Worker logs for details.' } }, 500);
}
