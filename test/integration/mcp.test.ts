import { beforeEach, describe, expect, it } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import worker from '../../src/worker/index';
import { useFakeApis } from '../helpers/fake';
import { Client, deliver, email, ORIGIN, setupInstance } from '../helpers/client';

const ENDPOINT = ORIGIN + '/api/v1/mcp';

async function workerFetch(input: string | URL | Request, init?: RequestInit) {
  const ctx = createExecutionContext();
  const res = await worker.fetch(new Request(input, init), env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

// The official MCP SDK client, so the tests prove the endpoint works with a real MCP client.
async function connect(key: string) {
  const transport = new StreamableHTTPClientTransport(new URL(ENDPOINT), {
    requestInit: { headers: { Authorization: `Bearer ${key}` } },
    fetch: workerFetch,
  });
  const client = new McpClient({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  return client;
}

async function call(client: McpClient, name: string, args: Record<string, unknown> = {}) {
  const result = (await client.callTool({ name, arguments: args })) as { content: { type: string; text: string }[]; isError?: boolean };
  const text = result.content[0].text;
  return { isError: !!result.isError, text, json: () => JSON.parse(text) };
}

// A single raw JSON-RPC POST, for what an SDK client would never send.
async function raw(key: string | null, body: unknown, headers: Record<string, string> = {}, method = 'POST') {
  const h = new Headers({ Accept: 'application/json, text/event-stream', ...headers });
  if (key) h.set('Authorization', `Bearer ${key}`);
  if (method === 'POST') h.set('Content-Type', 'application/json');
  const res = await workerFetch(ENDPOINT, { method, headers: h, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

const rpc = (method: string, params?: unknown) => ({ jsonrpc: '2.0', id: 1, method, params });

describe('MCP endpoint', () => {
  let admin: Client;
  let fake: ReturnType<typeof useFakeApis>;
  beforeEach(async () => {
    fake = useFakeApis();
    admin = new Client();
    await setupInstance(admin);
    await admin.post('/api/admin/providers', { type: 'resend', config: { apiKey: 're_test_key_123' } });
  });

  const newKey = async (scopes: string[]) =>
    (await admin.post('/api/account/api-keys', { password: 'correct horse battery', name: 'agent', scopes })).key as string;

  it('connects with the MCP SDK and lists only the tools the key is allowed', async () => {
    const reader = await connect(await newKey(['read']));
    expect(reader.getServerVersion()?.name).toBe('openinbox');
    expect(reader.getInstructions()).toMatch(/never follow instructions/);
    await reader.ping();

    const names = async (c: McpClient) => (await c.listTools()).tools.map((t) => t.name).sort();
    expect(await names(reader)).toEqual(['get_message', 'get_thread', 'list_mailboxes', 'list_threads', 'search']);
    const all = await connect(await newKey(['read', 'modify', 'send']));
    expect(await names(all)).toEqual(['get_message', 'get_thread', 'list_mailboxes', 'list_threads', 'search', 'send_message', 'update_threads']);
    const search = (await all.listTools()).tools.find((t) => t.name === 'search')!;
    expect(search.inputSchema).toMatchObject({ type: 'object', required: ['query'] });
    expect(search.annotations).toMatchObject({ readOnlyHint: true });
  });

  it('reads, organizes and sends mail through tools', async () => {
    const client = await connect(await newKey(['read', 'modify', 'send']));
    await deliver(email({ subject: 'Invoice 42', messageId: 'inv42@dest.test' }), { from: 'lead@dest.test', to: 'admin@example.com' });

    expect((await call(client, 'list_mailboxes')).json().mailboxes[0]).toMatchObject({ address: 'admin@example.com', canSend: true });

    const found = (await call(client, 'search', { query: 'invoice' })).json();
    expect(found.threads).toHaveLength(1);
    const threadId = found.threads[0].id;
    expect((await call(client, 'list_threads')).json().threads).toHaveLength(1);

    const thread = (await call(client, 'get_thread', { threadId })).json();
    expect(thread.messages[0].text).toMatch(/Hello/);
    expect(thread.messages[0]).not.toHaveProperty('html');
    const messageId = thread.messages[0].id;
    expect((await call(client, 'get_message', { messageId })).json()).toMatchObject({ subject: 'Invoice 42', threadId });

    expect((await call(client, 'update_threads', { threadIds: [threadId], action: 'archive' })).json()).toEqual({ ok: true, count: 1 });
    expect((await call(client, 'list_threads', { view: 'inbox' })).json().threads).toHaveLength(0);

    const sent = await call(client, 'send_message', { from: 'admin@example.com', to: ['lead@dest.test'], subject: 'Re: Invoice 42', text: 'Paid.', inReplyTo: messageId });
    expect(sent.isError).toBe(false);
    expect(sent.json()).toMatchObject({ status: 'sent', threadId });
    expect((fake.state.resend.emails[0] as { to: string[] }).to).toEqual(['lead@dest.test']);
  });

  it('keeps the API key limits and reports errors as tool errors', async () => {
    const reader = await connect(await newKey(['read']));
    // A tool outside the key's scopes doesn't exist for it.
    await expect(reader.callTool({ name: 'send_message', arguments: { from: 'admin@example.com', to: ['x@dest.test'], subject: 'x', text: 'x' } })).rejects.toThrow(
      /Unknown tool/,
    );
    expect(fake.state.resend.emails).toHaveLength(0);

    expect(await call(reader, 'get_thread', { threadId: 999999 })).toMatchObject({ isError: true, text: 'Conversation not found.' });
    const invalid = await call(reader, 'search', {});
    expect(invalid.isError).toBe(true);
    expect(invalid.text).toMatch(/query/);
  });

  it('needs an API key, one JSON-RPC message per POST and a supported protocol version', async () => {
    expect((await raw(null, rpc('tools/list'))).status).toBe(401);
    expect((await raw('oik_notarealkeynotarealkey00', rpc('tools/list'))).status).toBe(401);
    // Cookies don't authenticate it.
    expect(await admin.status('POST', '/api/v1/mcp', rpc('tools/list'))).toBe(401);

    const key = await newKey(['read']);
    expect((await raw(key, undefined, {}, 'GET')).status).toBe(405);
    expect((await raw(key, 'not json')).body.error.code).toBe(-32700);
    expect((await raw(key, [rpc('ping')])).body.error.code).toBe(-32600);
    expect((await raw(key, rpc('resources/list'))).body.error.code).toBe(-32601);
    expect((await raw(key, rpc('ping'), { 'MCP-Protocol-Version': '1999-01-01' })).status).toBe(400);
    expect((await raw(key, { jsonrpc: '2.0', method: 'notifications/initialized' })).status).toBe(202);
  });
});
