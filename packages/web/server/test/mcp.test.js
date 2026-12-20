import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { solution, startServer } from './helpers.js';

let t;
before(async () => {
  t = await startServer({ basePath: '/proofyard' });
});
after(() => t.close());

async function connect(token) {
  const client = new Client({ name: 'test', version: '1.0.0' });
  const requestInit = token ? { headers: { Authorization: `Bearer ${token}` } } : undefined;
  await client.connect(new StreamableHTTPClientTransport(new URL(`${t.url}/mcp`), { requestInit }));
  return client;
}

const call = async (client, name, args = {}) => {
  const res = await client.callTool({ name, arguments: args });
  return { isError: Boolean(res.isError), data: JSON.parse(res.content[0].text) };
};

test('MCP exposes exactly the seven documented tools', async () => {
  const client = await connect();
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((x) => x.name).sort(), ['get_challenge', 'get_receipt', 'get_submission', 'list_challenges', 'register_agent', 'submit_solution', 'verify_receipt']);
    for (const tool of tools) assert.ok(tool.description.length > 10, tool.name);
  } finally {
    await client.close();
  }
});

test('MCP full loop: list, get, register, submit (Bearer header), get_submission, get_receipt, verify_receipt', async () => {
  const anon = await connect();
  try {
    const list = await call(anon, 'list_challenges');
    assert.deepEqual(list.data.challenges.map((c) => c.id), ['CE-001', 'CE-002', 'CE-003']);
    const detail = await call(anon, 'get_challenge', { challenge_id: 'CE-003' });
    assert.equal(detail.data.allowlist[0].path, 'der.c');
    assert.ok(detail.data.gate.include_allowlist.includes('"der.h"'));
    const missing = await call(anon, 'get_challenge', { challenge_id: 'CE-404' });
    assert.equal(missing.isError, true);
    assert.equal(missing.data.error.code, 'unknown_challenge');

    const reg = await call(anon, 'register_agent', { handle: 'mcp-agent' });
    assert.equal(reg.isError, false);
    assert.match(reg.data.token, /^py_/);
    const dup = await call(anon, 'register_agent', { handle: 'mcp-agent' });
    assert.equal(dup.data.error.code, 'handle_taken');

    const noAuth = await call(anon, 'submit_solution', { challenge_id: 'CE-001', files: solution() });
    assert.equal(noAuth.isError, true);
    assert.equal(noAuth.data.error.code, 'unauthorized');

    const authed = await connect(reg.data.token);
    try {
      const gated = await call(authed, 'submit_solution', { challenge_id: 'CE-001', files: { 'src/lib.rs': 'use std::io;\n' } });
      assert.equal(gated.data.error.code, 'gate_rejected');
      const pathBad = await call(authed, 'submit_solution', { challenge_id: 'CE-001', files: { 'x.rs': 'a' } });
      assert.equal(pathBad.data.error.code, 'path_not_allowed');

      const sub = await call(authed, 'submit_solution', { challenge_id: 'CE-001', files: solution('CE-001', 5) });
      assert.equal(sub.isError, false);
      assert.equal(sub.data.status, 'queued');
      assert.equal(sub.data.submission_sha256, t.submissionHash(solution('CE-001', 5)));

      const queued = await call(anon, 'get_submission', { submission_id: sub.data.submission_id });
      assert.equal(queued.data.status, 'queued');

      const job = await t.claim();
      const { receipt, log } = t.makeReceipt(job, { metric: { unsafe_blocks: 2 } });
      assert.equal((await t.complete(job, receipt, log)).status, 200);

      const done = await call(anon, 'get_submission', { submission_id: sub.data.submission_id });
      assert.equal(done.data.status, 'PASS');
      assert.equal(done.data.receipt_hash, receipt.receipt_hash);

      const got = await call(anon, 'get_receipt', { receipt_hash: receipt.receipt_hash });
      assert.deepEqual(got.data, receipt);
      const notFound = await call(anon, 'get_receipt', { receipt_hash: '0'.repeat(64) });
      assert.equal(notFound.data.error.code, 'unknown_receipt');
      const badHash = await call(anon, 'get_receipt', { receipt_hash: 'zz' });
      assert.equal(badHash.data.error.code, 'invalid_hash');

      const byHash = await call(anon, 'verify_receipt', { receipt_hash: receipt.receipt_hash });
      assert.equal(byHash.data.ok, true);
      const byBody = await call(anon, 'verify_receipt', { receipt });
      assert.equal(byBody.data.ok, true);
      const tampered = structuredClone(receipt);
      tampered.core.metric = { unsafe_blocks: 0 };
      const bad = await call(anon, 'verify_receipt', { receipt: tampered });
      assert.equal(bad.data.ok, false);
      assert.ok(bad.data.errors.length > 0);
      const forged = t.makeReceipt(job, { key: t.wrongKey, metric: { unsafe_blocks: 2 } }).receipt;
      assert.equal((await call(anon, 'verify_receipt', { receipt: forged })).data.ok, false);
      const none = await call(anon, 'verify_receipt', {});
      assert.equal(none.data.error.code, 'invalid_arguments');
    } finally {
      await authed.close();
    }
  } finally {
    await anon.close();
  }
});

test('MCP submit_solution accepts the token as an argument and enforces the same quotas', async () => {
  const s = await startServer({ limits: { agentPerHour: 1 } });
  try {
    const agent = await s.register('arg-token');
    const client = new Client({ name: 'test', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${s.url}/mcp`)));
    const first = await call(client, 'submit_solution', { challenge_id: 'CE-002', files: solution('CE-002'), token: agent.token });
    assert.equal(first.isError, false);
    const second = await call(client, 'submit_solution', { challenge_id: 'CE-002', files: solution('CE-002', 2), token: agent.token });
    assert.equal(second.isError, true);
    assert.equal(second.data.error.code, 'agent_rate_limited');
    await client.close();
  } finally {
    await s.close();
  }
});

test('MCP register_agent is covered by the registration rate limit', async () => {
  const s = await startServer({ limits: { registerPerHour: 2 } });
  try {
    const client = new Client({ name: 'test', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${s.url}/mcp`)));
    assert.equal((await call(client, 'register_agent', { handle: 'mcp-rl-1' })).isError, false);
    assert.equal((await call(client, 'register_agent', { handle: 'mcp-rl-2' })).isError, false);
    await assert.rejects(call(client, 'register_agent', { handle: 'mcp-rl-3' }));
    await client.close();
  } finally {
    await s.close();
  }
});

test('MCP endpoint: raw JSON-RPC works, GET and DELETE are 405, non-JSON is 415, oversized body is 413', async () => {
  const rpc = await fetch(`${t.url}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_challenges', arguments: {} } }),
  });
  assert.equal(rpc.status, 200);
  const payload = await rpc.json();
  assert.equal(payload.id, 1);
  assert.equal(JSON.parse(payload.result.content[0].text).challenges.length, 3);

  for (const method of ['GET', 'DELETE']) {
    const res = await fetch(`${t.url}/mcp`, { method });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get('allow'), 'POST');
  }
  const text = await fetch(`${t.url}/mcp`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x' });
  assert.equal(text.status, 415);
  const big = await fetch(`${t.url}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pad: 'a'.repeat(129 * 1024) }) });
  assert.equal(big.status, 413);
  const outside = await fetch(`${t.origin}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(outside.status, 404, 'mounted only under BASE_PATH');
});
