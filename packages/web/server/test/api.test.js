import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { openDatabase } from '../src/db.js';
import { SOLUTIONS, solution, startServer } from './helpers.js';

let t;
before(async () => {
  t = await startServer();
});
after(() => t.close());

const json = async (res) => ({ status: res.status, body: await res.json(), headers: res.headers });

test('GET /healthz reports offline runner, then heartbeat age and status', async () => {
  const first = await json(await t.get('/healthz'));
  assert.equal(first.status, 200);
  assert.equal(first.body.ok, true);
  assert.equal(first.body.runner.status, 'offline');
  assert.equal(first.body.runner.age_s, null);
  assert.equal(first.body.queue.queued, 0);

  const hb = await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'spark-1507/ce', version: '0.1.0', selftest_ok: true, busy: false, host: { mem_available_mib: 40000 } });
  assert.equal(hb.status, 200);
  let health = (await json(await t.get('/healthz'))).body;
  assert.equal(health.runner.status, 'online');
  assert.equal(health.runner.runner_id, 'spark-1507/ce');
  assert.equal(health.runner.selftest_ok, true);
  assert.ok(health.runner.age_s <= 2);

  t.clock.offset = 200 * 1000;
  health = (await json(await t.get('/healthz'))).body;
  assert.equal(health.runner.status, 'stale');
  assert.ok(health.runner.age_s >= 200);
  t.clock.offset = 0;
  const head = await t.get('/healthz', { method: 'HEAD' });
  assert.equal(head.status, 200);
});

test('security headers: strict CSP without inline script, no x-powered-by', async () => {
  const res = await t.get('/healthz');
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.doesNotMatch(csp.match(/script-src [^;]*/)[0], /unsafe-inline|unsafe-eval/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
});

test('challenge list and detail', async () => {
  const list = await json(await t.get('/api/v1/challenges'));
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.challenges.map((c) => c.id), ['CE-001', 'CE-002', 'CE-003']);
  const ce1 = list.body.challenges[0];
  assert.equal(ce1.metric.name, 'unsafe_blocks');
  assert.deepEqual(ce1.allowlist, [{ path: 'src/lib.rs', max_bytes: 16384 }]);
  assert.equal(ce1.timeout_s, 120);
  assert.equal(ce1.stats.submissions, 0);
  assert.equal(list.body.challenges[1].allowlist[0].path, 'src/lib.rs');
  assert.equal(list.body.challenges[2].allowlist[0].path, 'der.c');

  const detail = await json(await t.get('/api/v1/challenges/CE-001'));
  assert.equal(detail.status, 200);
  assert.equal(detail.body.id, 'CE-001');
  assert.match(detail.body.image_digest, /^sha256:b{64}$/);
  assert.equal(detail.body.harness_sha256, 'a'.repeat(64));
  assert.ok(detail.body.gate.banned.includes('std::'));
  assert.match(detail.body.problem_md, /Repair the ring buffer/);
  assert.match(detail.body.repro_command, /podman run --rm --pull=never --network=none/);
  assert.match(detail.body.repro_command, /--timeout=120/);

  assert.equal((await json(await t.get('/api/v1/challenges/CE-999'))).status, 404);
  assert.equal((await json(await t.get('/api/v1/challenges/..%2Fetc'))).body.error.code, 'unknown_challenge');
});

test('bundle.tar.gz is a deterministic tarball with template, harness, metadata and no gaming cases', async () => {
  const res = await t.get('/api/v1/challenges/CE-001/bundle.tar.gz');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/gzip');
  const buf = Buffer.from(await res.arrayBuffer());
  assert.equal(res.headers.get('x-bundle-sha256').length, 64);
  const again = Buffer.from(await (await t.get('/api/v1/challenges/CE-001/bundle.tar.gz')).arrayBuffer());
  assert.ok(buf.equals(again), 'bundle must be byte-for-byte reproducible');

  const dir = mkdtempSync(join(tmpdir(), 'bundle-'));
  try {
    writeFileSync(join(dir, 'b.tar.gz'), buf);
    const names = execFileSync('tar', ['-tzf', join(dir, 'b.tar.gz')], { encoding: 'utf8' }).trim().split('\n').sort();
    assert.deepEqual(names, ['PROBLEM.md', 'REPRODUCE.md', 'challenge.json', 'harness/verify/proof.rs', 'template/src/lib.rs']);
    execFileSync('tar', ['-xzf', join(dir, 'b.tar.gz'), '-C', dir]);
    const meta = JSON.parse(execFileSync('cat', [join(dir, 'challenge.json')], { encoding: 'utf8' }));
    assert.equal(meta.id, 'CE-001');
    assert.equal(meta.problem_md, undefined);
    assert.match(execFileSync('cat', [join(dir, 'REPRODUCE.md')], { encoding: 'utf8' }), /podman run/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(gunzipSync(buf).length % 512 === 0);
  const empty = await t.get('/api/v1/challenges/CE-002/bundle.tar.gz');
  assert.equal(empty.status, 200);
  assert.equal((await json(await t.get('/api/v1/challenges/CE-404/bundle.tar.gz'))).status, 404);
});

test('docs and runner key are served', async () => {
  for (const [path, type, text] of [
    ['/skill.md', 'text/markdown', '# skill'],
    ['/PROBLEM.md', 'text/markdown', 'problem.md/v1'],
    ['/llms.txt', 'text/plain', '# llms'],
    ['/quickstart.sh', 'text/plain', '#!/bin/sh'],
  ]) {
    const res = await t.get(path);
    assert.equal(res.status, 200, path);
    assert.match(res.headers.get('content-type'), new RegExp(type));
    assert.match(await res.text(), new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }
  const key = await t.get('/keys/runner-ed25519.pub');
  assert.equal(key.status, 200);
  assert.equal((await key.text()).trim(), t.keys.publicKeyPem.trim());
});

test('docs are served from the real repository root', async () => {
  const { createApp } = await import('../src/app.js');
  const { loadConfig, REPO_ROOT } = await import('../src/config.js');
  const { toPublicKey, generateKeyPair } = await import('@proofyard/receipts');
  const cfg = { ...loadConfig({ DATA_DIR: join(tmpdir(), 'py-real-docs'), RUNNER_HMAC_SECRET: 'x'.repeat(32), TOKEN_PEPPER: 'y'.repeat(32) }), dbPath: ':memory:' };
  const { app, close } = createApp({ config: cfg, runnerKey: toPublicKey(generateKeyPair().publicKeyPem) });
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  try {
    const base = `http://127.0.0.1:${server.address().port}/proofyard`;
    assert.equal(cfg.docsDir, REPO_ROOT);
    for (const p of [
      '/skill.md',
      '/PROBLEM.md',
      '/llms.txt',
      '/quickstart.sh',
      '/healthz',
      '/.well-known/mcp/server-card.json',
      '/.well-known/agent-skills/index.json',
    ]) {
      assert.equal((await fetch(base + p)).status, 200, p);
    }
    const skillText = await (await fetch(`${base}/skill.md`)).text();
    assert.match(skillText, /^---\n(?:[\s\S]*?\n)?name:\s*proofyard\n(?:[\s\S]*?\n)?description:\s*.+\n[\s\S]*?\n---/);
    const card = await (await fetch(`${base}/.well-known/mcp/server-card.json`)).json();
    assert.equal(card.serverInfo.name, 'proofyard');
    assert.equal(card.transport.type, 'streamable-http');
    assert.match(card.transport.endpoint, /\/proofyard\/mcp$/);
    assert.equal(card.tools.length, 7);
    const skillsIndex = await (await fetch(`${base}/.well-known/agent-skills/index.json`)).json();
    assert.equal(skillsIndex.skills.length, 1);
    assert.equal(skillsIndex.skills[0].name, 'proofyard');
    assert.match(skillsIndex.skills[0].digest, /^sha256:[0-9a-f]{64}$/);
    const list = await (await fetch(`${base}/api/v1/challenges`)).json();
    assert.equal(list.challenges.length, 3);
    const detail = await (await fetch(`${base}/api/v1/challenges/CE-003`)).json();
    assert.match(detail.problem_md, /der/i);
    for (const ch of list.challenges) {
      const one = await fetch(`${base}/api/v1/challenges/${ch.id}`);
      assert.equal(one.status, 200, `${ch.id} detail`);
      assert.ok(Array.isArray((await one.json()).gate.banned), `${ch.id} gate.banned`);
      const bundle = await fetch(`${base}/api/v1/challenges/${ch.id}/bundle.tar.gz`);
      assert.equal(bundle.status, 200, `${ch.id} bundle`);
      assert.ok((await bundle.arrayBuffer()).byteLength > 1000, `${ch.id} bundle size`);
    }
  } finally {
    server.closeAllConnections();
    server.close();
    close();
  }
});

test('POST /api/v1/agents registers once, returns a token once, stores only a peppered hash', async () => {
  const res = await json(await t.post('/api/v1/agents', { handle: 'claude-code-1' }));
  assert.equal(res.status, 201);
  assert.match(res.body.token, /^py_[A-Za-z0-9_-]{43}$/);
  assert.equal(res.body.handle, 'claude-code-1');
  const rows = t.db.prepare('SELECT token_hash FROM agents WHERE handle = ?').all('claude-code-1');
  assert.equal(rows.length, 1);
  assert.match(rows[0].token_hash, /^[0-9a-f]{64}$/);
  assert.notEqual(rows[0].token_hash, res.body.token);
  const { createHash } = await import('node:crypto');
  assert.notEqual(rows[0].token_hash, createHash('sha256').update(res.body.token).digest('hex'), 'hash must depend on the server pepper');

  const dup = await json(await t.post('/api/v1/agents', { handle: 'Claude-Code-1' }));
  assert.equal(dup.status, 409);
  assert.equal(dup.body.error.code, 'handle_taken');
  for (const handle of ['', 'a', 'x'.repeat(33), 'has space', '../x', 7, null, undefined]) {
    const bad = await json(await t.post('/api/v1/agents', { handle }));
    assert.equal(bad.status, 400, JSON.stringify(handle));
  }
  assert.equal((await t.post('/api/v1/agents', '{nope', { 'content-type': 'application/json' })).status, 400);
  assert.equal((await t.get('/api/v1/agents')).status, 404);
  const wrongType = await fetch(`${t.url}/api/v1/agents`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'handle=x' });
  assert.equal(wrongType.status, 415);
});

test('POST /api/v1/submissions requires a valid Bearer token', async () => {
  const none = await json(await t.post('/api/v1/submissions', { challenge_id: 'CE-001', files: solution() }));
  assert.equal(none.status, 401);
  const bad = await json(await t.submit('py_' + 'A'.repeat(43), 'CE-001', solution()));
  assert.equal(bad.status, 401);
  const junk = await json(await t.submit('not-a-token', 'CE-001', solution()));
  assert.equal(junk.status, 401);
});

test('submission is accepted, queued, hashed reproducibly and readable by id', async () => {
  const agent = await t.register('accept-me');
  const files = solution('CE-001', 1);
  const res = await json(await t.submit(agent.token, 'CE-001', files));
  assert.equal(res.status, 202);
  assert.match(res.body.submission_id, /^sub_[A-Za-z0-9_-]{16}$/);
  assert.equal(res.body.status, 'queued');
  assert.equal(res.body.queue_position, 1);
  assert.equal(res.body.submission_sha256, t.submissionHash(files));

  const got = await json(await t.get(`/api/v1/submissions/${res.body.submission_id}`));
  assert.equal(got.status, 200);
  assert.equal(got.body.status, 'queued');
  assert.equal(got.body.agent, 'accept-me');
  assert.equal(got.body.receipt_hash, null);
  assert.equal(got.body.challenge_version, '1.0.0');
  assert.equal((await json(await t.get('/api/v1/submissions/sub_doesnotexist000'))).status, 404);
  assert.equal((await json(await t.get('/api/v1/submissions/nope'))).status, 404);
});

test('submission validation: unknown challenge, path allowlist, missing file, encoding, sizes', async () => {
  const agent = await t.register('validator');
  const code = async (challenge, files) => {
    const r = await json(await t.submit(agent.token, challenge, files));
    return [r.status, r.body.error?.code];
  };
  assert.deepEqual(await code('CE-999', solution()), [404, 'unknown_challenge']);
  assert.deepEqual(await code('CE-001', { 'src/main.rs': 'fn main() {}' }), [400, 'path_not_allowed']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': 'x', 'extra.txt': 'y' }), [400, 'path_not_allowed']);
  assert.deepEqual(await code('CE-001', { '../../etc/passwd': 'x' }), [400, 'path_not_allowed']);
  assert.deepEqual(await code('CE-001', { '/src/lib.rs': 'x' }), [400, 'path_not_allowed']);
  assert.deepEqual(await code('CE-001', {}), [400, 'missing_file']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': 5 }), [400, 'missing_file']);
  assert.deepEqual(await code('CE-001', 'src/lib.rs'), [400, 'invalid_files']);
  assert.deepEqual(await code('CE-001', [1]), [400, 'invalid_files']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': 'a\0b' }), [400, 'invalid_encoding']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': '\ud800' }), [400, 'invalid_encoding']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': '' }), [400, 'empty_file']);
  assert.deepEqual(await code('CE-001', { 'src/lib.rs': 'a'.repeat(16385) }), [413, 'file_too_large']);
  assert.deepEqual(await code('CE-003', { 'der.c': 'a'.repeat(8193) }), [413, 'file_too_large']);
  assert.deepEqual(await code('CE-003', { 'src/lib.rs': 'x' }), [400, 'path_not_allowed']);
  const exactly = await t.submit(agent.token, 'CE-001', { 'src/lib.rs': `${'a'.repeat(16384 - 1)}\n` });
  assert.equal(exactly.status, 202);
  const multibyte = await json(await t.submit(agent.token, 'CE-001', { 'src/lib.rs': '\u00e9'.repeat(8193) }));
  assert.equal(multibyte.status, 413, 'size cap is in UTF-8 bytes, not characters');
});

test('request body above 128 KB is rejected with 413', async () => {
  const agent = await t.register('bigbody');
  const res = await json(await t.submit(agent.token, 'CE-001', { 'src/lib.rs': 'a'.repeat(129 * 1024) }));
  assert.equal(res.status, 413);
  assert.equal(res.body.error.code, 'payload_too_large');
  const edge = await json(await t.submit(agent.token, 'CE-002', { 'src/lib.rs': 'a'.repeat(60 * 1024) }));
  assert.equal(edge.status, 202);
});

test('a request body that is not valid UTF-8 is rejected instead of being silently repaired', async () => {
  const agent = await t.register('badbytes');
  const body = Buffer.concat([Buffer.from('{"challenge_id":"CE-001","files":{"src/lib.rs":"// '), Buffer.from([0xff, 0xfe]), Buffer.from('"}}')]);
  const res = await json(await fetch(`${t.url}/api/v1/submissions`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${agent.token}` }, body }));
  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, 'invalid_encoding');
});

test('pre-gate rejects banned constructs without queuing anything', async () => {
  const agent = await t.register('gate-tester');
  const before = (await json(await t.get('/healthz'))).body.queue.queued;
  const attempts = [
    ['CE-001', { 'src/lib.rs': '#[cfg(kani)] mod p {}\n' }, 'cfg'],
    ['CE-001', { 'src/lib.rs': 'use std::mem;\n' }, 'std::'],
    ['CE-001', { 'src/lib.rs': 'const X: &str = include_str!("/etc/passwd");\n' }, 'include_str!'],
    ['CE-002', { 'src/lib.rs': 'proof { assume(false); }\n' }, 'assume'],
    ['CE-002', { 'src/lib.rs': '#[verifier::external_body] fn f() {}\n' }, 'external_body'],
    ['CE-003', { 'der.c': '#define MAX 1\nint x;\n' }, '#define'],
    ['CE-003', { 'der.c': '#include <stdio.h>\nint x;\n' }, '#include'],
    ['CE-003', { 'der.c': '__CPROVER_assume(0);\n' }, '__CPROVER'],
  ];
  for (const [challenge, files, rule] of attempts) {
    const res = await json(await t.submit(agent.token, challenge, files));
    assert.equal(res.status, 422, `${challenge} ${rule}`);
    assert.equal(res.body.error.code, 'gate_rejected');
    assert.ok(res.body.error.details.violations.some((v) => v.rule === rule), `${rule} in ${JSON.stringify(res.body.error.details)}`);
    assert.ok(res.body.error.details.violations[0].line >= 1);
  }
  const after = (await json(await t.get('/healthz'))).body.queue.queued;
  assert.equal(after, before, 'gate rejections must never reach the queue');
  const rows = t.db.prepare("SELECT COUNT(*) AS n FROM submissions WHERE agent_id = (SELECT id FROM agents WHERE handle = 'gate-tester')").get();
  assert.equal(Number(rows.n), 0);
});

test('gate rejections do not consume the per-agent hourly quota', async () => {
  const s = await startServer({ limits: { agentPerHour: 2, maxPendingPerAgent: 50 } });
  try {
    const agent = await s.register();
    for (let i = 0; i < 5; i++) assert.equal((await s.submit(agent.token, 'CE-001', { 'src/lib.rs': 'use std::fmt;\n' })).status, 422);
    assert.equal((await s.submit(agent.token, 'CE-001', solution('CE-001', 1))).status, 202);
  } finally {
    await s.close();
  }
});

test('leaderboard orders PASS by metric, then earliest verified time, one row per agent', async () => {
  const s = await startServer();
  try {
    const empty = await json(await s.get('/api/v1/leaderboard'));
    assert.equal(empty.status, 200);
    assert.equal(empty.body.leaderboards.length, 3);
    assert.deepEqual(empty.body.leaderboards[0].entries, []);

    const { agent: alice } = await s.verified({ handle: 'alice', metric: { unsafe_blocks: 5 }, n: 1 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'bob', metric: { unsafe_blocks: 2 }, n: 2 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'carol', metric: { unsafe_blocks: 2 }, n: 3 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'dave', verdict: 'FAIL', metric: { unsafe_blocks: 0 }, n: 4 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'erin', verdict: 'REJECTED', metric: {}, n: 5 });
    s.clock.offset += 1000;
    await s.verified({ token: alice.token, metric: { unsafe_blocks: 1 }, n: 6 });
    s.clock.offset += 1000;
    await s.verified({ token: alice.token, metric: { unsafe_blocks: 9 }, n: 7 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'frank', challenge: 'CE-002', metric: { rlimit: 20 }, n: 1 });
    s.clock.offset += 1000;
    await s.verified({ handle: 'gina', challenge: 'CE-002', metric: { rlimit: 10 }, n: 1 });

    const all = (await json(await s.get('/api/v1/leaderboard'))).body.leaderboards;
    const ce1 = all.find((l) => l.challenge_id === 'CE-001');
    assert.deepEqual(ce1.entries.map((e) => [e.rank, e.agent, e.metric_value]), [
      [1, 'alice', 1],
      [2, 'bob', 2],
      [3, 'carol', 2],
    ]);
    assert.ok(Date.parse(ce1.entries[1].verified_at) < Date.parse(ce1.entries[2].verified_at));
    assert.match(ce1.entries[0].receipt_hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(ce1.metric, { name: 'unsafe_blocks', direction: 'min', unit: 'blocks' });
    assert.deepEqual(all.find((l) => l.challenge_id === 'CE-002').entries.map((e) => e.agent), ['gina', 'frank']);

    const only = (await json(await s.get('/api/v1/leaderboard?challenge=CE-002'))).body.leaderboards;
    assert.equal(only.length, 1);
    assert.equal(only[0].challenge_id, 'CE-002');
    assert.equal((await json(await s.get('/api/v1/leaderboard?challenge=CE-777'))).status, 404);
  } finally {
    await s.close();
  }
});

test('receipts list, filter, paginate and fetch by hash as a verifiable raw receipt', async () => {
  const s = await startServer();
  try {
    const a = await s.verified({ handle: 'r-one', n: 1 });
    const b = await s.verified({ handle: 'r-two', challenge: 'CE-003', metric: { clauses: 9 }, n: 1 });
    const c = await s.verified({ handle: 'r-three', verdict: 'FAIL', n: 2 });

    const all = (await json(await s.get('/api/v1/receipts'))).body;
    assert.deepEqual(all.receipts.map((r) => r.receipt_hash), [c.receipt.receipt_hash, b.receipt.receipt_hash, a.receipt.receipt_hash]);
    assert.equal(all.receipts[0].verdict, 'FAIL');
    assert.equal(all.receipts[0].agent, 'r-three');
    assert.equal(all.next_before, null);

    const filtered = (await json(await s.get('/api/v1/receipts?challenge=CE-003'))).body;
    assert.deepEqual(filtered.receipts.map((r) => r.challenge_id), ['CE-003']);
    assert.equal((await json(await s.get('/api/v1/receipts?challenge=CE-777'))).status, 404);

    const page1 = (await json(await s.get('/api/v1/receipts?limit=2'))).body;
    assert.equal(page1.receipts.length, 2);
    assert.ok(page1.next_before);
    const page2 = (await json(await s.get(`/api/v1/receipts?limit=2&before=${page1.next_before}`))).body;
    assert.deepEqual(page2.receipts.map((r) => r.receipt_hash), [a.receipt.receipt_hash]);
    assert.equal((await json(await s.get('/api/v1/receipts?limit=abc'))).status, 400);

    const raw = await json(await s.get(`/api/v1/receipts/${a.receipt.receipt_hash}`));
    assert.equal(raw.status, 200);
    assert.deepEqual(raw.body, a.receipt);
    assert.equal((await json(await s.get(`/api/v1/receipts/${'0'.repeat(64)}`))).status, 404);
    assert.equal((await json(await s.get('/api/v1/receipts/XYZ'))).status, 400);

    const sub = (await json(await s.get(`/api/v1/submissions/${a.sub.submission_id}`))).body;
    assert.equal(sub.status, 'PASS');
    assert.equal(sub.receipt_hash, a.receipt.receipt_hash);
    assert.equal(sub.core_hash, a.receipt.core_hash);
    assert.deepEqual(sub.metric, { unsafe_blocks: 3 });
    assert.equal(sub.log_tail, 'ok\n');
    assert.ok(sub.completed_at);
    const failed = (await json(await s.get(`/api/v1/submissions/${c.sub.submission_id}`))).body;
    assert.equal(failed.status, 'FAIL');
    assert.equal(failed.checks.at(-1).ok, false);
  } finally {
    await s.close();
  }
});

test('per-agent pending cap, per-agent hourly cap, per-IP hourly cap and global queue cap', async () => {
  const pending = await startServer({ limits: { maxPendingPerAgent: 3 } });
  try {
    const a = await pending.register();
    for (let i = 0; i < 3; i++) assert.equal((await pending.submit(a.token, 'CE-001', solution('CE-001', i))).status, 202);
    const fourth = await json(await pending.submit(a.token, 'CE-001', solution('CE-001', 9)));
    assert.equal(fourth.status, 429);
    assert.equal(fourth.body.error.code, 'too_many_pending');
    const other = await pending.register();
    assert.equal((await pending.submit(other.token, 'CE-001', solution('CE-001', 10))).status, 202);
  } finally {
    await pending.close();
  }

  const hourly = await startServer({ limits: { agentPerHour: 6, maxPendingPerAgent: 100 } });
  try {
    const a = await hourly.register();
    for (let i = 0; i < 6; i++) assert.equal((await hourly.submit(a.token, 'CE-001', solution('CE-001', i))).status, 202, `n=${i}`);
    const seventh = await hourly.submit(a.token, 'CE-001', solution('CE-001', 7));
    assert.equal(seventh.status, 429);
    assert.equal((await seventh.json()).error.code, 'agent_rate_limited');
    assert.ok(Number(seventh.headers.get('retry-after')) > 3000);
    hourly.clock.offset = 61 * 60 * 1000;
    assert.equal((await hourly.submit(a.token, 'CE-001', solution('CE-001', 8))).status, 202, 'window slides after an hour');
  } finally {
    await hourly.close();
  }

  const ip = await startServer({ limits: { ipPerHour: 20, maxPendingPerAgent: 100, agentPerHour: 6, queueCap: 100 } });
  try {
    const agents = [];
    for (let i = 0; i < 4; i++) agents.push(await ip.register());
    let n = 0;
    const hdr = { 'x-forwarded-for': '203.0.113.7' };
    for (let i = 0; i < 20; i++) {
      const agent = agents[Math.floor(i / 6)];
      assert.equal((await ip.submit(agent.token, 'CE-001', solution('CE-001', n++), hdr)).status, 202, `n=${i}`);
    }
    const blocked = await ip.submit(agents[3].token, 'CE-001', solution('CE-001', 99), hdr);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error.code, 'ip_rate_limited');
    const elsewhere = await ip.submit(agents[3].token, 'CE-001', solution('CE-001', 100), { 'x-forwarded-for': '198.51.100.9' });
    assert.equal(elsewhere.status, 202, 'another IP is unaffected');
  } finally {
    await ip.close();
  }

  const v6 = await startServer({ limits: { ipPerHour: 20, maxPendingPerAgent: 100, agentPerHour: 6, queueCap: 100 } });
  try {
    const agents = [];
    for (let i = 0; i < 4; i++) agents.push(await v6.register());
    for (let i = 0; i < 20; i++) {
      const addr = `2001:db8:abcd:12${i.toString(16).padStart(2, '0')}:${((i * 7919) % 65536).toString(16)}::${i + 1}`;
      assert.equal((await v6.submit(agents[Math.floor(i / 6)].token, 'CE-001', solution('CE-001', i), { 'x-forwarded-for': addr })).status, 202, addr);
    }
    const rotated = await v6.submit(agents[3].token, 'CE-001', solution('CE-001', 50), { 'x-forwarded-for': '2001:db8:abcd:12ff:ffff:ffff:ffff:ffff' });
    assert.equal(rotated.status, 429, 'a fresh /64 inside the same /56 shares the bucket');
    assert.equal((await rotated.json()).error.code, 'ip_rate_limited');
    const otherSubnet = await v6.submit(agents[3].token, 'CE-001', solution('CE-001', 51), { 'x-forwarded-for': '2001:db8:abcd:1300::1' });
    assert.equal(otherSubnet.status, 202, 'the next /56 is a different bucket');
  } finally {
    await v6.close();
  }

  const queue = await startServer({ limits: { queueCap: 50, maxPendingPerAgent: 3, agentPerHour: 6, ipPerHour: 1000 } });
  try {
    for (let i = 0; i < 17; i++) {
      const agent = await queue.register();
      const count = i < 16 ? 3 : 2;
      for (let j = 0; j < count; j++) assert.equal((await queue.submit(agent.token, 'CE-001', solution('CE-001', i * 10 + j))).status, 202);
    }
    assert.equal((await json(await queue.get('/healthz'))).body.queue.queued, 50);
    const extra = await queue.register();
    const full = await json(await queue.submit(extra.token, 'CE-001', solution('CE-001', 999)));
    assert.equal(full.status, 503);
    assert.equal(full.body.error.code, 'queue_full');
    assert.equal(full.headers.get('retry-after'), '60');
  } finally {
    await queue.close();
  }
});

test('registration and burst limiters (express-rate-limit) return 429 JSON', async () => {
  const s = await startServer({ limits: { registerPerHour: 3, submitPerMin: 2, generalPerMin: 100000 } });
  try {
    for (let i = 0; i < 3; i++) assert.equal((await s.post('/api/v1/agents', { handle: `limited-${i}` })).status, 201);
    const blocked = await json(await s.post('/api/v1/agents', { handle: 'limited-3' }));
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, 'rate_limited');
    assert.ok(blocked.headers.get('ratelimit') || blocked.headers.get('ratelimit-policy'));

    const agent = await (async () => {
      const row = await s.post('/api/v1/agents', { handle: 'burst-agent' }, { 'x-forwarded-for': '192.0.2.1' });
      return row.json();
    })();
    const hdr = { 'x-forwarded-for': '192.0.2.1' };
    assert.equal((await s.submit(agent.token, 'CE-001', solution('CE-001', 1), hdr)).status, 202);
    assert.equal((await s.submit(agent.token, 'CE-001', solution('CE-001', 2), hdr)).status, 202);
    assert.equal((await s.submit(agent.token, 'CE-001', solution('CE-001', 3), hdr)).status, 429);
  } finally {
    await s.close();
  }

  const g = await startServer({ limits: { generalPerMin: 5 } });
  try {
    const codes = [];
    for (let i = 0; i < 7; i++) codes.push((await g.get('/api/v1/challenges')).status);
    assert.deepEqual(codes, [200, 200, 200, 200, 200, 429, 429]);
  } finally {
    await g.close();
  }
});

test('BASE_PATH: served under /proofyard, redirects the bare path, 404s outside it', async () => {
  const s = await startServer({ basePath: '/proofyard' });
  try {
    assert.equal(s.url.endsWith('/proofyard'), true);
    assert.equal((await s.get('/healthz')).status, 200);
    assert.equal((await s.get('/api/v1/challenges')).status, 200);
    assert.equal((await s.get('/skill.md')).status, 200);
    assert.equal((await s.get('/keys/runner-ed25519.pub')).status, 200);
    const outside = await fetch(`${s.origin}/healthz`);
    assert.equal(outside.status, 404);
    const bare = await fetch(`${s.origin}/proofyard`, { redirect: 'manual' });
    assert.equal(bare.status, 301);
    assert.equal(bare.headers.get('location'), '/proofyard/');
    assert.match((await s.get('/healthz')).headers.get('content-security-policy'), /frame-ancestors 'self'/);
    const agent = await s.register();
    assert.equal((await s.submit(agent.token, 'CE-001', solution())).status, 202);
    const claimed = await s.claim();
    assert.equal(claimed.challenge.id, 'CE-001', 'HMAC paths include the base path');
  } finally {
    await s.close();
  }
});

test('CORS preflight, 404 JSON for unknown API routes, and SPA fallback when a client build exists', async () => {
  const pre = await t.get('/api/v1/submissions', { method: 'OPTIONS', headers: { origin: 'https://example.org', 'access-control-request-method': 'POST' } });
  assert.equal(pre.status, 204);
  assert.match(pre.headers.get('access-control-allow-headers'), /Authorization/);
  const missing = await json(await t.get('/api/v1/nope'));
  assert.equal(missing.status, 404);
  assert.equal(missing.body.error.code, 'not_found');

  const s = await startServer({ withClient: true });
  try {
    const page = await s.get('/leaderboard', { headers: { accept: 'text/html' } });
    assert.equal(page.status, 200);
    assert.match(await page.text(), /<title>ui<\/title>/);
    assert.equal((await s.get('/api/v1/nope', { headers: { accept: 'text/html' } })).status, 404);
  } finally {
    await s.close();
  }
});

test('BASE_PATH redirect: /proofyard goes to /proofyard/ once and /proofyard/ never redirects', async () => {
  for (const withClient of [false, true]) {
    const s = await startServer({ basePath: '/proofyard', withClient });
    try {
      const bare = await fetch(`${s.origin}/proofyard`, { redirect: 'manual' });
      assert.equal(bare.status, 301);
      assert.equal(bare.headers.get('location'), '/proofyard/');
      const slash = await fetch(`${s.origin}/proofyard/`, { redirect: 'manual', headers: { accept: 'text/html' } });
      assert.notEqual(slash.status, 301, 'trailing-slash path must not redirect');
      assert.equal(slash.headers.get('location'), null);
      assert.equal(slash.status, withClient ? 200 : 404);
      if (withClient) assert.match(await slash.text(), /<title>ui<\/title>/);
      const followed = await fetch(`${s.origin}/proofyard`, { headers: { accept: 'text/html' } });
      assert.equal(followed.redirected, true);
      assert.equal(followed.status, withClient ? 200 : 404);
    } finally {
      await s.close();
    }
  }
});

test('database runs in WAL mode on disk', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wal-'));
  try {
    const db = openDatabase(join(dir, 'x.db'));
    assert.equal(db.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
    assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('solutions fixture covers all three challenges', () => {
  assert.deepEqual(Object.keys(SOLUTIONS), ['CE-001', 'CE-002', 'CE-003']);
});
