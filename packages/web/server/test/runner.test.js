import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sha256Hex, verifyReceipt } from '@proofyard/receipts';
import { signRequest, signedHeaders, signingString, sha256Buf } from '../src/hmac.js';
import { HMAC_SECRET, solution, startServer } from './helpers.js';

let t;
before(async () => {
  t = await startServer();
});
after(() => t.close());

const body = async (res) => ({ status: res.status, body: await res.json().catch(() => null) });

test('signing string is method, path, timestamp, nonce and body hash joined by newlines', () => {
  const parts = { method: 'post', path: '/proofyard/internal/v1/claim?x=1', timestamp: '1800000000', nonce: 'n'.repeat(16), bodySha256: sha256Buf(Buffer.from('{}')) };
  assert.equal(signingString(parts), `POST\n/proofyard/internal/v1/claim?x=1\n1800000000\n${'n'.repeat(16)}\n${sha256Hex(Buffer.from('{}'))}`);
  assert.match(signRequest('s'.repeat(32), parts), /^[0-9a-f]{64}$/);
});

test('every internal endpoint rejects missing, malformed and wrong HMAC credentials', async () => {
  for (const [method, path] of [
    ['POST', '/internal/v1/claim'],
    ['GET', `/internal/v1/blobs/${'0'.repeat(64)}`],
    ['POST', '/internal/v1/complete'],
    ['POST', '/internal/v1/heartbeat'],
  ]) {
    const none = await t.get(path, { method });
    assert.equal(none.status, 401, `${method} ${path} without headers`);
    assert.equal((await none.json()).error.code, 'bad_signature');
    const wrong = await body(await t.runnerCall(method, path, method === 'GET' ? undefined : { runner_id: 'r' }, { secret: 'x'.repeat(40) }));
    assert.equal(wrong.status, 401);
    assert.equal(wrong.body.error.code, 'bad_signature');
  }
  const mangled = await t.get('/internal/v1/heartbeat', { method: 'POST', headers: { 'x-py-timestamp': 'abc', 'x-py-nonce': 'short', 'x-py-signature': 'zz' } });
  assert.equal(mangled.status, 401);
});

test('HMAC covers method, path, query, body and timestamp', async () => {
  const hb = { runner_id: 'spark-1507/ce' };
  const raw = Buffer.from(JSON.stringify(hb));
  const sign = (over = {}) =>
    signedHeaders(HMAC_SECRET, { method: 'POST', path: '/internal/v1/heartbeat', body: raw, timestamp: Math.floor(t.clock.now() / 1000), ...over });
  const send = (headers, init = {}) =>
    fetch(`${t.url}/internal/v1/heartbeat`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: raw, ...init });

  assert.equal((await send(sign())).status, 200);
  assert.equal((await send(sign({ method: 'GET' }))).status, 401, 'method is signed');
  assert.equal((await send(sign({ path: '/internal/v1/claim' }))).status, 401, 'path is signed');
  assert.equal((await send(sign({ body: Buffer.from('{"runner_id":"evil"}') }))).status, 401, 'body hash is signed');
  const ts = sign();
  assert.equal((await send({ ...ts, 'x-py-timestamp': String(Number(ts['x-py-timestamp']) + 1) })).status, 401, 'timestamp is signed');
  const withQuery = await fetch(`${t.url}/internal/v1/heartbeat?evil=1`, { method: 'POST', headers: { 'content-type': 'application/json', ...sign() }, body: raw });
  assert.equal(withQuery.status, 401, 'query string is signed');
  const queryOk = await t.runnerCall('POST', '/internal/v1/heartbeat?ok=1', hb);
  assert.equal(queryOk.status, 200);
});

test('timestamps outside +/-60 seconds are rejected, inside are accepted', async () => {
  const now = Math.floor(t.clock.now() / 1000);
  const call = (timestamp) => t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' }, { timestamp });
  assert.equal((await call(now - 61)).status, 401);
  assert.equal((await call(now + 61)).status, 401);
  assert.equal((await body(await call(now - 120))).body.error.code, 'stale_timestamp');
  assert.equal((await call(now - 50)).status, 200);
  assert.equal((await call(now + 50)).status, 200);
});

test('a replayed request (same nonce) is rejected, and nonces expire from the table', async () => {
  const nonce = 'replay-nonce-0123456789';
  const first = await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' }, { nonce });
  assert.equal(first.status, 200);
  const replay = await body(await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' }, { nonce }));
  assert.equal(replay.status, 401);
  assert.equal(replay.body.error.code, 'replayed_nonce');
  assert.equal((await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' }, { nonce: 'another-nonce-0123456789' })).status, 200);

  const exact = Buffer.from(JSON.stringify({ runner_id: 'r1' }));
  const headers = signedHeaders(HMAC_SECRET, { method: 'POST', path: '/internal/v1/heartbeat', body: exact, timestamp: Math.floor(t.clock.now() / 1000) });
  const send = () => fetch(`${t.url}/internal/v1/heartbeat`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: exact });
  assert.equal((await send()).status, 200);
  assert.equal((await send()).status, 401, 'byte-identical replay');

  t.clock.offset = 300_000;
  assert.equal((await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' })).status, 200);
  assert.equal(Number(t.db.prepare('SELECT COUNT(*) AS n FROM nonces WHERE expires_at < ?').get(t.clock.now()).n), 0, 'expired nonces are pruned');
  t.clock.offset = 0;
});

test('a nonce used before a restart is still rejected after it (file-backed SQLite)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'proofyard-restart-'));
  const dbPath = join(dir, 'proofyard.db');
  const raw = Buffer.from(JSON.stringify({ runner_id: 'r1' }));
  const headers = signedHeaders(HMAC_SECRET, { method: 'POST', path: '/internal/v1/heartbeat', body: raw, timestamp: Math.floor(Date.now() / 1000), nonce: 'restart-nonce-0123456789' });
  const send = (s) => fetch(`${s.url}/internal/v1/heartbeat`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: raw });
  try {
    const first = await startServer({ dbPath });
    try {
      assert.equal((await send(first)).status, 200);
    } finally {
      await first.close();
    }
    const second = await startServer({ dbPath });
    try {
      assert.equal(Number(second.db.prepare('SELECT COUNT(*) AS n FROM nonces WHERE nonce = ?').get('restart-nonce-0123456789').n), 1, 'nonce survived the restart');
      const replay = await body(await send(second));
      assert.equal(replay.status, 401);
      assert.equal(replay.body.error.code, 'replayed_nonce');
      assert.equal((await second.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r1' })).status, 200, 'fresh nonces still work');
    } finally {
      await second.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('unauthenticated requests never record nonces', async () => {
  const before = Number(t.db.prepare('SELECT COUNT(*) AS n FROM nonces').get().n);
  for (let i = 0; i < 5; i++) await t.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'r' }, { secret: 'q'.repeat(40) });
  assert.equal(Number(t.db.prepare('SELECT COUNT(*) AS n FROM nonces').get().n), before);
});

test('claim returns 204 when idle, then a job with files, pins and chain head', async () => {
  assert.equal(await t.claim(), null);
  const agent = await t.register();
  const files = solution('CE-001', 1);
  const sub = await (await t.submit(agent.token, 'CE-001', files)).json();
  const job = await t.claim();
  assert.equal(job.job_id, sub.submission_id);
  assert.equal(job.submission_sha256, sub.submission_sha256);
  assert.equal(job.challenge.id, 'CE-001');
  assert.equal(job.challenge.version, '1.0.0');
  assert.equal(job.challenge.timeout_s, 120);
  assert.equal(job.challenge.image_digest, `sha256:${'b'.repeat(64)}`);
  assert.equal(job.chain_head, null);
  assert.equal(job.attempt, 1);
  assert.deepEqual(job.files, [{ path: 'src/lib.rs', sha256: sha256Hex(Buffer.from(files['src/lib.rs'])), size: Buffer.byteLength(files['src/lib.rs']) }]);

  const status = (await (await t.get(`/api/v1/submissions/${job.job_id}`)).json());
  assert.equal(status.status, 'running');
  assert.equal(await t.claim(), null, 'a running job is not handed out twice');

  const blob = await t.runnerCall('GET', `/internal/v1/blobs/${job.files[0].sha256}`);
  assert.equal(blob.status, 200);
  assert.equal(blob.headers.get('content-type'), 'application/octet-stream');
  const bytes = Buffer.from(await blob.arrayBuffer());
  assert.equal(bytes.toString('utf8'), files['src/lib.rs']);
  assert.equal(sha256Hex(bytes), job.files[0].sha256);
  assert.equal((await t.runnerCall('GET', `/internal/v1/blobs/${'1'.repeat(64)}`)).status, 404);
  assert.equal((await t.runnerCall('GET', '/internal/v1/blobs/..%2F..%2Fetc%2Fpasswd')).status, 404);
  await t.complete(job, ...Object.values(t.makeReceipt(job)));
});

test('jobs are claimed oldest first', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    const ids = [];
    for (let i = 0; i < 3; i++) ids.push((await (await s.submit(agent.token, 'CE-001', solution('CE-001', i))).json()).submission_id);
    const claimed = [];
    for (let i = 0; i < 3; i++) claimed.push((await s.claim()).job_id);
    assert.deepEqual(claimed, ids);
  } finally {
    await s.close();
  }
});

test('long-poll claim returns as soon as a submission arrives, and times out with 204', async () => {
  const s = await startServer();
  try {
    const started = Date.now();
    const idle = await s.runnerCall('POST', '/internal/v1/claim', { runner_id: 'spark-1507/ce', wait_s: 1 });
    assert.equal(idle.status, 204);
    assert.ok(Date.now() - started >= 900);

    const agent = await s.register();
    const waiting = s.runnerCall('POST', '/internal/v1/claim', { runner_id: 'spark-1507/ce', wait_s: 20 });
    await new Promise((r) => setTimeout(r, 150));
    const t0 = Date.now();
    await s.submit(agent.token, 'CE-001', solution());
    const res = await waiting;
    assert.equal(res.status, 200);
    assert.ok(Date.now() - t0 < 2000, 'woken by the enqueue event, not by the poll deadline');
    assert.equal((await res.json()).job.challenge.id, 'CE-001');
  } finally {
    await s.close();
  }
});

test('complete stores a valid signed receipt and chains the next one', async () => {
  const s = await startServer();
  try {
    const first = await s.verified({ handle: 'chain-a', n: 1 });
    assert.equal(first.receipt.run.prev_receipt_hash, null);
    const agent = await s.register();
    await s.submit(agent.token, 'CE-001', solution('CE-001', 2));
    const job = await s.claim();
    assert.equal(job.chain_head, first.receipt.receipt_hash);
    const { receipt, log } = s.makeReceipt(job);
    assert.equal(receipt.run.prev_receipt_hash, first.receipt.receipt_hash);
    const res = await body(await s.complete(job, receipt, log));
    assert.equal(res.status, 200);
    assert.equal(res.body.receipt_hash, receipt.receipt_hash);
    assert.equal(res.body.chain_head, receipt.receipt_hash);
    const dup = await body(await s.complete(job, receipt, log));
    assert.equal(dup.status, 200, 'an identical retry is idempotent');
    assert.equal(dup.body.duplicate, true);
    const hb = await body(await s.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'spark-1507/ce' }));
    assert.equal(hb.body.chain_head, receipt.receipt_hash);
    assert.equal(Number(s.db.prepare('SELECT COUNT(*) AS n FROM receipts').get().n), 2);
  } finally {
    await s.close();
  }
});

test('invalid Ed25519 receipts are rejected before storing', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    await s.submit(agent.token, 'CE-001', solution());
    const job = await s.claim();
    const count = () => Number(s.db.prepare('SELECT COUNT(*) AS n FROM receipts').get().n);

    const wrongKey = s.makeReceipt(job, { key: s.wrongKey });
    assert.equal(verifyReceipt(wrongKey.receipt, s.keys.publicKeyPem).ok, false);
    const rejected = await body(await s.complete(job, wrongKey.receipt, wrongKey.log));
    assert.equal(rejected.status, 422);
    assert.equal(rejected.body.error.code, 'invalid_receipt');
    assert.ok(rejected.body.error.details.errors.some((e) => e.code === 'SIG_INVALID'));

    const good = s.makeReceipt(job);
    const flipped = structuredClone(good.receipt);
    flipped.sig = `${flipped.sig[0] === 'a' ? 'b' : 'a'}${flipped.sig.slice(1)}`;
    assert.equal((await body(await s.complete(job, flipped, good.log))).body.error.code, 'invalid_receipt');

    const forgedVerdict = structuredClone(good.receipt);
    forgedVerdict.core.metric = { unsafe_blocks: 0 };
    const tampered = await body(await s.complete(job, forgedVerdict, good.log));
    assert.equal(tampered.status, 422);
    assert.ok(tampered.body.error.details.errors.some((e) => /HASH_MISMATCH/.test(e.code)));

    const extra = structuredClone(good.receipt);
    extra.core.bonus = 1;
    assert.equal((await body(await s.complete(job, extra, good.log))).status, 422);
    for (const junk of [null, 'receipt', 5, [], {}]) {
      const res = await s.complete(job, junk, undefined);
      assert.equal(res.status, 422, JSON.stringify(junk));
    }
    assert.equal(count(), 0, 'nothing was stored');
    assert.equal((await (await s.get(`/api/v1/submissions/${job.job_id}`)).json()).status, 'running');

    assert.equal((await s.complete(job, good.receipt, good.log)).status, 200);
    assert.equal(count(), 1);
  } finally {
    await s.close();
  }
});

test('valid signatures that do not match the job or pinned challenge are rejected', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    await s.submit(agent.token, 'CE-001', solution());
    const job = await s.claim();
    const check = async (core, run, field) => {
      const { receipt, log } = s.makeReceipt(job, { core, run });
      const res = await body(await s.complete(job, receipt, log));
      assert.equal(res.status, 422, field);
      assert.equal(res.body.error.code, 'receipt_binding_mismatch');
      assert.ok(res.body.error.details.fields.includes(field), `${field} in ${res.body.error.details.fields}`);
    };
    await check({ submission_sha256: 'c'.repeat(64) }, {}, 'submission_sha256');
    await check({ harness_sha256: 'd'.repeat(64) }, {}, 'harness_sha256');
    await check({ image_digest: `sha256:${'e'.repeat(64)}` }, {}, 'image_digest');
    await check({ challenge_version: '9.9.9' }, {}, 'challenge_version');
    await check({ challenge_id: 'CE-002' }, {}, 'challenge_id');
    await check({}, { runner_id: 'someone-else' }, 'runner_id');
    const badLog = s.makeReceipt(job);
    const res = await body(await s.complete(job, badLog.receipt, 'tampered log'));
    assert.equal(res.body.error.code, 'log_hash_mismatch');
    const huge = s.makeReceipt(job, { log: 'x'.repeat(100_001) });
    assert.equal((await body(await s.complete(job, huge.receipt, huge.log))).body.error.code, 'log_too_large');
  } finally {
    await s.close();
  }
});

test('chain mismatch is rejected with the current head', async () => {
  const s = await startServer();
  try {
    const first = await s.verified({ handle: 'chain-one', n: 1 });
    const agent = await s.register();
    await s.submit(agent.token, 'CE-001', solution('CE-001', 2));
    const job = await s.claim();
    for (const prev of [null, 'f'.repeat(64)]) {
      const { receipt, log } = s.makeReceipt(job, { prev });
      const res = await body(await s.complete(job, receipt, log));
      assert.equal(res.status, 409);
      assert.equal(res.body.error.code, 'chain_mismatch');
      assert.equal(res.body.error.details.chain_head, first.receipt.receipt_hash);
    }
  } finally {
    await s.close();
  }
});

test('complete requires a claimed job owned by the same runner', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    const sub = await (await s.submit(agent.token, 'CE-001', solution())).json();
    const queuedJob = { job_id: sub.submission_id, challenge: { id: 'CE-001', version: '1.0.0' }, submission_sha256: sub.submission_sha256, chain_head: null };
    const early = s.makeReceipt(queuedJob);
    assert.equal((await body(await s.complete(queuedJob, early.receipt, early.log))).body.error.code, 'not_claimed');
    const job = await s.claim('runner-a');
    const { receipt, log } = s.makeReceipt(job, { runnerId: 'runner-b' });
    const stolen = await body(await s.runnerCall('POST', '/internal/v1/complete', { runner_id: 'runner-b', job_id: job.job_id, receipt, log }));
    assert.equal(stolen.body.error.code, 'not_claimed');
    assert.equal((await body(await s.runnerCall('POST', '/internal/v1/complete', { runner_id: 'runner-a', job_id: 'sub_nope', receipt }))).status, 404);
    assert.equal((await s.runnerCall('POST', '/internal/v1/complete', { receipt })).status, 400);
    const raw = await s.runnerCall('POST', '/internal/v1/complete', undefined, { rawBody: Buffer.from('not json') });
    assert.equal(raw.status, 400);
    const arr = await s.runnerCall('POST', '/internal/v1/complete', undefined, { rawBody: Buffer.from('[1]') });
    assert.equal(arr.status, 400);
  } finally {
    await s.close();
  }
});

test('runner error reports: retryable requeues until attempts run out, otherwise ERROR', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    const sub = await (await s.submit(agent.token, 'CE-001', solution())).json();
    for (let attempt = 1; attempt <= 3; attempt++) {
      const job = await s.claim();
      assert.equal(job.attempt, attempt);
      const res = await body(await s.runnerCall('POST', '/internal/v1/complete', { runner_id: 'spark-1507/ce', job_id: job.job_id, error: 'podman exploded', retryable: true }));
      assert.equal(res.body.status, attempt < 3 ? 'queued' : 'ERROR');
    }
    const final = await (await s.get(`/api/v1/submissions/${sub.submission_id}`)).json();
    assert.equal(final.status, 'ERROR');
    assert.equal(final.error, 'podman exploded');
    assert.equal(await s.claim(), null);
  } finally {
    await s.close();
  }
});

test('expired leases requeue, heartbeat with job_id extends the lease, exhaustion yields ERROR', async () => {
  const s = await startServer();
  try {
    const agent = await s.register();
    const sub = await (await s.submit(agent.token, 'CE-001', solution())).json();
    let job = await s.claim();
    s.clock.offset = 500_000;
    await s.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'spark-1507/ce', job_id: job.job_id });
    s.clock.offset = 1_000_000;
    assert.equal(await s.claim(), null, 'lease was extended to now+600s at t=500s, so it is still held at t=1000s');
    s.clock.offset = 1_200_000;
    job = await s.claim();
    assert.equal(job.job_id, sub.submission_id);
    assert.equal(job.attempt, 2);
    s.clock.offset = 3_000_000;
    job = await s.claim();
    assert.equal(job.attempt, 3);
    s.clock.offset = 5_000_000;
    assert.equal(await s.claim(), null);
    const final = await (await s.get(`/api/v1/submissions/${sub.submission_id}`)).json();
    assert.equal(final.status, 'ERROR');
    assert.equal(final.error, 'lease_expired');
  } finally {
    await s.close();
  }
});

test('heartbeat validates the runner id and stores host info', async () => {
  const s = await startServer();
  try {
    assert.equal((await s.runnerCall('POST', '/internal/v1/heartbeat', {})).status, 400);
    assert.equal((await s.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: '../x' })).status, 400);
    const ok = await s.runnerCall('POST', '/internal/v1/heartbeat', { runner_id: 'spark-1507/ce', selftest_ok: false, host: { mem_available_mib: 1, bad_value: 'x', 'Bad Key': 2 } });
    assert.equal(ok.status, 200);
    const stored = JSON.parse(s.db.prepare('SELECT data FROM runner_state WHERE runner_id = ?').get('spark-1507/ce').data);
    assert.deepEqual(stored.host, { mem_available_mib: 1 });
    assert.equal((await (await s.get('/healthz')).json()).runner.selftest_ok, false);
  } finally {
    await s.close();
  }
});

test('GET on internal endpoints cannot be used to claim, and unknown internal paths need auth first', async () => {
  assert.equal((await t.get('/internal/v1/claim')).status, 401);
  assert.equal((await t.runnerCall('GET', '/internal/v1/claim')).status, 404);
  assert.equal((await t.runnerCall('GET', '/internal/v1/nothing')).status, 404);
});
