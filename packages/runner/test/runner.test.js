import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readFile } from 'node:fs/promises';
import { verifyReceipt, verifyChain, sha256Hex } from '@proofyard/receipts';
import { Runner } from '../src/runner.js';
import { ApiClient } from '../src/client.js';
import { HostGuard } from '../src/host-guard.js';
import { ReceiptChain, JobFileStore } from '../src/chain.js';
import { loadChallenges } from '../src/config.js';
import { makeTree, MockDriver, startMockServer, keys, SECRET, KANI_DIGEST } from './helpers.js';

const okGuard = () => ({ last: { ok: true, mem_available_bytes: 45 * 2 ** 30, psi_some_avg10: 0 }, check: async () => ({ ok: true, mem_available_bytes: 45 * 2 ** 30, psi_some_avg10: 0 }), backoffMs: () => 0 });

async function rig({ pins, driver = new MockDriver(), guard = okGuard(), serverOpts = {} } = {}) {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const srv = await startMockServer({ publicKey: keys().publicKeyHex, pins: pins ?? { image_digest: KANI_DIGEST, harness_sha256: t.harnessHash }, ...serverOpts });
  const config = { runner_id: 'spark-1507/ce', state_dir: t.stateDir, claim_wait_s: 1, heartbeat_interval_s: 5 };
  const runner = new Runner({
    config,
    challenges,
    client: new ApiClient({ baseUrl: srv.base, secret: SECRET, runnerId: config.runner_id, retry: { attempts: 2, baseMs: 1, maxMs: 2 } }),
    driver,
    guard,
    chain: new ReceiptChain(join(t.stateDir, 'receipts.jsonl')),
    outbox: new JobFileStore(join(t.stateDir, 'outbox')),
    deadLetter: new JobFileStore(join(t.stateDir, 'dead-letter')),
    key: keys(),
    sleepImpl: async () => {},
    arch: 'aarch64',
  });
  return { t, srv, runner, driver };
}

test('full loop: claim, per-file blob fetch, sandboxed verify, signed receipt, complete', async () => {
  const { srv, runner, t } = await rig();
  try {
    const id = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\npub struct RingBuf;\n' } });
    assert.equal(await runner.tick(), 'job');
    assert.equal(srv.state.receipts.length, 1);
    const { receipt, log } = srv.state.receipts[0];
    assert.ok(verifyReceipt(receipt, keys().publicKeyHex).ok);
    assert.equal(receipt.core.verdict, 'PASS');
    assert.equal(receipt.core.submission_sha256, srv.state.jobs.get(id).wire.submission_sha256);
    assert.equal(receipt.core.harness_sha256, t.harnessHash);
    assert.equal(receipt.core.image_digest, KANI_DIGEST);
    assert.equal(receipt.run.runner_id, 'spark-1507/ce');
    assert.equal(receipt.run.prev_receipt_hash, null, 'first receipt chains to null');
    assert.equal(receipt.run.log_sha256, sha256Hex(Buffer.from(log, 'utf8')));
    const urls = srv.state.requests.map((r) => `${r.method} ${r.url}`);
    assert.deepEqual(urls, ['POST /proofyard/internal/v1/claim', `GET /proofyard/internal/v1/blobs/${srv.state.jobs.get(id).wire.files[0].sha256}`, 'POST /proofyard/internal/v1/complete']);
    const body = JSON.parse(srv.state.requests.at(-1).body);
    assert.deepEqual(Object.keys(body).sort(), ['job_id', 'log', 'receipt', 'runner_id']);
    assert.equal(body.job_id, id);
    assert.deepEqual(await runner.outbox.list(), []);
    assert.equal(await runner.chain.head(), receipt.receipt_hash);
  } finally {
    await srv.close();
  }
});

test('consecutive receipts chain on the server chain_head and the local log verifies', async () => {
  const { srv, runner } = await rig();
  try {
    for (const s of ['pass', 'fail', 'reject', 'timeout']) srv.enqueue({ files: { 'src/lib.rs': `// MOCK:${s}\n` } });
    for (let i = 0; i < 4; i++) assert.equal(await runner.tick(), 'job');
    const rs = srv.state.receipts.map((x) => x.receipt);
    assert.deepEqual(rs.map((r) => r.core.verdict), ['PASS', 'FAIL', 'REJECTED', 'FAIL']);
    assert.deepEqual(rs[3].core.checks, [{ id: 'budget', ok: false }]);
    assert.ok(verifyChain(rs, keys().publicKeyHex, { genesis: true }).ok);
    const local = (await readFile(runner.chain.path, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(local, rs);
  } finally {
    await srv.close();
  }
});

test('409 chain_mismatch re-signs onto details.chain_head and retries', async () => {
  const { srv, runner } = await rig();
  try {
    srv.state.chainHead = 'a'.repeat(64);
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    const job = await runner.client.claim({ waitS: 1 });
    srv.state.chainHead = 'b'.repeat(64);
    await runner.process(job);
    assert.equal(srv.state.receipts.length, 1);
    assert.equal(srv.state.receipts[0].receipt.run.prev_receipt_hash, 'b'.repeat(64));
    assert.ok(verifyReceipt(srv.state.receipts[0].receipt, keys().publicKeyHex).ok);
    const completes = srv.state.requests.filter((r) => r.url.endsWith('/complete'));
    assert.equal(completes.length, 2);
  } finally {
    await srv.close();
  }
});

test('an undeliverable receipt stays in the outbox, blocks new claims, and is delivered once the server recovers', async () => {
  const { srv, runner } = await rig();
  try {
    const id = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:fail\n' } });
    const job = await runner.client.claim({ waitS: 1 });
    const down = { status: 503, route: '/internal/v1/complete' };
    srv.state.fail.push({ ...down }, { ...down });
    await runner.process(job);
    assert.equal(srv.state.receipts.length, 0);
    assert.deepEqual((await runner.outbox.list()).map((e) => e.job_id), [id]);
    srv.state.fail.push({ ...down }, { ...down });
    assert.equal(await runner.tick(), 'outbox', 'no new claim while a receipt is pending');
    assert.equal(srv.state.queue.length, 1);
    assert.equal(await runner.tick(), 'job');
    assert.deepEqual(srv.state.receipts.map((r) => r.receipt.core.verdict), ['PASS', 'FAIL']);
    assert.equal(srv.state.receipts[1].receipt.run.prev_receipt_hash, srv.state.receipts[0].receipt.receipt_hash);
  } finally {
    await srv.close();
  }
});

test('a retried identical receipt is accepted as a duplicate', async () => {
  const { srv, runner } = await rig();
  try {
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    await runner.tick();
    const entry = { job_id: [...srv.state.jobs.keys()][0], receipt: srv.state.receipts[0].receipt, log: srv.state.receipts[0].log, run_base: {} };
    assert.equal(await runner.deliver(entry), 'delivered');
    assert.equal(srv.state.receipts.length, 1);
  } finally {
    await srv.close();
  }
});

test('a receipt the server permanently refuses goes to the dead-letter store', async () => {
  const pins = { image_digest: KANI_DIGEST };
  const { srv, runner } = await rig({ pins });
  try {
    const id = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    pins.harness_sha256 = 'f'.repeat(64);
    await runner.tick();
    assert.equal(srv.state.receipts.length, 0);
    const dead = await runner.deadLetter.list();
    assert.equal(dead[0].job_id, id);
    assert.equal(dead[0].refused.code, 'receipt_binding_mismatch');
    assert.deepEqual(await runner.outbox.list(), []);
  } finally {
    await srv.close();
  }
});

test('infra and pin errors are reported as {job_id, error, retryable} without a receipt', async () => {
  const { srv, runner } = await rig();
  try {
    const a = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:podman-error\n' } });
    const b = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' }, challenge: { id: 'CE-001', version: '9.9.9' } });
    await runner.tick();
    await runner.tick();
    assert.equal(srv.state.receipts.length, 0);
    assert.deepEqual(srv.state.errors.map((e) => [e.job_id, e.retryable]), [[a, true], [b, false]]);
    assert.match(srv.state.errors[0].error, /^SANDBOX_FAILED: /);
    assert.equal(srv.state.errors[0].runner_id, 'spark-1507/ce');
  } finally {
    await srv.close();
  }
});

test('heartbeat reports host state and extends the lease with job_id while busy', async () => {
  let rigRef;
  const driver = new MockDriver({
    onRun: async () => {
      await rigRef.runner.heartbeatOnce();
    },
  });
  rigRef = await rig({ driver });
  const { srv, runner } = rigRef;
  try {
    const id = srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    await runner.heartbeatOnce();
    await runner.tick();
    const [idle, busy] = srv.state.heartbeats;
    assert.equal(idle.busy, false);
    assert.equal(idle.job_id, undefined);
    assert.equal(idle.runner_id, 'spark-1507/ce');
    assert.equal(idle.version, '0.1.0');
    assert.equal(busy.busy, true);
    assert.equal(busy.job_id, id);
    for (const v of Object.values(busy.host)) assert.equal(typeof v, 'number');
    assert.equal(busy.host.guard_ok, 1);
  } finally {
    await srv.close();
  }
});

test('host memory pressure backs off without claiming', async () => {
  const guard = new HostGuard({ meminfoPath: '/nonexistent', random: () => 0 });
  const { srv, runner } = await rig({ guard });
  try {
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    assert.equal(await runner.tick(), 'backoff');
    assert.equal(srv.state.requests.length, 0);
    assert.equal(srv.state.queue.length, 1);
  } finally {
    await srv.close();
  }
});

test('stop() during the claim long-poll ends run() promptly and kills containers', async () => {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const driver = new MockDriver();
  let calls = 0;
  const client = {
    claim: ({ signal }) => {
      calls++;
      return new Promise((_, reject) => signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
    },
    heartbeat: async () => ({}),
  };
  const runner = new Runner({
    config: { runner_id: 'r/x', state_dir: t.stateDir, claim_wait_s: 25, heartbeat_interval_s: 30 },
    challenges,
    client,
    driver,
    guard: okGuard(),
    chain: new ReceiptChain(join(t.stateDir, 'receipts.jsonl')),
    outbox: new JobFileStore(join(t.stateDir, 'outbox')),
    deadLetter: new JobFileStore(join(t.stateDir, 'dead-letter')),
    key: keys(),
  });
  const done = runner.run();
  await new Promise((r) => setTimeout(r, 50));
  const t0 = Date.now();
  await runner.stop('SIGTERM');
  await done;
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(calls, 1);
  assert.equal(driver.stopped, true);
});
