import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { sha256Hex } from '@proofyard/receipts';
import { executeJob, finalizeLog } from '../src/job.js';
import { loadChallenges } from '../src/config.js';
import { submissionHash } from '../src/protocol.js';
import { makeTree, MockDriver, mountOf, envOf, tmp, KANI_DIGEST } from './helpers.js';

async function setup(treeOpts) {
  const t = await makeTree(treeOpts);
  const challenges = await loadChallenges(t);
  const jobsDir = join(await tmp(), 'jobs');
  return { t, challenges, jobsDir };
}

function jobFor(files, over = {}) {
  const blobs = new Map();
  const list = [];
  const digests = {};
  for (const [path, content] of Object.entries(files)) {
    const b = Buffer.from(content);
    const sha = sha256Hex(b);
    blobs.set(sha, b);
    digests[path] = sha;
    list.push({ path, sha256: sha, size: b.length });
  }
  const job = { job_id: 'sub_0000000000000001', attempt: 1, submission_sha256: submissionHash(digests), chain_head: null, challenge: { id: 'CE-001', version: '1.0.0', image_digest: KANI_DIGEST, harness_sha256: null }, files: list, ...over };
  return { job, fetchFile: async (sha) => blobs.get(sha) };
}

async function run(ctx, content, { driver = new MockDriver(), over, files } = {}) {
  const { job, fetchFile } = jobFor(files ?? { 'src/lib.rs': content }, over);
  const res = await executeJob({ job, challenges: ctx.challenges, fetchFile, driver, jobsDir: ctx.jobsDir, arch: 'aarch64' });
  return { res, driver, job };
}

test('PASS runs verify then a fresh native container with a fresh nonce, and binds the core to the pins', async () => {
  const ctx = await setup();
  const { res, driver, job } = await run(ctx, '// MOCK:pass\n');
  assert.equal(res.kind, 'result');
  assert.equal(res.core.verdict, 'PASS');
  assert.deepEqual(res.core.checks.map((c) => c.id), ['gate', 'model_equiv_n4', 'drop_exactly_once', 'proptest_diff']);
  assert.equal(res.core.harness_sha256, ctx.t.harnessHash);
  assert.equal(res.core.image_digest, KANI_DIGEST);
  assert.equal(res.core.submission_sha256, job.submission_sha256);
  assert.deepEqual(res.core.metric, { unsafe_blocks: 3 });
  assert.equal(driver.calls.length, 2);
  const [v, n] = driver.calls;
  assert.deepEqual(v.argv.slice(-2), ['/harness/run', 'verify']);
  assert.deepEqual(n.argv.slice(-2), ['/harness/run', 'native']);
  assert.equal(envOf(v.argv, 'PROOFYARD_NONCE'), undefined, 'phase 1 gets no nonce');
  assert.match(envOf(n.argv, 'PROOFYARD_NONCE'), /^[0-9a-f]{32}$/);
  assert.notEqual(v.name, n.name);
  assert.notEqual(mountOf(v.argv, '/out'), mountOf(n.argv, '/out'), 'each container gets a fresh /out');
  assert.equal(mountOf(v.argv, '/harness'), join(ctx.t.challengeDir, 'harness'));
  assert.deepEqual(driver.prepared, [mountOf(v.argv, '/out'), mountOf(n.argv, '/out')], 'podman unshare chown before each run');
  assert.ok(n.timeoutS <= 120 && n.timeoutS >= 1, 'native gets the remaining budget');
  assert.deepEqual(await readdir(ctx.jobsDir), [], 'job dir removed');
});

test('submission files land read-only-mountable under /submission at their allowlisted path', async () => {
  const ctx = await setup();
  let seen;
  const driver = new MockDriver({
    onRun: async (argv) => {
      const { readFile } = await import('node:fs/promises');
      seen ??= await readFile(join(mountOf(argv, '/submission'), 'src', 'lib.rs'), 'utf8');
    },
  });
  await run(ctx, '// MOCK:pass\nfn x() {}\n', { driver });
  assert.equal(seen, '// MOCK:pass\nfn x() {}\n');
});

test('/submission stays world-readable under a strict umask (container uid 1000 is a subuid on the host)', async () => {
  const ctx = await setup({ nativeStep: false });
  const { stat } = await import('node:fs/promises');
  const modes = [];
  const driver = new MockDriver({
    onRun: async (argv) => {
      const sub = mountOf(argv, '/submission');
      for (const p of [sub, join(sub, 'src'), join(sub, 'src', 'lib.rs')]) modes.push((await stat(p)).mode & 0o777);
    },
  });
  const old = process.umask(0o077);
  try {
    await run(ctx, '// MOCK:pass\n', { driver });
  } finally {
    process.umask(old);
  }
  assert.deepEqual(modes, [0o755, 0o755, 0o644]);
});

test('no native phase for challenges without has_native_step', async () => {
  const ctx = await setup({ nativeStep: false });
  const { res, driver } = await run(ctx, '// MOCK:pass\n');
  assert.equal(res.core.verdict, 'PASS');
  assert.equal(driver.calls.length, 1);
});

test('FAIL and REJECTED skip the native phase', async () => {
  const ctx = await setup();
  const fail = await run(ctx, '// MOCK:fail\n');
  assert.equal(fail.res.core.verdict, 'FAIL');
  assert.equal(fail.res.core.reason, 'model_equiv_n4 failed');
  assert.equal(fail.driver.calls.length, 1);
  const rej = await run(ctx, '// MOCK:reject\n');
  assert.equal(rej.res.core.verdict, 'REJECTED');
  assert.equal(rej.driver.calls.length, 1);
});

for (const [scenario, check, verdict] of [
  ['timeout', 'budget', 'FAIL'],
  ['oom', 'budget', 'FAIL'],
  ['crash', 'runner', 'FAIL'],
  ['garbage', 'runner', 'FAIL'],
  ['reserved', 'runner', 'FAIL'],
  ['lying-pass', 'runner', 'FAIL'],
  ['symlink', 'runner', 'FAIL'],
  ['native-fail', 'proptest_diff', 'FAIL'],
  ['native-badnonce', 'runner', 'FAIL'],
  ['native-timeout', 'budget', 'FAIL'],
  ['native-clash', 'runner', 'FAIL'],
]) {
  test(`${scenario}: verdict ${verdict} with {id: ${check}, ok: false}`, async () => {
    const ctx = await setup();
    const { res } = await run(ctx, `// MOCK:${scenario}\n`);
    assert.equal(res.kind, 'result');
    assert.equal(res.core.verdict, verdict);
    assert.ok(res.core.checks.some((c) => c.id === check && c.ok === false), JSON.stringify(res.core.checks));
    assert.ok(res.core.toolchain && Object.keys(res.core.toolchain).length > 0);
  });
}

test('a symlinked result.json is never read through (the signing key stays private)', async () => {
  const ctx = await setup();
  const secret = join(await tmp(), 'private.pem');
  await writeFile(secret, JSON.stringify({ verdict: 'PASS', toolchain: { x: '1' }, checks: [{ id: 'gate', ok: true }] }));
  const driver = new MockDriver();
  driver.secretPath = secret;
  const { res } = await run(ctx, '// MOCK:symlink\n', { driver });
  assert.equal(res.core.verdict, 'FAIL');
  assert.match(res.core.reason, /symlink/);
});

test('podman or image failures are infra errors with no receipt, retryable', async () => {
  const ctx = await setup();
  const { res } = await run(ctx, '// MOCK:podman-error\n');
  assert.deepEqual([res.kind, res.code, res.retryable], ['error', 'SANDBOX_FAILED', true]);
});

test('claims that disagree with local pins are refused without running anything', async () => {
  const ctx = await setup();
  const cases = [
    [{ challenge: { id: 'CE-001', version: '2.0.0', image_digest: null, harness_sha256: null } }, 'VERSION_MISMATCH'],
    [{ challenge: { id: 'CE-001', version: '1.0.0', image_digest: `sha256:${'9'.repeat(64)}`, harness_sha256: null } }, 'PIN_MISMATCH'],
    [{ challenge: { id: 'CE-001', version: '1.0.0', image_digest: null, harness_sha256: 'a'.repeat(64) } }, 'PIN_MISMATCH'],
    [{ challenge: { id: 'CE-009', version: '1.0.0', image_digest: null, harness_sha256: null } }, 'UNSUPPORTED_CHALLENGE'],
    [{ challenge: { id: 'CE-002', version: '1.0.0', image_digest: null, harness_sha256: null } }, 'CHALLENGE_PENDING'],
  ];
  for (const [over, code] of cases) {
    const driver = new MockDriver();
    const { res } = await run(ctx, '// MOCK:pass\n', { driver, over });
    assert.equal(res.kind, 'error');
    assert.equal(res.code, code);
    assert.equal(res.retryable, false);
    assert.equal(driver.calls.length, 0);
  }
});

test('a harness edited on disk after startup is refused', async () => {
  const ctx = await setup();
  await writeFile(join(ctx.t.challengeDir, 'harness', 'Cargo.toml'), 'tampered');
  const { res } = await run(ctx, '// MOCK:pass\n');
  assert.equal(res.code, 'HARNESS_CHANGED');
});

test('file list, blob and submission hash problems are refused before any container starts', async () => {
  const ctx = await setup();
  const driver = new MockDriver();
  const notAllowed = await run(ctx, null, { driver, files: { 'src/main.rs': 'x' } });
  assert.equal(notAllowed.res.code, 'NOT_ALLOWLISTED');
  const { job, fetchFile } = jobFor({ 'src/lib.rs': 'x' });
  const wrongSub = await executeJob({ job: { ...job, submission_sha256: 'f'.repeat(64) }, challenges: ctx.challenges, fetchFile, driver, jobsDir: ctx.jobsDir, arch: 'aarch64' });
  assert.equal(wrongSub.code, 'SUBMISSION_SHA_MISMATCH');
  const tampered = await executeJob({ job, challenges: ctx.challenges, fetchFile: async () => Buffer.from('y'), driver, jobsDir: ctx.jobsDir, arch: 'aarch64' });
  assert.equal(tampered.code, 'BLOB_SHA_MISMATCH');
  const network = await executeJob({ job, challenges: ctx.challenges, fetchFile: async () => { throw new TypeError('fetch failed'); }, driver, jobsDir: ctx.jobsDir, arch: 'aarch64' });
  assert.deepEqual([network.code, network.retryable], ['BLOB_FETCH_FAILED', true]);
  assert.equal(driver.calls.length, 0);
});

test('logs are capped below the server limit of 100000 bytes and stripped of NUL', async () => {
  const ctx = await setup({ nativeStep: false });
  const { res } = await run(ctx, '// MOCK:huge-log\n');
  assert.ok(Buffer.byteLength(res.log) <= 100_000);
  assert.ok(!res.log.includes('\u0000'));
  assert.match(res.log, /bytes of log omitted/);
  assert.ok(Buffer.byteLength(finalizeLog(Buffer.alloc(300_000, 0xff))) <= 100_000, 'replacement characters cannot push past the cap');
});

test('an identical submission gives an identical core (core_hash determinism)', async () => {
  const ctx = await setup();
  const a = await run(ctx, '// MOCK:pass\n');
  const b = await run(ctx, '// MOCK:pass\n');
  assert.deepEqual(a.res.core, b.res.core);
});

test('shutdown mid-job aborts without a receipt', async () => {
  const ctx = await setup();
  const ac = new AbortController();
  const driver = new MockDriver({
    onRun: async () => {
      ac.abort();
      return { exitCode: null, signal: 'SIGKILL', wallMs: 1, timedOut: false, aborted: true, spawnError: null, log: Buffer.alloc(0) };
    },
  });
  const { job, fetchFile } = jobFor({ 'src/lib.rs': '// MOCK:pass\n' });
  const res = await executeJob({ job, challenges: ctx.challenges, fetchFile, driver, jobsDir: ctx.jobsDir, signal: ac.signal, arch: 'aarch64' });
  assert.equal(res.kind, 'aborted');
});
