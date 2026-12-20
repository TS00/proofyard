import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { writeFile, chmod, access } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyChain } from '@proofyard/receipts';
import { makeTree, startMockServer, keys, SECRET, KANI_DIGEST, tmp } from './helpers.js';

const BIN = fileURLToPath(new URL('../bin/proofyard-runner.js', import.meta.url));

const FAKE_PODMAN = `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const argv = process.argv.slice(2);
if (argv[0] === 'unshare' && argv[1] === 'rm') { fs.rmSync(argv.at(-1), { recursive: true, force: true }); process.exit(0); }
if (argv[0] !== 'run') process.exit(0);
const mount = (dst) => { const i = argv.findIndex((a, j) => argv[j - 1] === '-v' && a.split(':')[1] === dst); return argv[i].split(':')[0]; };
const nonce = (argv.find((a, j) => argv[j - 1] === '-e' && a.startsWith('PROOFYARD_NONCE=')) || '').split('=')[1];
const out = mount('/out');
const src = fs.readFileSync(path.join(mount('/submission'), 'src', 'lib.rs'), 'utf8');
const pass = src.includes('MOCK:pass');
const tc = { kani: '0.68.0', cbmc: '6.11.0', rustc: '1.100.1' };
process.stdout.write('[fake podman] ' + argv.at(-1) + '\\n');
if (argv.at(-1) === 'verify') {
  fs.writeFileSync(path.join(out, 'result.json'), JSON.stringify(pass
    ? { verdict: 'PASS', toolchain: tc, checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n4', ok: true }], metric: { unsafe_blocks: 2 } }
    : { verdict: 'FAIL', reason: 'model_equiv_n4 failed', toolchain: tc, checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n4', ok: false }], metric: {} }));
  process.exit(pass ? 0 : 1);
}
fs.writeFileSync(path.join(out, 'native-result.json'), JSON.stringify({ ok: true, checks: [{ id: 'proptest_diff', ok: true }], nonce }));
`;

async function env() {
  const t = await makeTree();
  const d = await tmp('pyr-cli-');
  const podman = join(d, 'podman');
  await writeFile(podman, FAKE_PODMAN);
  await chmod(podman, 0o755);
  await writeFile(join(d, 'private.pem'), keys().privateKeyPem, { mode: 0o600 });
  await writeFile(join(d, 'hmac.secret'), `${SECRET}\n`, { mode: 0o600 });
  await writeFile(join(d, 'meminfo'), 'MemAvailable:   50331648 kB\n');
  await writeFile(join(d, 'psi'), 'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n');
  return {
    t,
    vars: {
      PATH: process.env.PATH,
      HOME: d,
      PROOFYARD_RUNNER_ID: 'spark-1507/ce',
      PROOFYARD_CHALLENGES_DIR: t.challengesDir,
      PROOFYARD_IMAGES_FILE: t.imagesFile,
      PROOFYARD_REFS_DIR: t.refsDir,
      PROOFYARD_STATE_DIR: t.stateDir,
      PROOFYARD_SIGNING_KEY: join(d, 'private.pem'),
      PROOFYARD_HMAC_SECRET_FILE: join(d, 'hmac.secret'),
      PROOFYARD_PODMAN: podman,
      PROOFYARD_MEMINFO_PATH: join(d, 'meminfo'),
      PROOFYARD_PSI_PATH: join(d, 'psi'),
    },
  };
}

test('check prints pins and the public key without secrets, and fails on a loose key', async () => {
  const { vars } = await env();
  const r = spawnSync(process.execPath, [BIN, 'check'], { env: vars, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.public_key_hex, keys().publicKeyHex);
  assert.equal(out.challenges.find((c) => c.id === 'CE-001').status, 'ready');
  assert.ok(!r.stdout.includes(SECRET));
  assert.ok(!r.stdout.includes('PRIVATE KEY'));
  await chmod(vars.PROOFYARD_SIGNING_KEY, 0o640);
  const bad = spawnSync(process.execPath, [BIN, 'check'], { env: vars, encoding: 'utf8' });
  assert.equal(bad.status, 1);
  assert.match(JSON.parse(bad.stdout).problems[0], /0600/);
});

test('harness-hash prints the same value the runner pins', async () => {
  const { t } = await env();
  const r = spawnSync(process.execPath, [BIN, 'harness-hash', join(t.challengeDir, 'harness')], { encoding: 'utf8' });
  assert.equal(r.stdout.trim(), t.harnessHash);
});

test('`run` claims, verifies, signs and completes jobs, then exits cleanly on SIGTERM', { timeout: 30_000 }, async () => {
  const { t, vars } = await env();
  const srv = await startMockServer({ publicKey: keys().publicKeyHex, pins: { image_digest: KANI_DIGEST, harness_sha256: t.harnessHash } });
  try {
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:pass\n' } });
    srv.enqueue({ files: { 'src/lib.rs': '// MOCK:fail\n' } });
    const child = spawn(process.execPath, [BIN, 'run'], { env: { ...vars, PROOFYARD_API_BASE: srv.base }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (c) => (stderr += c));
    const exited = new Promise((r) => child.on('exit', (code, signal) => r({ code, signal })));
    const deadline = Date.now() + 20_000;
    while (srv.state.receipts.length < 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    assert.equal(srv.state.receipts.length, 2, stderr);
    child.kill('SIGTERM');
    const { code } = await exited;
    assert.equal(code, 0, stderr);
    const rs = srv.state.receipts.map((x) => x.receipt);
    assert.deepEqual(rs.map((r) => r.core.verdict), ['PASS', 'FAIL']);
    assert.deepEqual(rs[0].core.checks.map((c) => c.id), ['gate', 'model_equiv_n4', 'proptest_diff']);
    assert.ok(verifyChain(rs, keys().publicKeyHex, { genesis: true }).ok);
    assert.ok(srv.state.heartbeats.length >= 1, 'heartbeats were sent');
    for (const line of stderr.trim().split('\n')) JSON.parse(line);
    assert.ok(!stderr.includes(SECRET));
    await assert.rejects(access(join(t.stateDir, 'runner.lock')), { code: 'ENOENT' }, 'lock released');
  } finally {
    await srv.close();
  }
});

test('a second runner on the same state dir refuses to start', { timeout: 30_000 }, async () => {
  const { vars } = await env();
  const srv = await startMockServer({ publicKey: keys().publicKeyHex });
  try {
    const first = spawn(process.execPath, [BIN, 'run'], { env: { ...vars, PROOFYARD_API_BASE: srv.base }, stdio: 'ignore' });
    const deadline = Date.now() + 10_000;
    while (!srv.state.requests.length && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    const second = spawnSync(process.execPath, [BIN, 'run'], { env: { ...vars, PROOFYARD_API_BASE: srv.base }, encoding: 'utf8', timeout: 10_000 });
    assert.equal(second.status, 1);
    assert.match(second.stderr, /already running|lock/i);
    first.kill('SIGTERM');
    await new Promise((r) => first.on('exit', r));
  } finally {
    await srv.close();
  }
});
