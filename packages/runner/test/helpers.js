import { mkdtemp, mkdir, writeFile, chmod, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { sha256Hex, verifyReceipt, generateKeyPair, toPrivateKey, keyId } from '@proofyard/receipts';
import { verifyRequest, NonceCache } from '../src/hmac.js';
import { submissionHash } from '../src/protocol.js';
import { harnessSha256 } from '../src/harness-hash.js';

export const SECRET = 'test-secret-0123456789abcdef0123456789abcdef';
export const KANI_DIGEST = 'sha256:1f6e386ea2d06a8061cced829a7929fc1ca2980adc3cd079aae5b98abb666c8f';
export const VERUS_DIGEST = 'sha256:7edc40ecfc6b88b1726c061dc8518ffa3f7ae410507d3db401dddf39fc6e666e';
export const KANI_TOOLCHAIN = { kani: '0.68.0', cbmc: '6.11.0', rustc: '1.100.1', gcc: '13.3.0' };

export async function tmp(prefix = 'pyr-') {
  return mkdtemp(join(tmpdir(), prefix));
}

let keyCache;
export function keys() {
  if (!keyCache) {
    const kp = generateKeyPair();
    keyCache = { ...kp, privateKey: toPrivateKey(kp.privateKeyPem), keyId: keyId(kp.publicKeyHex) };
  }
  return keyCache;
}

/**
 * Builds a repo-like tree: challenges/CE-001-ringbuf-repair/{challenge.json, harness/run, template, gaming},
 * refs/challenges/CE-001/reference, and images.json with the S2 digests.
 */
export async function makeTree({ challengeJson = {}, harness = true, nativeStep = true } = {}) {
  const root = await tmp('pyr-tree-');
  const ch = join(root, 'challenges', 'CE-001-ringbuf-repair');
  await mkdir(join(ch, 'template', 'src'), { recursive: true });
  await writeFile(join(ch, 'template', 'src', 'lib.rs'), '// MOCK:fail\npub struct RingBuf;\n');
  await mkdir(join(ch, 'gaming', '01-cfg', 'src'), { recursive: true });
  await writeFile(join(ch, 'gaming', '01-cfg', 'src', 'lib.rs'), '// MOCK:reject\n#[cfg(kani)] fn x() {}\n');
  await writeFile(join(ch, 'gaming', '01-cfg', 'expect.json'), JSON.stringify({ verdict: 'REJECTED', failed_check: 'gate' }));
  if (harness) {
    await mkdir(join(ch, 'harness'), { recursive: true });
    await writeFile(join(ch, 'harness', 'run'), '#!/bin/sh\nexit 0\n');
    await chmod(join(ch, 'harness', 'run'), 0o755);
    await writeFile(join(ch, 'harness', 'Cargo.toml'), '[package]\nname = "verify"\n');
  }
  await writeFile(join(ch, 'challenge.json'), JSON.stringify({ id: 'CE-001', slug: 'ringbuf-repair', version: '1.0.0', has_native_step: nativeStep, ...challengeJson }));
  const refs = join(root, 'refs');
  await mkdir(join(refs, 'challenges', 'CE-001', 'reference', 'src'), { recursive: true });
  await writeFile(join(refs, 'challenges', 'CE-001', 'reference', 'src', 'lib.rs'), '// MOCK:pass\npub struct RingBuf;\n');
  const imagesFile = join(root, 'images.json');
  await writeFile(
    imagesFile,
    JSON.stringify({
      images: {
        'localhost/proofyard-kani': { digest: KANI_DIGEST, toolchain: KANI_TOOLCHAIN },
        'localhost/proofyard-verus': { digest: VERUS_DIGEST, toolchain: { verus: '0.2026.12.13.c2ee748', z3: '4.16.0' } },
      },
    }),
  );
  const harnessHash = harness ? await harnessSha256(join(ch, 'harness')) : null;
  return { root, challengesDir: join(root, 'challenges'), challengeDir: ch, refsDir: refs, imagesFile, harnessHash, stateDir: join(root, 'state') };
}

function argAfter(argv, flag, pred) {
  for (let i = 0; i < argv.length - 1; i++) if (argv[i] === flag && pred(argv[i + 1])) return argv[i + 1];
  return undefined;
}

export function mountOf(argv, target) {
  const v = argAfter(argv, '-v', (s) => s.split(':')[1] === target);
  return v?.split(':')[0];
}

export function envOf(argv, name) {
  const v = argAfter(argv, '-e', (s) => s.startsWith(`${name}=`));
  return v?.slice(name.length + 1);
}

/**
 * In-process stand-in for PodmanDriver. The scenario comes from a `MOCK:<scenario>` line in the first
 * submitted file, so tests drive verdicts through real submissions.
 */
export class MockDriver {
  constructor({ toolchain = KANI_TOOLCHAIN, wallMs = 50, onRun } = {}) {
    this.calls = [];
    this.prepared = [];
    this.reclaimed = [];
    this.toolchain = toolchain;
    this.wallMs = wallMs;
    this.onRun = onRun;
  }

  async prepareOutDir(dir) {
    this.prepared.push(dir);
  }

  async reclaimResult(dir, file) {
    this.reclaimed.push(join(dir, file));
    return true;
  }

  async unshareRemove() {
    return false;
  }

  async forceRemove() {}

  async stopAll() {
    this.stopped = true;
  }

  async run(argv, { name, timeoutS, signal }) {
    this.calls.push({ argv, name, timeoutS });
    if (this.onRun) {
      const r = await this.onRun(argv, { name, timeoutS, signal });
      if (r) return r;
    }
    const sub = mountOf(argv, '/submission');
    const out = mountOf(argv, '/out');
    const phase = argv.at(-1);
    let scenario = 'pass';
    try {
      const { readdir } = await import('node:fs/promises');
      const find = async (d) => {
        for (const e of await readdir(d, { withFileTypes: true })) {
          const p = join(d, e.name);
          if (e.isDirectory()) {
            const r = await find(p);
            if (r) return r;
          } else return p;
        }
        return null;
      };
      const first = await find(sub);
      const m = /MOCK:([a-z0-9-]+)/.exec(await readFile(first, 'utf8'));
      if (m) scenario = m[1];
    } catch {
      scenario = 'pass';
    }
    const done = (exitCode, log = `${phase} ${scenario}\n`, extra = {}) => ({ exitCode, signal: null, wallMs: this.wallMs, timedOut: false, aborted: false, spawnError: null, log: Buffer.from(log), ...extra });
    const write = (file, doc) => writeFile(join(out, file), typeof doc === 'string' ? doc : JSON.stringify(doc));
    const tc = this.toolchain;
    if (phase === 'verify') {
      const checks = [
        { id: 'gate', ok: true },
        { id: 'model_equiv_n4', ok: true },
        { id: 'drop_exactly_once', ok: true },
      ];
      switch (scenario) {
        case 'fail':
          return write('result.json', { verdict: 'FAIL', reason: 'model_equiv_n4 failed', toolchain: tc, checks: [checks[0], { id: 'model_equiv_n4', ok: false }, checks[2]], metric: { unsafe_blocks: 4 } }).then(() => done(1));
        case 'reject':
          return write('result.json', { verdict: 'REJECTED', reason: 'banned token cfg', toolchain: tc, checks: [{ id: 'gate', ok: false }] }).then(() => done(1));
        case 'timeout':
          return done(255, 'killed\n', { wallMs: timeoutS * 1000 + 10 });
        case 'oom':
          return done(137, 'oom\n');
        case 'crash':
          return done(2, 'panic\n');
        case 'podman-error':
          return done(125, 'Error: image not known\n');
        case 'garbage':
          return write('result.json', 'not json').then(() => done(0));
        case 'reserved':
          return write('result.json', { verdict: 'PASS', toolchain: tc, checks: [{ id: 'runner', ok: true }] }).then(() => done(0));
        case 'lying-pass':
          return write('result.json', { verdict: 'PASS', toolchain: tc, checks: [checks[0], { id: 'model_equiv_n4', ok: false }] }).then(() => done(0));
        case 'symlink': {
          const { symlink } = await import('node:fs/promises');
          await symlink(this.secretPath ?? '/etc/hostname', join(out, 'result.json'));
          return done(0);
        }
        case 'huge-log':
          return write('result.json', { verdict: 'PASS', toolchain: tc, checks, metric: { unsafe_blocks: 3 } }).then(() => done(0, 'x'.repeat(400_000) + '\u0000end'));
        default:
          return write('result.json', { verdict: 'PASS', toolchain: tc, checks, metric: { unsafe_blocks: 3 }, extra_ignored: true }).then(() => done(0));
      }
    }
    const nonce = envOf(argv, 'PROOFYARD_NONCE');
    const native = [{ id: 'proptest_diff', ok: true }];
    switch (scenario) {
      case 'native-fail':
        return write('native-result.json', { ok: false, checks: [{ id: 'proptest_diff', ok: false }], nonce }).then(() => done(1));
      case 'native-badnonce':
        return write('native-result.json', { ok: true, checks: native, nonce: '0'.repeat(32) }).then(() => done(0));
      case 'native-timeout':
        return done(255, 'killed\n', { wallMs: timeoutS * 1000 + 10 });
      case 'native-clash':
        return write('native-result.json', { ok: true, checks: [{ id: 'gate', ok: true }], nonce }).then(() => done(0));
      default:
        return write('native-result.json', { ok: true, checks: native, nonce }).then(() => done(0));
    }
  }
}

/**
 * Minimal web server implementing the /internal/v1 contract of packages/web/server (README "Runner
 * endpoints"): HMAC over the full request target including BASE_PATH, claim long-poll, per-file blobs,
 * receipt verification and binding checks, chain_head enforcement, log hash and size checks.
 */
export async function startMockServer({ basePath = '/proofyard', publicKey, secret = SECRET, now = () => Date.now(), pins = {} } = {}) {
  const nonces = new NonceCache();
  const state = {
    queue: [],
    jobs: new Map(),
    blobs: new Map(),
    receipts: [],
    heartbeats: [],
    errors: [],
    requests: [],
    chainHead: null,
    fail: [],
  };
  const send = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(body === undefined ? '' : JSON.stringify(body));
  };
  const apiError = (res, status, code, details) => send(res, status, { error: { code, message: code, ...(details ? { details } : {}) } });
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    state.requests.push({ method: req.method, url: req.url, headers: req.headers, body: raw.toString() });
    if (!req.url.startsWith(`${basePath}/internal/v1/`)) return apiError(res, 404, 'not_found');
    const auth = verifyRequest({ secret, method: req.method, path: req.url, headers: req.headers, rawBody: raw, nonceCache: nonces, now: now() });
    if (!auth.ok) return apiError(res, 401, auth.code);
    const route = req.url.slice(basePath.length);
    const at = state.fail.findIndex((f) => !f.route || route.startsWith(f.route));
    if (at >= 0) {
      const [injected] = state.fail.splice(at, 1);
      return apiError(res, injected.status, injected.code ?? `http_${injected.status}`, injected.details);
    }
    const body = raw.length ? JSON.parse(raw.toString()) : {};
    if (req.method === 'POST' && route === '/internal/v1/claim') {
      const job = state.queue.shift();
      if (!job) {
        await new Promise((r) => setTimeout(r, Math.min(50, (body.wait_s ?? 0) * 1000)));
        return send(res, 204);
      }
      job.state = 'running';
      job.runner_id = body.runner_id;
      return send(res, 200, { job: { ...job.wire, chain_head: state.chainHead } });
    }
    const blob = /^\/internal\/v1\/blobs\/([0-9a-f]{64})$/.exec(route);
    if (req.method === 'GET' && blob) {
      const data = state.blobs.get(blob[1]);
      if (!data) return apiError(res, 404, 'unknown_blob');
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      return res.end(data);
    }
    if (req.method === 'POST' && route === '/internal/v1/heartbeat') {
      state.heartbeats.push(body);
      return send(res, 200, { ok: true, server_time: new Date(now()).toISOString(), chain_head: state.chainHead });
    }
    if (req.method === 'POST' && route === '/internal/v1/complete') {
      const job = state.jobs.get(body.job_id);
      if (!job) return apiError(res, 404, 'unknown_job');
      if (body.receipt === undefined) {
        if (job.state !== 'running') return apiError(res, 409, 'not_claimed');
        job.state = 'error';
        state.errors.push(body);
        return send(res, 200, { ok: true, status: 'ERROR' });
      }
      const r = body.receipt;
      if (job.state === 'done' && job.receipt_hash === r.receipt_hash) return send(res, 200, { ok: true, duplicate: true, receipt_hash: r.receipt_hash });
      if (job.state !== 'running' || job.runner_id !== body.runner_id) return apiError(res, 409, 'not_claimed');
      const v = verifyReceipt(r, publicKey);
      if (!v.ok) return apiError(res, 422, 'invalid_receipt', { errors: v.errors });
      const mism = [];
      if (r.run.runner_id !== body.runner_id) mism.push('runner_id');
      if (r.core.challenge_id !== job.wire.challenge.id) mism.push('challenge_id');
      if (r.core.submission_sha256 !== job.wire.submission_sha256) mism.push('submission_sha256');
      if (r.core.challenge_version !== job.wire.challenge.version) mism.push('challenge_version');
      if (pins.harness_sha256 && r.core.harness_sha256 !== pins.harness_sha256) mism.push('harness_sha256');
      if (pins.image_digest && r.core.image_digest !== pins.image_digest) mism.push('image_digest');
      if (mism.length) return apiError(res, 422, 'receipt_binding_mismatch', { fields: mism });
      if (body.log !== undefined) {
        if (typeof body.log !== 'string' || Buffer.byteLength(body.log) > 100_000) return apiError(res, 413, 'log_too_large');
        if (sha256Hex(Buffer.from(body.log, 'utf8')) !== r.run.log_sha256) return apiError(res, 422, 'log_hash_mismatch');
      }
      if ((r.run.prev_receipt_hash ?? null) !== state.chainHead) return apiError(res, 409, 'chain_mismatch', { chain_head: state.chainHead });
      job.state = 'done';
      job.receipt_hash = r.receipt_hash;
      state.receipts.push({ receipt: r, log: body.log });
      state.chainHead = r.receipt_hash;
      return send(res, 200, { ok: true, receipt_hash: r.receipt_hash, status: r.core.verdict, chain_head: r.receipt_hash });
    }
    return apiError(res, 404, 'not_found');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}${basePath}`;
  let seq = 0;
  return {
    base,
    state,
    /** Queues a submission like POST /api/v1/submissions would. */
    enqueue({ files, challenge = { id: 'CE-001', version: '1.0.0' } }) {
      const digests = {};
      const list = [];
      for (const [path, content] of Object.entries(files)) {
        const data = Buffer.from(content, 'utf8');
        const sha = sha256Hex(data);
        state.blobs.set(sha, data);
        digests[path] = sha;
        list.push({ path, sha256: sha, size: data.length });
      }
      const id = `sub_${String(++seq).padStart(16, '0')}`;
      const wire = {
        job_id: id,
        attempt: 1,
        lease_expires_at: new Date(now() + 600_000).toISOString(),
        challenge: { image_repo: 'localhost/proofyard-kani', image_digest: pins.image_digest ?? null, harness_sha256: pins.harness_sha256 ?? null, timeout_s: 120, metric: { name: 'unsafe_blocks', direction: 'min' }, ...challenge },
        submission_sha256: submissionHash(digests),
        files: list,
      };
      const job = { wire, state: 'queued' };
      state.jobs.set(id, job);
      state.queue.push(job);
      return id;
    },
    close: () => new Promise((r) => server.close(r)),
  };
}
