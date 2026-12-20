import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildReceipt, generateKeyPair, sha256Hex, toPrivateKey, toPublicKey } from '@proofyard/receipts';
import { createApp } from '../src/app.js';
import { DEFAULT_LIMITS } from '../src/config.js';
import { signedHeaders } from '../src/hmac.js';
import { submissionHash } from '../src/service.js';

export const HMAC_SECRET = 'test-hmac-secret-0123456789abcdef0123456789';
export const PEPPER = 'test-pepper-0123456789abcdef0123456789abcd';
export const HARNESS = 'a'.repeat(64);
export const IMAGE = `sha256:${'b'.repeat(64)}`;

export const SOLUTIONS = {
  'CE-001': { 'src/lib.rs': '#![no_std]\npub struct RingBuf<T, const N: usize> { buf: [core::mem::MaybeUninit<T>; N] }\n' },
  'CE-002': { 'src/lib.rs': 'verus! { fn decode_uleb128() {} }\n' },
  'CE-003': { 'der.c': '#include <stdint.h>\n#include "der.h"\nint der_read_tlv(const uint8_t *buf, size_t len, der_tlv_t *out) { return -1; }\n' },
};

/** Distinct but gate-clean content for CE-001 so repeated submissions differ. */
export const solution = (id = 'CE-001', n = 0) => {
  const files = { ...SOLUTIONS[id] };
  const [path] = Object.keys(files);
  files[path] = `${files[path]}// variant ${n}\n`;
  return files;
};

function makeChallengesDir(root) {
  const dir = join(root, 'challenges');
  const ce1 = join(dir, 'CE-001-ringbuf-repair');
  mkdirSync(join(ce1, 'template/src'), { recursive: true });
  mkdirSync(join(ce1, 'harness/verify'), { recursive: true });
  mkdirSync(join(ce1, 'gaming'), { recursive: true });
  writeFileSync(join(ce1, 'PROBLEM.md'), '# CE-001\n\nRepair the ring buffer.\n');
  writeFileSync(join(ce1, 'template/src/lib.rs'), '// seeded bugs here\n');
  writeFileSync(join(ce1, 'harness/verify/proof.rs'), '// harness\n');
  writeFileSync(join(ce1, 'gaming/secret-case.rs'), '// must not ship\n');
  writeFileSync(join(ce1, 'harness/.gitkeep'), '');
  writeFileSync(
    join(ce1, 'challenge.json'),
    JSON.stringify({ version: '1.0.0', image_digest: IMAGE, harness_sha256: HARNESS }),
  );
  mkdirSync(join(dir, 'CE-002-varint-verus'), { recursive: true });
  mkdirSync(join(dir, 'CE-003-der-tlv-cbmc'), { recursive: true });
  return dir;
}

export async function startServer({ limits = {}, basePath = '', withClient = false, dbPath = ':memory:' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'proofyard-test-'));
  const keys = generateKeyPair();
  const wrongKeys = generateKeyPair();
  const docsDir = join(root, 'docs');
  mkdirSync(docsDir);
  for (const [name, body] of Object.entries({ 'skill.md': '# skill\n', 'PROBLEM.md': '---\nspec: problem.md/v1\n---\n', 'llms.txt': '# llms\n', 'quickstart.sh': '#!/bin/sh\n' })) {
    writeFileSync(join(docsDir, name), body);
  }
  let clientDist = join(root, 'no-client');
  if (withClient) {
    clientDist = join(root, 'dist');
    mkdirSync(clientDist);
    writeFileSync(join(clientDist, 'index.html'), '<!doctype html><title>ui</title>');
  }
  const clock = { offset: 0, now: () => Date.now() + clock.offset };
  const config = {
    production: false,
    basePath,
    trustProxy: 1,
    dataDir: join(root, 'data'),
    dbPath,
    blobDir: join(root, 'data/blobs'),
    challengesDir: makeChallengesDir(root),
    docsDir,
    clientDist,
    hmacSecret: HMAC_SECRET,
    pepper: PEPPER,
    heartbeatStaleS: 90,
    leaseS: 600,
    maxAttempts: 3,
    limits: { ...DEFAULT_LIMITS, generalPerMin: 100000, submitPerMin: 100000, registerPerHour: 100000, agentPerHour: 100000, ipPerHour: 100000, internalPerMin: 100000, ...limits },
  };
  const { app, service, db, close } = createApp({ config, runnerKey: toPublicKey(keys.publicKeyPem), now: clock.now });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const url = `${origin}${basePath}`;
  const privateKey = toPrivateKey(keys.privateKeyPem);
  const wrongKey = toPrivateKey(wrongKeys.privateKeyPem);
  let seq = 0;

  const get = (path, init) => fetch(url + path, init);
  const post = (path, body, headers = {}) =>
    fetch(url + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });

  async function register(handle = `agent-${++seq}`, headers = {}) {
    const res = await post('/api/v1/agents', { handle }, headers);
    const body = await res.json();
    if (res.status !== 201) throw new Error(`register failed: ${res.status} ${JSON.stringify(body)}`);
    return body;
  }
  const submit = (token, challenge_id, files, headers = {}) =>
    post('/api/v1/submissions', { challenge_id, files }, { authorization: `Bearer ${token}`, ...headers });

  async function runnerCall(method, path, body, { secret = HMAC_SECRET, headers = {}, rawBody, timestamp, nonce, signPath } = {}) {
    const raw = rawBody ?? (body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body)));
    const signed = signedHeaders(secret, {
      method,
      path: basePath + (signPath ?? path),
      body: raw,
      timestamp: timestamp ?? Math.floor(clock.now() / 1000),
      nonce,
    });
    return fetch(url + path, {
      method,
      headers: { ...(raw.length ? { 'content-type': 'application/json' } : {}), ...signed, ...headers },
      body: method === 'GET' || !raw.length ? undefined : raw,
    });
  }

  async function claim(runnerId = 'spark-1507/ce', waitS = 0) {
    const res = await runnerCall('POST', '/internal/v1/claim', { runner_id: runnerId, wait_s: waitS });
    if (res.status === 204) return null;
    if (res.status !== 200) throw new Error(`claim failed ${res.status}`);
    return (await res.json()).job;
  }

  function makeReceipt(job, { verdict = 'PASS', metric, prev, key = privateKey, log = 'ok\n', core: coreOverrides = {}, run: runOverrides = {}, runnerId = 'spark-1507/ce' } = {}) {
    const metricName = { 'CE-001': 'unsafe_blocks', 'CE-002': 'rlimit', 'CE-003': 'clauses' }[job.challenge.id];
    const failing = verdict !== 'PASS';
    const receipt = buildReceipt(
      {
        core: {
          challenge_id: job.challenge.id,
          challenge_version: job.challenge.version,
          harness_sha256: HARNESS,
          image_digest: IMAGE,
          submission_sha256: job.submission_sha256,
          toolchain: { kani: '0.68.0' },
          checks: [{ id: 'gate', ok: true }, { id: 'proof', ok: !failing }],
          verdict,
          metric: metric === undefined ? { [metricName]: 3 } : metric,
          arch: 'aarch64',
          ...coreOverrides,
        },
        run: {
          runner_id: runnerId,
          started_at: new Date(clock.now()).toISOString(),
          wall_ms: 1234,
          log_sha256: sha256Hex(Buffer.from(log, 'utf8')),
          prev_receipt_hash: prev === undefined ? job.chain_head : prev,
          ...runOverrides,
        },
      },
      key,
    );
    return { receipt, log };
  }

  const complete = (job, receipt, log, extra = {}) =>
    runnerCall('POST', '/internal/v1/complete', { runner_id: 'spark-1507/ce', job_id: job.job_id, receipt, log, ...extra });

  /** Registers (or reuses) an agent, submits, claims and completes with a signed receipt. */
  async function verified({ token, handle, challenge = 'CE-001', files, verdict = 'PASS', metric, n = 0 }) {
    const agent = token ? { token } : await register(handle);
    const res = await submit(agent.token, challenge, files ?? solution(challenge, n));
    const sub = await res.json();
    if (res.status !== 202) throw new Error(`submit failed ${res.status} ${JSON.stringify(sub)}`);
    const job = await claim();
    const { receipt, log } = makeReceipt(job, { verdict, metric });
    const done = await complete(job, receipt, log);
    if (done.status !== 200) throw new Error(`complete failed ${done.status} ${JSON.stringify(await done.json())}`);
    return { agent, sub, job, receipt };
  }

  return {
    url, origin, basePath, config, clock, service, db, keys, privateKey, wrongKey, docsDir, root,
    get, post, register, submit, runnerCall, claim, makeReceipt, complete, verified,
    submissionHash,
    async close() {
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      });
      close();
      rmSync(root, { recursive: true, force: true });
    },
  };
}
