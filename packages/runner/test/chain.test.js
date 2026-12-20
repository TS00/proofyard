import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile, stat, appendFile } from 'node:fs/promises';
import { join } from 'node:path';
import { verifyChain, generateKeyPair } from '@proofyard/receipts';
import { ReceiptChain, JobFileStore } from '../src/chain.js';
import { signResult } from '../src/runner.js';
import { tmp, keys, KANI_DIGEST, KANI_TOOLCHAIN } from './helpers.js';

const core = (n) => ({
  challenge_id: 'CE-001',
  challenge_version: '1.0.0',
  harness_sha256: 'c'.repeat(64),
  image_digest: KANI_DIGEST,
  submission_sha256: n.toString(16).padStart(64, '0'),
  toolchain: KANI_TOOLCHAIN,
  checks: [{ id: 'gate', ok: true }],
  verdict: 'PASS',
  metric: {},
  arch: 'aarch64',
});
const runBase = { runner_id: 'spark-1507/ce', started_at: '2026-12-20T03:00:00.000Z', wall_ms: 10, log_sha256: 'e'.repeat(64) };

test('receipts chain through prev_receipt_hash and the local log verifies with verifyChain', async () => {
  const chain = new ReceiptChain(join(await tmp(), 'state', 'receipts.jsonl'));
  assert.equal(await chain.head(), null);
  let prev = null;
  const all = [];
  for (let i = 1; i <= 5; i++) {
    const r = signResult({ core: core(i), runBase, prev, privateKey: keys().privateKey });
    await chain.append(r);
    all.push(r);
    prev = r.receipt_hash;
  }
  assert.equal(await chain.head(), prev);
  assert.equal((await stat(chain.path)).mode & 0o777, 0o600);
  const lines = (await readFile(chain.path, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(lines, all);
  assert.ok(verifyChain(lines, keys().publicKeyHex, { genesis: true }).ok);
  assert.equal(await chain.assertHeadValid(keys().publicKeyHex), prev);
});

test('lastReceipt finds the final line across 64 KiB read chunks', async () => {
  const chain = new ReceiptChain(join(await tmp(), 'receipts.jsonl'));
  let prev = null;
  for (let i = 1; i <= 120; i++) {
    const r = signResult({ core: core(i), runBase, prev, privateKey: keys().privateKey });
    await chain.append(r);
    prev = r.receipt_hash;
  }
  assert.equal(await chain.head(), prev);
});

test('a tampered or foreign log tail is refused at startup', async () => {
  const chain = new ReceiptChain(join(await tmp(), 'receipts.jsonl'));
  const r = signResult({ core: core(1), runBase, prev: null, privateKey: keys().privateKey });
  await chain.append({ ...r, core: { ...r.core, verdict: 'FAIL', checks: [{ id: 'gate', ok: false }] } });
  await assert.rejects(chain.assertHeadValid(keys().publicKeyHex), /does not verify/);
  const other = new ReceiptChain(join(await tmp(), 'receipts.jsonl'));
  await other.append(signResult({ core: core(1), runBase, prev: null, privateKey: generateKeyPair().privateKeyPem }));
  await assert.rejects(other.assertHeadValid(keys().publicKeyHex), /SIG_INVALID/);
});

test('re-signing onto a new chain head keeps core and core_hash and changes only prev and receipt_hash', () => {
  const a = signResult({ core: core(1), runBase, prev: null, privateKey: keys().privateKey });
  const b = signResult({ core: core(1), runBase, prev: 'f'.repeat(64), privateKey: keys().privateKey });
  assert.equal(a.core_hash, b.core_hash);
  assert.notEqual(a.receipt_hash, b.receipt_hash);
  assert.equal(b.run.prev_receipt_hash, 'f'.repeat(64));
});

test('JobFileStore writes 0600 files atomically and lists them in job order', async () => {
  const s = new JobFileStore(join(await tmp(), 'outbox'));
  await s.put('sub_b', { job_id: 'sub_b' });
  await s.put('sub_a', { job_id: 'sub_a' });
  assert.deepEqual((await s.list()).map((e) => e.job_id), ['sub_a', 'sub_b']);
  assert.equal((await stat(join(s.dir, 'sub_a.json'))).mode & 0o777, 0o600);
  await s.remove('sub_a');
  await s.remove('sub_a');
  assert.deepEqual((await s.list()).map((e) => e.job_id), ['sub_b']);
  await assert.rejects(s.put('../evil', {}), /bad job id/);
  await writeFile(join(s.dir, 'ignore.tmp'), 'x');
  await appendFile(join(s.dir, 'note.txt'), 'x');
  assert.equal((await s.list()).length, 1);
});
