import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, symlink, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { buildReceipt, verifyReceipt, sampleRunPlaceholder } from './verdict-helpers.js';
import { readResultFile, parseResult, parseNativeResult, classifyRun, mergeOutcome, buildCore, archName, VerdictError } from '../src/verdict.js';
import { tmp, keys, KANI_DIGEST, KANI_TOOLCHAIN } from './helpers.js';

const CHALLENGE = { id: 'CE-001', version: '1.0.0', digest: KANI_DIGEST };
const HARNESS = 'c'.repeat(64);
const SUB = 'd'.repeat(64);
const good = (over = {}) => ({ verdict: 'PASS', toolchain: KANI_TOOLCHAIN, checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n4', ok: true }], metric: { unsafe_blocks: 3 }, ...over });
const ok = (result) => ({ kind: 'ok', result: parseResult(result) });
const nativeOk = (checks = [{ id: 'proptest_diff', ok: true }]) => ({ kind: 'ok', result: { ok: checks.every((c) => c.ok), checks } });

function receiptOf(merged) {
  const core = buildCore({ challenge: CHALLENGE, harnessSha256: HARNESS, submissionSha256: SUB, merged, arch: 'aarch64' });
  const r = buildReceipt({ core, run: sampleRunPlaceholder() }, keys().privateKeyPem);
  assert.ok(verifyReceipt(r, keys().publicKeyHex).ok);
  return r;
}

test('result files are read without following symlinks (no reading the signing key through /out)', async () => {
  const out = await tmp();
  const secret = join(await tmp(), 'private.pem');
  await writeFile(secret, '-----BEGIN PRIVATE KEY-----');
  await symlink(secret, join(out, 'result.json'));
  await assert.rejects(readResultFile(out, 'result.json'), /symlink/);
});

test('result files must be regular, small, UTF-8 JSON', async () => {
  const out = await tmp();
  await assert.rejects(readResultFile(out, 'result.json'), /missing/);
  await mkdir(join(out, 'result.json'));
  await assert.rejects(readResultFile(out, 'result.json'), VerdictError);
  const out2 = await tmp();
  await writeFile(join(out2, 'result.json'), 'x'.repeat(70 * 1024));
  await assert.rejects(readResultFile(out2, 'result.json'), /cap/);
  await writeFile(join(out2, 'result.json'), Buffer.from([0xff, 0xfe]));
  await assert.rejects(readResultFile(out2, 'result.json'), /UTF-8/);
  await writeFile(join(out2, 'result.json'), '{nope');
  await assert.rejects(readResultFile(out2, 'result.json'), /JSON/);
  await writeFile(join(out2, 'result.json'), JSON.stringify(good()));
  assert.equal((await readResultFile(out2, 'result.json')).verdict, 'PASS');
});

test('parseResult validates verdict, checks, toolchain and metric, and drops unknown keys', () => {
  const r = parseResult({ ...good(), debug: 'ignored' });
  assert.deepEqual(Object.keys(r).sort(), ['checks', 'metric', 'reason', 'toolchain', 'verdict']);
  for (const bad of [
    good({ verdict: 'MAYBE' }),
    good({ checks: [] }),
    good({ checks: [{ id: 'gate', ok: 'yes' }] }),
    good({ checks: [{ id: 'Gate!', ok: true }] }),
    good({ checks: [{ id: 'gate', ok: true }, { id: 'gate', ok: true }] }),
    good({ checks: [{ id: 'budget', ok: true }] }),
    good({ checks: [{ id: 'runner', ok: true }] }),
    good({ toolchain: {} }),
    good({ toolchain: { kani: 68 } }),
    good({ metric: { unsafe_blocks: -1 } }),
    good({ metric: { unsafe_blocks: 1.5 } }),
    good({ reason: 7 }),
  ]) {
    assert.throws(() => parseResult(bad), VerdictError, JSON.stringify(bad));
  }
  assert.equal(parseResult(good({ reason: 'a\u0000b\nc' })).reason, 'a b c');
});

test('parseNativeResult requires the exact nonce and a consistent ok', () => {
  const nonce = 'f'.repeat(32);
  assert.deepEqual(parseNativeResult({ ok: true, checks: [{ id: 'proptest_diff', ok: true }], nonce }, nonce).checks, [{ id: 'proptest_diff', ok: true }]);
  assert.throws(() => parseNativeResult({ ok: true, checks: [{ id: 'proptest_diff', ok: true }], nonce: 'e'.repeat(32) }, nonce), /nonce/);
  assert.throws(() => parseNativeResult({ ok: true, checks: [{ id: 'proptest_diff', ok: true }] }, nonce), /nonce/);
  assert.throws(() => parseNativeResult({ ok: true, checks: [{ id: 'proptest_diff', ok: false }], nonce }, nonce), /disagrees/);
  assert.throws(() => parseNativeResult({ ok: true, checks: [{ id: 'runner', ok: true }], nonce }, nonce), /reserved/);
});

test('classifyRun maps podman 4.9 exit codes measured on spark-1507', () => {
  const r = (exitCode, wallMs = 1000, extra = {}) => classifyRun({ exitCode, wallMs, signal: null, timedOut: false, aborted: false, spawnError: null, ...extra }, { label: 'verify', timeoutS: 120 });
  assert.equal(r(0).kind, 'ran');
  assert.equal(r(1).kind, 'ran');
  assert.equal(r(255, 120_100).kind, 'budget');
  assert.equal(r(255, 3000).kind, 'runner');
  assert.equal(r(137).kind, 'budget');
  assert.equal(r(254).kind, 'runner');
  assert.equal(r(2).kind, 'runner');
  for (const c of [125, 126, 127]) assert.equal(r(c).kind, 'infra');
  assert.equal(r(0, 0, { timedOut: true }).kind, 'budget');
  assert.equal(r(null, 0, { spawnError: 'ENOENT' }).kind, 'infra');
  assert.equal(r(null, 0, { aborted: true }).kind, 'aborted');
});

test('PASS needs every phase 1 check ok and, with a native phase, every native check ok', () => {
  const m = mergeOutcome({ phase1: ok(good()), native: nativeOk(), fallbackToolchain: {} });
  assert.equal(m.verdict, 'PASS');
  assert.deepEqual(m.checks.map((c) => c.id), ['gate', 'model_equiv_n4', 'proptest_diff']);
  assert.equal(receiptOf(m).core.verdict, 'PASS');
  const noNative = mergeOutcome({ phase1: ok(good()), fallbackToolchain: {} });
  assert.equal(noNative.verdict, 'PASS');
});

test('a harness PASS with a failing check becomes FAIL with {id: runner, ok: false}', () => {
  const m = mergeOutcome({ phase1: ok(good({ checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n4', ok: false }] })), fallbackToolchain: {} });
  assert.equal(m.verdict, 'FAIL');
  assert.deepEqual(m.checks.at(-1), { id: 'runner', ok: false });
  receiptOf(m);
});

test('a harness FAIL with every check ok is flagged by the runner', () => {
  const m = mergeOutcome({ phase1: ok(good({ verdict: 'FAIL' })), fallbackToolchain: {} });
  assert.equal(m.verdict, 'FAIL');
  assert.deepEqual(m.checks.at(-1), { id: 'runner', ok: false });
});

test('REJECTED passes through with the gate checks and reason', () => {
  const m = mergeOutcome({ phase1: ok(good({ verdict: 'REJECTED', checks: [{ id: 'gate', ok: false }], reason: 'banned token cfg' })), fallbackToolchain: {} });
  assert.equal(m.verdict, 'REJECTED');
  assert.equal(receiptOf(m).core.reason, 'banned token cfg');
});

test('timeouts append {id: budget, ok: false} and use the pinned toolchain', () => {
  const m = mergeOutcome({ phase1: { kind: 'budget', reason: 'verify: exceeded the 120 s wall cap' }, fallbackToolchain: KANI_TOOLCHAIN });
  assert.deepEqual(m.checks, [{ id: 'budget', ok: false }]);
  assert.equal(m.verdict, 'FAIL');
  assert.deepEqual(m.toolchain, KANI_TOOLCHAIN);
  receiptOf(m);
  const n = mergeOutcome({ phase1: ok(good()), native: { kind: 'budget', reason: 'native: exceeded' }, fallbackToolchain: {} });
  assert.deepEqual(n.checks.at(-1), { id: 'budget', ok: false });
  assert.equal(n.verdict, 'FAIL');
});

test('harness errors append {id: runner, ok: false}', () => {
  const m = mergeOutcome({ phase1: { kind: 'runner', reason: 'verify: result.json missing' }, fallbackToolchain: KANI_TOOLCHAIN });
  assert.deepEqual(m.checks, [{ id: 'runner', ok: false }]);
  assert.equal(m.verdict, 'FAIL');
  receiptOf(m);
});

test('native checks cannot shadow phase 1 checks, and a failed native phase is FAIL', () => {
  const clash = mergeOutcome({ phase1: ok(good()), native: nativeOk([{ id: 'gate', ok: true }]), fallbackToolchain: {} });
  assert.equal(clash.verdict, 'FAIL');
  assert.deepEqual(clash.checks.at(-1), { id: 'runner', ok: false });
  const failed = mergeOutcome({ phase1: ok(good()), native: nativeOk([{ id: 'proptest_diff', ok: false }]), fallbackToolchain: {} });
  assert.equal(failed.verdict, 'FAIL');
  receiptOf(failed);
});

test('the core is deterministic and carries the image digest with its sha256: prefix', () => {
  const m = mergeOutcome({ phase1: ok(good()), fallbackToolchain: {} });
  const a = buildCore({ challenge: CHALLENGE, harnessSha256: HARNESS, submissionSha256: SUB, merged: m, arch: 'aarch64' });
  const b = buildCore({ challenge: CHALLENGE, harnessSha256: HARNESS, submissionSha256: SUB, merged: mergeOutcome({ phase1: ok(good()), fallbackToolchain: {} }), arch: 'aarch64' });
  assert.deepEqual(a, b);
  assert.equal(a.image_digest, KANI_DIGEST);
  assert.equal(archName('arm64'), 'aarch64');
  assert.equal(archName('x64'), 'x86_64');
});
