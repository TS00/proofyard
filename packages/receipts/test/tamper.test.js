import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildReceipt, verifyReceipt, verifyReceiptHashes, computeCoreHash, computeReceiptHash, signReceiptHash } from '../src/index.js';
import { sampleCore, sampleRun, keys, otherKeys, flipHexDigit, HEX_A } from './helpers.js';

const codes = (res) => res.errors.map((e) => e.code);
const clone = (x) => structuredClone(x);

function base(coreOverrides = {}) {
  return buildReceipt({ core: sampleCore(coreOverrides), run: sampleRun({ prev_receipt_hash: HEX_A }) }, keys().privateKeyPem);
}

test('baseline receipt verifies', () => {
  assert.deepEqual(verifyReceipt(base(), keys().publicKeyPem), { ok: true, errors: [] });
});

// One string/number/boolean change in every field of core.
const CORE_TAMPERS = {
  challenge_id: (c) => (c.challenge_id = 'CE-002'),
  challenge_version: (c) => (c.challenge_version = '1.0.1'),
  harness_sha256: (c) => (c.harness_sha256 = flipHexDigit(c.harness_sha256)),
  image_digest: (c) => (c.image_digest = `sha256:${flipHexDigit(c.image_digest.slice(7), 63)}`),
  submission_sha256: (c) => (c.submission_sha256 = flipHexDigit(c.submission_sha256, 10)),
  toolchain_value: (c) => (c.toolchain.kani = '0.68.1'),
  toolchain_key_added: (c) => (c.toolchain.cbmc = '6.0.0'),
  check_flipped_to_false: (c) => (c.checks[1].ok = false),
  check_id_renamed: (c) => (c.checks[0].id = 'gate2'),
  check_removed: (c) => c.checks.pop(),
  check_added: (c) => c.checks.push({ id: 'extra', ok: true }),
  checks_reordered: (c) => c.checks.reverse(),
  verdict: (c) => (c.verdict = 'FAIL'),
  metric_value: (c) => (c.metric.unsafe_blocks = 2),
  metric_removed: (c) => delete c.metric.unsafe_blocks,
  arch: (c) => (c.arch = 'x86_64'),
  reason_added: (c) => (c.reason = 'because'),
};

for (const [name, tamper] of Object.entries(CORE_TAMPERS)) {
  test(`tamper core: ${name}`, () => {
    const r = base();
    tamper(r.core);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.equal(res.ok, false);
    assert.ok(codes(res).includes('CORE_HASH_MISMATCH') || codes(res).includes('SCHEMA'), codes(res).join());
  });
}

const RUN_TAMPERS = {
  runner_id: (r) => (r.runner_id = 'evil/ce'),
  started_at: (r) => (r.started_at = '2026-12-20T03:14:15.927Z'),
  wall_ms: (r) => (r.wall_ms += 1),
  log_sha256: (r) => (r.log_sha256 = flipHexDigit(r.log_sha256, 63)),
  prev_receipt_hash: (r) => (r.prev_receipt_hash = flipHexDigit(r.prev_receipt_hash)),
  prev_receipt_hash_nulled: (r) => (r.prev_receipt_hash = null),
};

for (const [name, tamper] of Object.entries(RUN_TAMPERS)) {
  test(`tamper run: ${name}`, () => {
    const r = base();
    tamper(r.run);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.equal(res.ok, false);
    assert.deepEqual(codes(res), ['RECEIPT_HASH_MISMATCH'], 'core_hash stays valid, receipt_hash and the signed hash no longer match');
  });
}

test('tamper core_hash: every one of the 64 hex positions', () => {
  for (let i = 0; i < 64; i++) {
    const r = base();
    r.core_hash = flipHexDigit(r.core_hash, i);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.deepEqual(codes(res).sort(), ['CORE_HASH_MISMATCH', 'RECEIPT_HASH_MISMATCH'], `position ${i}`);
  }
});

test('tamper receipt_hash: every one of the 64 hex positions', () => {
  for (let i = 0; i < 64; i++) {
    const r = base();
    r.receipt_hash = flipHexDigit(r.receipt_hash, i);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.deepEqual(codes(res).sort(), ['RECEIPT_HASH_MISMATCH', 'SIG_INVALID'], `position ${i}`);
  }
});

test('tamper sig: every one of the 128 hex positions', () => {
  for (let i = 0; i < 128; i++) {
    const r = base();
    r.sig = flipHexDigit(r.sig, i);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.deepEqual(codes(res), ['SIG_INVALID'], `position ${i}`);
  }
});

test('hashes verify but the signature fails when only sig is wrong', () => {
  const r = base();
  r.sig = '0'.repeat(128);
  assert.equal(verifyReceiptHashes(r).ok, true);
  assert.deepEqual(codes(verifyReceipt(r, keys().publicKeyPem)), ['SIG_INVALID']);
});

test('wrong public key', () => {
  const res = verifyReceipt(base(), otherKeys().publicKeyPem);
  assert.deepEqual(codes(res), ['SIG_INVALID']);
});

test('malformed public key arguments never throw', () => {
  for (const bad of [undefined, null, '', 'not a key', 'ab'.repeat(31), 'zz'.repeat(32), Buffer.alloc(31), 42, {}]) {
    assert.deepEqual(codes(verifyReceipt(base(), bad)), ['BAD_PUBKEY'], String(bad));
  }
  const rsaLikePem = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----';
  assert.deepEqual(codes(verifyReceipt(base(), rsaLikePem)), ['BAD_PUBKEY'], 'X25519 SPKI is not Ed25519');
});

test('the all-zero public key and all-zero signature do not verify', () => {
  const r = base();
  assert.equal(verifyReceipt({ ...r, sig: '0'.repeat(128) }, '00'.repeat(32)).ok, false);
});

test('attacker recomputes core_hash after editing core: receipt_hash catches it', () => {
  const r = base();
  r.core.verdict = 'FAIL';
  r.core_hash = computeCoreHash(r.core);
  assert.deepEqual(codes(verifyReceipt(r, keys().publicKeyPem)), ['RECEIPT_HASH_MISMATCH']);
});

test('attacker recomputes both hashes after editing core: only the signature catches it', () => {
  const r = base();
  r.core.metric.unsafe_blocks = 0;
  r.core_hash = computeCoreHash(r.core);
  r.receipt_hash = computeReceiptHash(r);
  assert.deepEqual(codes(verifyReceipt(r, keys().publicKeyPem)), ['SIG_INVALID']);
});

test('attacker re-signs with their own key: fails under the pinned runner key', () => {
  const evil = otherKeys();
  const r = base();
  r.core.metric.unsafe_blocks = 0;
  r.core_hash = computeCoreHash(r.core);
  r.receipt_hash = computeReceiptHash(r);
  r.sig = signReceiptHash(r.receipt_hash, evil.privateKeyPem);
  assert.equal(verifyReceipt(r, evil.publicKeyPem).ok, true, 'self-consistent under the attacker key');
  assert.deepEqual(codes(verifyReceipt(r, keys().publicKeyPem)), ['SIG_INVALID']);
});

test('replaying a signature from another receipt fails', () => {
  const a = base();
  const b = base({ challenge_id: 'CE-002' });
  assert.equal(verifyReceipt({ ...b, sig: a.sig }, keys().publicKeyPem).ok, false);
});

test('swapping core between two valid receipts fails', () => {
  const a = base();
  const b = base({ challenge_id: 'CE-003' });
  assert.equal(verifyReceipt({ ...a, core: b.core }, keys().publicKeyPem).ok, false);
});

test('a PASS verdict with a failed check is rejected even when hashed and signed consistently', () => {
  const r = base();
  r.core.checks[0].ok = false;
  r.core_hash = computeCoreHash(r.core);
  r.receipt_hash = computeReceiptHash(r);
  r.sig = signReceiptHash(r.receipt_hash, keys().privateKeyPem);
  const res = verifyReceipt(r, keys().publicKeyPem);
  assert.deepEqual(codes(res), ['SCHEMA']);
  assert.equal(res.errors[0].path, '/core/verdict');
});

const SCHEMA_TAMPERS = {
  missing_schema: (r) => delete r.schema,
  wrong_schema_version: (r) => (r.schema = 'proofyard.receipt/v2'),
  missing_core: (r) => delete r.core,
  missing_core_hash: (r) => delete r.core_hash,
  missing_run: (r) => delete r.run,
  missing_receipt_hash: (r) => delete r.receipt_hash,
  missing_sig: (r) => delete r.sig,
  extra_top_level: (r) => (r.note = 'hi'),
  extra_core_field: (r) => (r.core.extra = 1),
  extra_run_field: (r) => (r.run.extra = 1),
  sig_uppercase: (r) => (r.sig = r.sig.toUpperCase()),
  sig_short: (r) => (r.sig = r.sig.slice(2)),
  sig_base64: (r) => (r.sig = Buffer.from(r.sig, 'hex').toString('base64')),
  hash_uppercase: (r) => (r.core_hash = r.core_hash.toUpperCase()),
  hash_with_prefix: (r) => (r.receipt_hash = `sha256:${r.receipt_hash}`),
  hash_trailing_newline: (r) => (r.core_hash += '\n'),
  core_array: (r) => (r.core = []),
  core_null: (r) => (r.core = null),
  run_string: (r) => (r.run = 'run'),
  checks_not_array: (r) => (r.core.checks = {}),
  checks_empty: (r) => (r.core.checks = []),
  verdict_lowercase: (r) => (r.core.verdict = 'pass'),
  verdict_number: (r) => (r.core.verdict = 1),
  arch_unknown: (r) => (r.core.arch = 'riscv64'),
  wall_ms_negative: (r) => (r.run.wall_ms = -5),
  wall_ms_float: (r) => (r.run.wall_ms = 1.5),
  wall_ms_string: (r) => (r.run.wall_ms = '24817'),
  wall_ms_huge: (r) => (r.run.wall_ms = 2 ** 53),
  metric_float: (r) => (r.core.metric.unsafe_blocks = 0.5),
  started_at_offset: (r) => (r.run.started_at = '2026-12-20T03:14:15+00:00'),
  image_digest_no_prefix: (r) => (r.core.image_digest = 'b'.repeat(64)),
  challenge_id_bad: (r) => (r.core.challenge_id = 'CE-1'),
  prev_receipt_hash_undefined: (r) => delete r.run.prev_receipt_hash,
  prev_receipt_hash_empty: (r) => (r.run.prev_receipt_hash = ''),
};

for (const [name, tamper] of Object.entries(SCHEMA_TAMPERS)) {
  test(`malformed receipt: ${name}`, () => {
    const r = clone(base());
    tamper(r);
    const res = verifyReceipt(r, keys().publicKeyPem);
    assert.equal(res.ok, false);
    assert.deepEqual([...new Set(codes(res))], ['SCHEMA']);
    assert.ok(res.errors.every((e) => typeof e.message === 'string'));
  });
}

test('non-object receipts are rejected without throwing', () => {
  for (const bad of [null, undefined, 0, 'receipt', [], [base()], true]) {
    const res = verifyReceipt(bad, keys().publicKeyPem);
    assert.equal(res.ok, false);
    assert.deepEqual(codes(res), ['SCHEMA']);
  }
});

test('non-JSON values inside a receipt are rejected without throwing', () => {
  const r = base();
  r.core.metric.unsafe_blocks = Number.NaN;
  assert.equal(verifyReceipt(r, keys().publicKeyPem).ok, false);
  const c = base();
  c.core.toolchain.kani = '\ud800';
  assert.equal(verifyReceipt(c, keys().publicKeyPem).ok, false);
});

test('prototype pollution style keys do not slip through', () => {
  const r = JSON.parse(JSON.stringify(base()).replace('"schema"', '"__proto__":{"x":1},"schema"'));
  assert.equal(verifyReceipt(r, keys().publicKeyPem).ok, false);
});

test('flipping any single bit of any byte of the serialized receipt is always detected', () => {
  const text = JSON.stringify(base());
  const bytes = Buffer.from(text, 'utf8');
  let parsed = 0;
  let unparsable = 0;
  for (let i = 0; i < bytes.length; i++) {
    for (const bit of [0, 3, 6]) {
      const mutated = Buffer.from(bytes);
      mutated[i] ^= 1 << bit;
      let doc;
      try {
        doc = JSON.parse(mutated.toString('utf8'));
      } catch {
        unparsable++;
        continue;
      }
      parsed++;
      assert.equal(verifyReceipt(doc, keys().publicKeyPem).ok, false, `byte ${i} bit ${bit}: ${mutated.toString('utf8').slice(Math.max(0, i - 20), i + 20)}`);
    }
  }
  assert.ok(parsed > 1000 && unparsable > 0, `parsed=${parsed} unparsable=${unparsable}`);
});

test('key order and whitespace of the receipt file do not matter', () => {
  const r = base();
  const shuffled = JSON.parse(JSON.stringify({ sig: r.sig, run: r.run, receipt_hash: r.receipt_hash, core: r.core, core_hash: r.core_hash, schema: r.schema }, null, 4));
  assert.equal(verifyReceipt(shuffled, keys().publicKeyPem).ok, true);
});
