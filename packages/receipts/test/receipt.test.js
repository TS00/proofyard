import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify as nodeVerify, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import * as api from '../src/index.js';
import { receiptSchema } from '../src/schema.js';
import { sampleCore, sampleRun, keys, otherKeys, prng, HEX_A } from './helpers.js';

const { buildReceipt, verifyReceipt, verifyReceiptHashes, verifyChain, computeCoreHash, computeReceiptHash, canonicalize } = api;

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

test('core_hash and receipt_hash follow the specified formulas exactly', () => {
  const core = sampleCore();
  const run = sampleRun();
  const r = buildReceipt({ core, run }, keys().privateKeyPem);
  const coreHash = sha256(canonicalize(core));
  assert.equal(r.core_hash, coreHash);
  assert.equal(r.receipt_hash, sha256(canonicalize({ core, core_hash: coreHash, run })));
  assert.equal(r.schema, 'proofyard.receipt/v1');
  assert.deepEqual(Object.keys(r), ['schema', 'core', 'core_hash', 'run', 'receipt_hash', 'sig']);
});

test('hashes are fixed for a fixed input (golden values)', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  assert.equal(r.core_hash, computeCoreHash(sampleCore()));
  const golden = {
    core:
      '{"arch":"aarch64","challenge_id":"CE-001","challenge_version":"1.0.0","checks":[{"id":"gate","ok":true},{"id":"model_equiv_n4","ok":true},{"id":"drop_exactly_once","ok":true}],' +
      `"harness_sha256":"${HEX_A}","image_digest":"sha256:${'b'.repeat(64)}","metric":{"unsafe_blocks":3},"submission_sha256":"${'c'.repeat(64)}",` +
      '"toolchain":{"kani":"0.68.0","rustc":"1.88.0"},"verdict":"PASS"}',
  };
  assert.equal(canonicalize(sampleCore()), golden.core);
  assert.equal(r.core_hash, sha256(golden.core));
});

test('core_hash is deterministic and independent of key order and of run metadata', () => {
  const a = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  const reordered = Object.fromEntries(Object.entries(sampleCore()).reverse());
  const b = buildReceipt(
    { core: reordered, run: sampleRun({ started_at: '2027-01-01T00:00:00Z', wall_ms: 1, runner_id: 'other/ce', log_sha256: 'd'.repeat(64) }) },
    keys().privateKeyPem,
  );
  assert.equal(a.core_hash, b.core_hash);
  assert.notEqual(a.receipt_hash, b.receipt_hash);
});

test('Ed25519 signatures are deterministic, so identical inputs give identical receipts', () => {
  const a = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  const b = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  assert.deepEqual(a, b);
});

test('any change to core changes core_hash and receipt_hash', () => {
  const base = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  const changed = buildReceipt({ core: sampleCore({ metric: { unsafe_blocks: 4 } }), run: sampleRun() }, keys().privateKeyPem);
  assert.notEqual(base.core_hash, changed.core_hash);
  assert.notEqual(base.receipt_hash, changed.receipt_hash);
});

test('the signature is Ed25519 over the 32 raw bytes of receipt_hash', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  assert.match(r.sig, /^[0-9a-f]{128}$/);
  const pub = createPublicKey(keys().publicKeyPem);
  assert.equal(nodeVerify(null, Buffer.from(r.receipt_hash, 'hex'), pub, Buffer.from(r.sig, 'hex')), true);
  assert.equal(nodeVerify(null, Buffer.from(r.receipt_hash, 'utf8'), pub, Buffer.from(r.sig, 'hex')), false);
});

test('a valid receipt verifies with every accepted public key encoding', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  const k = keys();
  for (const pub of [k.publicKeyPem, k.publicKeyHex, k.publicKeyHex.toUpperCase(), Buffer.from(k.publicKeyHex, 'hex'), api.toPublicKey(k.publicKeyPem)]) {
    assert.deepEqual(verifyReceipt(r, pub), { ok: true, errors: [] });
  }
  assert.equal(verifyReceipt(r, k.privateKeyPem).ok, true, 'a private key PEM is accepted and reduced to its public half');
});

test('a receipt survives a JSON round trip', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  const back = JSON.parse(JSON.stringify(r, null, 2));
  assert.equal(verifyReceipt(back, keys().publicKeyPem).ok, true);
});

test('buildReceipt rejects invalid core or run with detailed errors', () => {
  assert.throws(() => buildReceipt({ core: sampleCore({ verdict: 'MAYBE' }), run: sampleRun() }, keys().privateKeyPem), (e) => {
    assert.equal(e.name, 'ReceiptError');
    assert.ok(e.errors.some((x) => x.path === '/core/verdict'));
    return true;
  });
  assert.throws(() => buildReceipt({ core: sampleCore(), run: sampleRun({ wall_ms: -1 }) }, keys().privateKeyPem), /invalid receipt input/);
  assert.throws(
    () => buildReceipt({ core: sampleCore({ checks: [{ id: 'gate', ok: false }] }), run: sampleRun() }, keys().privateKeyPem),
    /invalid receipt input/,
    'PASS with a failed check',
  );
});

test('FAIL and REJECTED receipts carry failed checks and an optional reason', () => {
  const core = sampleCore({ verdict: 'FAIL', checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n2', ok: false }], reason: 'model_equiv_n2 counterexample' });
  const r = buildReceipt({ core, run: sampleRun() }, keys().privateKeyPem);
  assert.equal(verifyReceipt(r, keys().publicKeyPem).ok, true);
  const rej = buildReceipt({ core: sampleCore({ verdict: 'REJECTED', checks: [{ id: 'gate', ok: false }], metric: {}, reason: 'banned token: cfg' }), run: sampleRun() }, keys().privateKeyPem);
  assert.equal(verifyReceipt(rej, keys().publicKeyPem).ok, true);
});

test('receipt log chaining', () => {
  const k = keys();
  const r1 = buildReceipt({ core: sampleCore(), run: sampleRun() }, k.privateKeyPem);
  const r2 = buildReceipt({ core: sampleCore({ challenge_id: 'CE-002' }), run: sampleRun({ prev_receipt_hash: r1.receipt_hash }) }, k.privateKeyPem);
  const r3 = buildReceipt({ core: sampleCore({ challenge_id: 'CE-003' }), run: sampleRun({ prev_receipt_hash: r2.receipt_hash }) }, k.privateKeyPem);
  assert.deepEqual(verifyChain([r1, r2, r3], k.publicKeyPem, { genesis: true }), { ok: true, errors: [] });
  const gap = verifyChain([r1, r3], k.publicKeyPem);
  assert.equal(gap.ok, false);
  assert.equal(gap.errors[0].code, 'CHAIN_BROKEN');
  assert.equal(gap.errors[0].index, 1);
  assert.equal(verifyChain([r2, r3], k.publicKeyPem, { genesis: true }).errors[0].code, 'CHAIN_BROKEN');
  assert.equal(verifyChain([r3, r2], k.publicKeyPem).ok, false);
  assert.equal(verifyChain([], k.publicKeyPem).ok, true);
});

test('keygen returns consistent PEM, hex and key id', () => {
  const kp = api.generateKeyPair();
  assert.match(kp.privateKeyPem, /^-----BEGIN PRIVATE KEY-----/);
  assert.match(kp.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/);
  assert.match(kp.publicKeyHex, /^[0-9a-f]{64}$/);
  assert.equal(api.publicKeyHex(kp.publicKeyPem), kp.publicKeyHex);
  assert.equal(api.keyId(kp.publicKeyHex), kp.keyId);
  assert.equal(kp.keyId, createHash('sha256').update(Buffer.from(kp.publicKeyHex, 'hex')).digest('hex'));
  assert.notEqual(api.generateKeyPair().publicKeyHex, kp.publicKeyHex);
});

test('verifyReceiptHashes ignores the signature and the key', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  assert.equal(verifyReceiptHashes(r).ok, true);
  assert.equal(verifyReceiptHashes({ ...r, sig: '0'.repeat(128) }).ok, true);
  assert.equal(verifyReceipt({ ...r, sig: '0'.repeat(128) }, keys().publicKeyPem).ok, false);
});

test('a signature from a different key does not verify', () => {
  const other = otherKeys();
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, other.privateKeyPem);
  assert.equal(verifyReceipt(r, other.publicKeyPem).ok, true);
  const res = verifyReceipt(r, keys().publicKeyPem);
  assert.deepEqual(res.errors.map((e) => e.code), ['SIG_INVALID']);
});

// Schema file and hand-written validator must agree.

test('schema/receipt-v1.schema.json is in sync with src/schema.js', () => {
  const onDisk = JSON.parse(readFileSync(new URL('../schema/receipt-v1.schema.json', import.meta.url), 'utf8'));
  assert.deepEqual(onDisk, receiptSchema);
});

function mutate(rand, value) {
  const copy = structuredClone(value);
  const paths = [];
  (function walk(v, p) {
    if (v && typeof v === 'object') {
      for (const k of Object.keys(v)) {
        paths.push([...p, k]);
        walk(v[k], [...p, k]);
      }
    }
  })(copy, []);
  const replacements = [null, 0, -1, 1.5, '', 'x', 'PASS', true, [], {}, 'a'.repeat(64), `sha256:${'a'.repeat(64)}`, '0'.repeat(128), 2 ** 60, 'CE-12', '1.0', 'X'.repeat(300)];
  const path = paths[Math.floor(rand() * paths.length)];
  let parent = copy;
  for (const k of path.slice(0, -1)) parent = parent[k];
  const last = path[path.length - 1];
  const action = rand();
  if (action < 0.15) {
    if (Array.isArray(parent)) parent.splice(Number(last), 1);
    else delete parent[last];
  }
  else if (action < 0.25 && !Array.isArray(parent)) parent[`extra${Math.floor(rand() * 3)}`] = 1;
  else parent[last] = replacements[Math.floor(rand() * replacements.length)];
  return copy;
}

test('hand-written validator agrees with the JSON Schema (Ajv) on 3000 mutated receipts', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateSchema = ajv.compile(receiptSchema);
  const base = buildReceipt({ core: sampleCore(), run: sampleRun({ prev_receipt_hash: HEX_A }) }, keys().privateKeyPem);
  assert.equal(validateSchema(base), true);
  const rand = prng(0x5eed);
  let valid = 0;
  for (let i = 0; i < 3000; i++) {
    let doc = mutate(rand, base);
    if (rand() < 0.4) doc = mutate(rand, doc);
    const ours = api.validateReceiptSchema(doc).valid;
    const theirs = validateSchema(doc);
    assert.equal(ours, theirs, `disagreement on ${JSON.stringify(doc)}`);
    if (theirs) valid++;
  }
  assert.ok(valid > 0 && valid < 3000, `fuzz exercised both outcomes (valid=${valid})`);
});

test('validator rejects non-object roots and arrays', () => {
  for (const v of [null, undefined, 1, 'x', [], true]) assert.equal(api.validateReceipt(v).valid, false);
});

test('validator rejects NaN, Infinity and unsafe integers in metrics', () => {
  for (const bad of [Number.NaN, Infinity, 2 ** 53, -1, 1.5]) {
    assert.equal(api.validateCore(sampleCore({ metric: { m: bad } })).valid, false, String(bad));
  }
  assert.equal(api.validateCore(sampleCore({ metric: { m: 2 ** 53 - 1 } })).valid, true);
});

test('prev_receipt_hash may be null or a sha256 hex string only', () => {
  assert.equal(api.validateRun(sampleRun({ prev_receipt_hash: null })).valid, true);
  assert.equal(api.validateRun(sampleRun({ prev_receipt_hash: HEX_A })).valid, true);
  assert.equal(api.validateRun(sampleRun({ prev_receipt_hash: 'A'.repeat(64) })).valid, false);
  assert.equal(api.validateRun(sampleRun({ prev_receipt_hash: undefined })).valid, false);
});

test('computeReceiptHash only depends on core, core_hash and run', () => {
  const r = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  assert.equal(computeReceiptHash({ ...r, sig: 'whatever', receipt_hash: 'whatever', schema: 'x' }), r.receipt_hash);
});
