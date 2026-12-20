import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as web from '../src/web.js';
import { buildReceipt, verifyReceipt, sha256Hex, computeCoreHash, computeReceiptHash, canonicalize } from '../src/index.js';
import { sampleCore, sampleRun, keys, otherKeys, flipHexDigit, prng } from './helpers.js';

const receipt = () => buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
const codes = (res) => res.errors.map((e) => e.code);

test('web.js has no node: imports, so it can be bundled for the browser', () => {
  for (const f of ['web.js', 'jcs.js', 'validate.js', 'schema.js', 'preimage.js', 'keyformats.js', 'hex.js']) {
    const src = readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /from\s+['"]node:/, f);
    assert.doesNotMatch(src, /\brequire\(/, f);
    assert.doesNotMatch(src, /\bBuffer\b/, f);
  }
});

test('WebCrypto hashing equals node:crypto hashing', async () => {
  const r = receipt();
  assert.equal(await web.sha256HexWeb('abc'), sha256Hex('abc'));
  assert.equal(await web.sha256HexWeb(new Uint8Array([0, 1, 2, 255])), sha256Hex(Buffer.from([0, 1, 2, 255])));
  assert.equal(await web.computeCoreHashWeb(r.core), computeCoreHash(r.core));
  assert.equal(await web.computeReceiptHashWeb(r), computeReceiptHash(r));
});

test('verifyReceiptWeb accepts a valid receipt with every public key encoding', async () => {
  const r = receipt();
  const k = keys();
  const cryptoKey = await web.importPublicKeyWeb(k.publicKeyPem);
  for (const pub of [k.publicKeyPem, k.publicKeyHex, Uint8Array.from(Buffer.from(k.publicKeyHex, 'hex')), cryptoKey]) {
    assert.deepEqual(await web.verifyReceiptWeb(r, pub), { ok: true, errors: [] });
  }
});

test('verifyReceiptWeb and verifyReceipt return identical results on tampered receipts', async () => {
  const rand = prng(7);
  const base = receipt();
  const pub = keys().publicKeyPem;
  const tampers = [
    (r) => (r.core.verdict = 'FAIL'),
    (r) => (r.run.wall_ms += 1),
    (r) => (r.core_hash = flipHexDigit(r.core_hash, 5)),
    (r) => (r.receipt_hash = flipHexDigit(r.receipt_hash, 9)),
    (r) => (r.sig = flipHexDigit(r.sig, 100)),
    (r) => delete r.core,
    (r) => (r.extra = 1),
    (r) => (r.sig = r.sig.toUpperCase()),
    (r) => (r.core.checks[0].ok = false),
    (r) => (r.core.metric.unsafe_blocks = 0.5),
    () => {},
  ];
  for (let i = 0; i < 60; i++) {
    const r = structuredClone(base);
    tampers[Math.floor(rand() * tampers.length)](r);
    assert.deepEqual(await web.verifyReceiptWeb(r, pub), verifyReceipt(r, pub));
  }
});

test('verifyReceiptWeb rejects a wrong key and malformed keys without throwing', async () => {
  const r = receipt();
  assert.deepEqual(codes(await web.verifyReceiptWeb(r, otherKeys().publicKeyPem)), ['SIG_INVALID']);
  for (const bad of [undefined, null, '', 'nope', Buffer.alloc(5)]) {
    assert.deepEqual(codes(await web.verifyReceiptWeb(r, bad)), ['BAD_PUBKEY']);
  }
});

test('verifyReceiptWeb rejects non-object receipts without throwing', async () => {
  for (const bad of [null, undefined, 'x', [], 5]) {
    assert.deepEqual(codes(await web.verifyReceiptWeb(bad, keys().publicKeyPem)), ['SCHEMA']);
  }
});

test('web entry re-exports canonicalize and validation for the receipt explorer', () => {
  assert.equal(web.canonicalize({ b: 1, a: 2 }), canonicalize({ a: 2, b: 1 }));
  assert.equal(web.validateReceipt(receipt()).valid, true);
  assert.equal(web.SCHEMA_ID, 'proofyard.receipt/v1');
});
