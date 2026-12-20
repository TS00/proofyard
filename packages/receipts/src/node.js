// Node implementation: node:crypto hashing, Ed25519 keygen, sign and verify.

import { createHash, createPublicKey, createPrivateKey, generateKeyPairSync, sign, verify, KeyObject } from 'node:crypto';
import { SCHEMA_ID } from './schema.js';
import { validateCore, validateRun, validateReceipt } from './validate.js';
import { corePreimage, receiptPreimage } from './preimage.js';
import { ED25519_SPKI_PREFIX, publicKeyRawBytes } from './keyformats.js';
import { bytesToHex, hexToBytes } from './hex.js';

export class ReceiptError extends Error {
  constructor(message, errors = []) {
    super(message);
    this.name = 'ReceiptError';
    this.errors = errors;
  }
}

/** Lowercase hex SHA-256 of a string (UTF-8) or bytes. */
export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function computeCoreHash(core) {
  return sha256Hex(corePreimage(core));
}

export function computeReceiptHash(receipt) {
  return sha256Hex(receiptPreimage(receipt));
}

/** Builds a public KeyObject from a KeyObject, SPKI PEM, 64-char hex, 32 raw bytes, or SPKI DER. */
export function toPublicKey(input) {
  if (input instanceof KeyObject) {
    if (input.type === 'private') return createPublicKey(input);
    return input;
  }
  if (typeof input === 'string' && input.includes('-----BEGIN PRIVATE KEY-----')) {
    return createPublicKey(createPrivateKey(input));
  }
  const raw = publicKeyRawBytes(typeof input === 'string' ? input : new Uint8Array(input));
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

/** Builds a private KeyObject from a KeyObject or a PKCS#8 PEM string. */
export function toPrivateKey(input) {
  if (input instanceof KeyObject) return input;
  return createPrivateKey(input);
}

/** Raw 32-byte public key as lowercase hex. */
export function publicKeyHex(publicKey) {
  const der = toPublicKey(publicKey).export({ format: 'der', type: 'spki' });
  return bytesToHex(der.subarray(ED25519_SPKI_PREFIX.length));
}

/** sha256 of the raw public key bytes, lowercase hex. A stable short identifier for a signing key. */
export function keyId(publicKey) {
  return sha256Hex(hexToBytes(publicKeyHex(publicKey)));
}

/**
 * Generates an Ed25519 key pair.
 * Returns PEM strings (PKCS#8 private, SPKI public), the raw public key in hex, and its keyId.
 */
export function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }),
    publicKeyHex: publicKeyHex(publicKey),
    keyId: keyId(publicKey),
  };
}

/** Ed25519 signature (128 hex chars) over the 32 raw bytes of `receiptHashHex`. */
export function signReceiptHash(receiptHashHex, privateKey) {
  if (!/^[0-9a-f]{64}$/.test(receiptHashHex)) throw new ReceiptError('receipt hash must be 64 lowercase hex characters');
  return sign(null, hexToBytes(receiptHashHex), toPrivateKey(privateKey)).toString('hex');
}

/**
 * Builds a complete signed proofyard.receipt/v1 from `{core, run}`.
 * Throws ReceiptError (with `.errors`) when core or run do not satisfy the schema.
 */
export function buildReceipt({ core, run }, privateKey) {
  const coreCheck = validateCore(core);
  const runCheck = validateRun(run);
  const errors = [...coreCheck.errors, ...runCheck.errors];
  if (errors.length) throw new ReceiptError('invalid receipt input', errors);
  const core_hash = computeCoreHash(core);
  const receipt_hash = computeReceiptHash({ core, core_hash, run });
  const receipt = {
    schema: SCHEMA_ID,
    core,
    core_hash,
    run,
    receipt_hash,
    sig: signReceiptHash(receipt_hash, privateKey),
  };
  const final = validateReceipt(receipt);
  if (!final.valid) throw new ReceiptError('invalid receipt input', final.errors);
  return receipt;
}

function checkHashes(receipt) {
  const errors = [];
  let coreHash;
  let receiptHash;
  try {
    coreHash = computeCoreHash(receipt.core);
    receiptHash = computeReceiptHash(receipt);
  } catch (e) {
    return { errors: [{ code: 'CANONICALIZATION', message: e.message }] };
  }
  if (coreHash !== receipt.core_hash) {
    errors.push({ code: 'CORE_HASH_MISMATCH', message: 'core_hash does not match sha256(JCS(core))' });
  }
  if (receiptHash !== receipt.receipt_hash) {
    errors.push({ code: 'RECEIPT_HASH_MISMATCH', message: 'receipt_hash does not match sha256(JCS({core, core_hash, run}))' });
  }
  return { errors };
}

/**
 * Checks schema and both hashes, without a key. Signature is NOT checked.
 * Returns {ok, errors: [{code, message, path?}]}.
 */
export function verifyReceiptHashes(receipt) {
  const schema = validateReceipt(receipt);
  if (!schema.valid) {
    return { ok: false, errors: schema.errors.map((e) => ({ code: 'SCHEMA', message: e.message, path: e.path })) };
  }
  const { errors } = checkHashes(receipt);
  return { ok: errors.length === 0, errors };
}

/**
 * Full verification: schema, core_hash, receipt_hash, and the Ed25519 signature under `publicKey`.
 * Never throws on bad input. Returns {ok, errors: [{code, message, path?}]}.
 * Error codes: SCHEMA, CANONICALIZATION, CORE_HASH_MISMATCH, RECEIPT_HASH_MISMATCH, BAD_PUBKEY, SIG_INVALID.
 */
export function verifyReceipt(receipt, publicKey) {
  let key;
  try {
    key = toPublicKey(publicKey);
  } catch (e) {
    return { ok: false, errors: [{ code: 'BAD_PUBKEY', message: e.message }] };
  }
  const base = verifyReceiptHashes(receipt);
  const errors = [...base.errors];
  if (!errors.some((e) => e.code === 'SCHEMA' || e.code === 'CANONICALIZATION')) {
    // The signature covers the claimed receipt_hash, so check it even when a hash mismatch was already found.
    let sigOk = false;
    try {
      sigOk = verify(null, hexToBytes(receipt.receipt_hash), key, hexToBytes(receipt.sig));
    } catch {
      sigOk = false;
    }
    if (!sigOk) errors.push({ code: 'SIG_INVALID', message: 'Ed25519 signature does not verify over receipt_hash' });
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Verifies a receipt log in order. Every receipt must verify, and each `run.prev_receipt_hash`
 * must equal the previous receipt's `receipt_hash`. With `{genesis: true}` the first receipt must
 * have a null prev_receipt_hash. Returns {ok, errors: [{index, code, message}]}.
 */
export function verifyChain(receipts, publicKey, { genesis = false } = {}) {
  const errors = [];
  receipts.forEach((r, index) => {
    const res = verifyReceipt(r, publicKey);
    for (const e of res.errors) errors.push({ index, ...e });
    if (!res.ok || !r?.run) return;
    if (index === 0) {
      if (genesis && r.run.prev_receipt_hash !== null) {
        errors.push({ index, code: 'CHAIN_BROKEN', message: 'first receipt must have prev_receipt_hash null' });
      }
    } else if (r.run.prev_receipt_hash !== receipts[index - 1]?.receipt_hash) {
      errors.push({ index, code: 'CHAIN_BROKEN', message: 'prev_receipt_hash does not match the previous receipt_hash' });
    }
  });
  return { ok: errors.length === 0, errors };
}
