// Browser-safe receipt verification built only on WebCrypto (crypto.subtle) and pure modules.
// No node: imports, so it bundles for the client and also runs on Node 22 for testing.
// Ed25519 in WebCrypto needs Chrome 137+, Firefox 129+, Safari 17+, or Node 22.

import { validateReceipt } from './validate.js';
import { corePreimage, receiptPreimage } from './preimage.js';
import { publicKeyRawBytes } from './keyformats.js';
import { bytesToHex, hexToBytes } from './hex.js';

export { canonicalize, canonicalBytes } from './jcs.js';
export { validateReceipt, validateReceiptSchema } from './validate.js';
export { receiptSchema, SCHEMA_ID } from './schema.js';

/** Lowercase hex SHA-256 of a string (UTF-8) or bytes. */
export async function sha256HexWeb(data) {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

export async function computeCoreHashWeb(core) {
  return sha256HexWeb(corePreimage(core));
}

export async function computeReceiptHashWeb(receipt) {
  return sha256HexWeb(receiptPreimage(receipt));
}

/** Imports an Ed25519 public key (SPKI PEM, 64-char hex, 32 raw bytes, or SPKI DER) as a CryptoKey. */
export async function importPublicKeyWeb(input) {
  return crypto.subtle.importKey('raw', publicKeyRawBytes(input), { name: 'Ed25519' }, true, ['verify']);
}

/**
 * Same checks and error codes as verifyReceipt in the Node entry point, using WebCrypto.
 * `publicKey` may be a CryptoKey or any format importPublicKeyWeb accepts.
 * Never throws on bad input. Resolves to {ok, errors: [{code, message, path?}]}.
 */
export async function verifyReceiptWeb(receipt, publicKey) {
  let key;
  try {
    key = typeof publicKey === 'object' && publicKey !== null && 'algorithm' in publicKey ? publicKey : await importPublicKeyWeb(publicKey);
  } catch (e) {
    return { ok: false, errors: [{ code: 'BAD_PUBKEY', message: e.message }] };
  }
  const schema = validateReceipt(receipt);
  if (!schema.valid) {
    return { ok: false, errors: schema.errors.map((e) => ({ code: 'SCHEMA', message: e.message, path: e.path })) };
  }
  const errors = [];
  try {
    if ((await computeCoreHashWeb(receipt.core)) !== receipt.core_hash) {
      errors.push({ code: 'CORE_HASH_MISMATCH', message: 'core_hash does not match sha256(JCS(core))' });
    }
    if ((await computeReceiptHashWeb(receipt)) !== receipt.receipt_hash) {
      errors.push({ code: 'RECEIPT_HASH_MISMATCH', message: 'receipt_hash does not match sha256(JCS({core, core_hash, run}))' });
    }
  } catch (e) {
    return { ok: false, errors: [{ code: 'CANONICALIZATION', message: e.message }] };
  }
  let sigOk = false;
  try {
    sigOk = await crypto.subtle.verify({ name: 'Ed25519' }, key, hexToBytes(receipt.sig), hexToBytes(receipt.receipt_hash));
  } catch {
    sigOk = false;
  }
  if (!sigOk) errors.push({ code: 'SIG_INVALID', message: 'Ed25519 signature does not verify over receipt_hash' });
  return { ok: errors.length === 0, errors };
}
