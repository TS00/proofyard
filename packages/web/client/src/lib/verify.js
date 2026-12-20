import { verifyReceiptWeb, computeCoreHashWeb, computeReceiptHashWeb, sha256HexWeb, canonicalize } from '@proofyard/receipts/web';

const has = (errors, ...codes) => errors.some((e) => codes.includes(e.code));

/**
 * Verifies a receipt in the browser with WebCrypto Ed25519 and reports each step.
 * `publicKey` is the text of keys/runner-ed25519.pub (PEM or 64-char hex).
 */
export async function verifyInBrowser(receipt, publicKey) {
  const result = await verifyReceiptWeb(receipt, publicKey.trim());
  const schemaBad = has(result.errors, 'SCHEMA', 'CANONICALIZATION');
  let computedCore = null;
  let computedReceipt = null;
  if (!schemaBad) {
    try {
      computedCore = await computeCoreHashWeb(receipt.core);
      computedReceipt = await computeReceiptHashWeb(receipt);
    } catch {
      /* reported through result.errors */
    }
  }
  const step = (id, label, bad) => ({ id, label, state: schemaBad && id !== 'schema' ? 'skipped' : bad ? 'fail' : 'ok' });
  return {
    ok: result.ok,
    errors: result.errors,
    computedCore,
    computedReceipt,
    steps: [
      step('schema', 'Schema and canonicalization', schemaBad),
      step('core', 'core_hash = sha256(JCS(core))', has(result.errors, 'CORE_HASH_MISMATCH')),
      step('receipt', 'receipt_hash = sha256(JCS({core, core_hash, run}))', has(result.errors, 'RECEIPT_HASH_MISMATCH')),
      step('sig', 'Ed25519 signature over receipt_hash', has(result.errors, 'SIG_INVALID', 'BAD_PUBKEY')),
    ],
  };
}

export function canonicalCore(receipt) {
  try {
    return canonicalize(receipt.core);
  } catch {
    return null;
  }
}

/** Returns a copy with one hex digit of the submission hash flipped. Used for the tamper demo. */
export function tamperedCopy(receipt) {
  const copy = structuredClone(receipt);
  const s = copy.core.submission_sha256;
  copy.core.submission_sha256 = `${s[0] === '0' ? '1' : '0'}${s.slice(1)}`;
  return copy;
}

export async function logHashStatus(receipt, log) {
  const expected = receipt?.run?.log_sha256;
  if (typeof log !== 'string' || !expected) return 'n/a';
  // The API serves log_tail, which can be shorter than the logged text, so a miss is not tampering.
  return (await sha256HexWeb(log)) === expected ? 'match' : 'tail only';
}

export async function publicKeyFingerprint(pem) {
  if (typeof pem !== 'string' || !pem.trim()) return '';
  const body = pem
    .replace(/-----BEGIN [A-Z ]+-----/g, '')
    .replace(/-----END [A-Z ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!body) return '';
  return sha256HexWeb(body);
}
