import { canonicalBytes } from './jcs.js';

/** Bytes hashed to produce core_hash: UTF-8 of JCS(core). */
export function corePreimage(core) {
  return canonicalBytes(core);
}

/** Bytes hashed to produce receipt_hash: UTF-8 of JCS({core, core_hash, run}). */
export function receiptPreimage(receipt) {
  return canonicalBytes({ core: receipt.core, core_hash: receipt.core_hash, run: receipt.run });
}
