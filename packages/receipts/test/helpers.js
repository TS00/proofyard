import { generateKeyPair } from '../src/index.js';

export const HEX_A = 'a'.repeat(64);
export const HEX_B = 'b'.repeat(64);
export const HEX_C = 'c'.repeat(64);

export function sampleCore(overrides = {}) {
  return {
    challenge_id: 'CE-001',
    challenge_version: '1.0.0',
    harness_sha256: HEX_A,
    image_digest: `sha256:${HEX_B}`,
    submission_sha256: HEX_C,
    toolchain: { kani: '0.68.0', rustc: '1.88.0' },
    checks: [
      { id: 'gate', ok: true },
      { id: 'model_equiv_n4', ok: true },
      { id: 'drop_exactly_once', ok: true },
    ],
    verdict: 'PASS',
    metric: { unsafe_blocks: 3 },
    arch: 'aarch64',
    ...overrides,
  };
}

export function sampleRun(overrides = {}) {
  return {
    runner_id: 'spark-1507/ce',
    started_at: '2026-12-20T03:14:15.926Z',
    wall_ms: 24817,
    log_sha256: HEX_A,
    prev_receipt_hash: null,
    ...overrides,
  };
}

let cached;
export function keys() {
  cached ??= generateKeyPair();
  return cached;
}

export function otherKeys() {
  return generateKeyPair();
}

/** Deterministic xorshift32 PRNG for reproducible fuzzing. */
export function prng(seed) {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s / 0x100000000;
  };
}

/** Flips the lowest bit of one hex digit. */
export function flipHexDigit(hex, index = 0) {
  const digit = parseInt(hex[index], 16) ^ 1;
  return hex.slice(0, index) + digit.toString(16) + hex.slice(index + 1);
}
