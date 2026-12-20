// Verdict extraction and receipt-core assembly. Free-form logs are never parsed: the verdict comes
// only from harness-written JSON plus the container exit status.
//
// Phase 1 (`/harness/run verify`) writes /out/result.json:
//   {"verdict": "PASS"|"FAIL"|"REJECTED", "reason"?: str, "toolchain": {slug: str}, "checks": [{"id", "ok"}], "metric"?: {slug: int}}
// Phase 2 (`/harness/run native`, only when has_native_step and phase 1 passed) runs in a fresh
// container with -e PROOFYARD_NONCE=<hex> and writes /out/native-result.json:
//   {"ok": bool, "checks": [{"id", "ok"}], "nonce": "<the PROOFYARD_NONCE value>"}
// Phase 2 executes submission code natively, so it is untrusted: only its checks are used, and only
// when its nonce matches. Phase 1 never executes submission code and is the only source of verdict,
// toolchain, metric and reason.

import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join } from 'node:path';

export const MAX_RESULT_BYTES = 64 * 1024;
export const RESERVED_CHECKS = Object.freeze(['budget', 'runner']);
export const RESULT_FILE = 'result.json';
export const NATIVE_RESULT_FILE = 'native-result.json';
const SLUG_RE = /^[a-z0-9_.-]{1,64}$/;
const VERDICTS = ['PASS', 'FAIL', 'REJECTED'];

export class VerdictError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VerdictError';
  }
}

/**
 * Reads <outDir>/<name> without following symlinks: the container controls /out, so the file could
 * be a symlink to a host path such as the signing key. Must be a regular file under the cap.
 */
export async function readResultFile(outDir, name, { maxBytes = MAX_RESULT_BYTES } = {}) {
  let fh;
  try {
    fh = await open(join(outDir, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    if (e.code === 'ELOOP') throw new VerdictError(`${name} is a symlink`);
    if (e.code === 'ENOENT') throw new VerdictError(`${name} missing`);
    throw new VerdictError(`${name} unreadable: ${e.code ?? e.message}`);
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new VerdictError(`${name} is not a regular file`);
    if (st.size > maxBytes) throw new VerdictError(`${name} is ${st.size} bytes, cap ${maxBytes}`);
    const buf = Buffer.alloc(maxBytes + 1);
    const { bytesRead } = await fh.read(buf, 0, maxBytes + 1, 0);
    if (bytesRead > maxBytes) throw new VerdictError(`${name} grew past the cap`);
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(0, bytesRead));
    } catch {
      throw new VerdictError(`${name} is not UTF-8`);
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new VerdictError(`${name} is not JSON`);
    }
  } finally {
    await fh.close();
  }
}

export function cleanReason(s) {
  // eslint-disable-next-line no-control-regex
  const t = String(s).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 256);
  return t.length ? t : undefined;
}

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function parseChecks(list, { max, label }) {
  if (!Array.isArray(list) || list.length === 0 || list.length > max) throw new VerdictError(`${label} checks must be an array of 1 to ${max} items`);
  const seen = new Set();
  return list.map((c) => {
    if (!isObject(c)) throw new VerdictError(`${label} check must be an object`);
    if (typeof c.id !== 'string' || !SLUG_RE.test(c.id)) throw new VerdictError(`${label} check id must match ${SLUG_RE}`);
    if (typeof c.ok !== 'boolean') throw new VerdictError(`${label} check ${c.id} ok must be a boolean`);
    if (RESERVED_CHECKS.includes(c.id)) throw new VerdictError(`check id ${c.id} is reserved for the runner`);
    if (seen.has(c.id)) throw new VerdictError(`duplicate check id ${c.id}`);
    seen.add(c.id);
    return { id: c.id, ok: c.ok };
  });
}

function parseStringMap(v, label, { min, max }) {
  if (!isObject(v)) throw new VerdictError(`${label} must be an object`);
  const entries = Object.entries(v);
  if (entries.length < min || entries.length > max) throw new VerdictError(`${label} must have ${min} to ${max} entries`);
  for (const [k, s] of entries) {
    if (!SLUG_RE.test(k)) throw new VerdictError(`${label} key ${k} must match ${SLUG_RE}`);
    if (typeof s !== 'string' || s.length < 1 || s.length > 64) throw new VerdictError(`${label}.${k} must be a string of 1 to 64 characters`);
  }
  return Object.fromEntries(entries);
}

/** Validates phase 1 result.json. Unknown top-level keys are ignored; they never reach the receipt. */
export function parseResult(doc) {
  if (!isObject(doc)) throw new VerdictError('result must be an object');
  if (!VERDICTS.includes(doc.verdict)) throw new VerdictError('verdict must be PASS, FAIL or REJECTED');
  const checks = parseChecks(doc.checks, { max: 40, label: 'result' });
  const toolchain = parseStringMap(doc.toolchain, 'toolchain', { min: 1, max: 16 });
  const metric = {};
  if (doc.metric !== undefined) {
    if (!isObject(doc.metric) || Object.keys(doc.metric).length > 16) throw new VerdictError('metric must be an object of at most 16 entries');
    for (const [k, v] of Object.entries(doc.metric)) {
      if (!SLUG_RE.test(k)) throw new VerdictError(`metric key ${k} must match ${SLUG_RE}`);
      if (!Number.isSafeInteger(v) || v < 0) throw new VerdictError(`metric ${k} must be an integer from 0 to 2^53-1`);
      metric[k] = v;
    }
  }
  if (doc.reason !== undefined && typeof doc.reason !== 'string') throw new VerdictError('reason must be a string');
  return { verdict: doc.verdict, checks, toolchain, metric, reason: doc.reason === undefined ? undefined : cleanReason(doc.reason) };
}

/** Validates phase 2 native-result.json; the nonce must be the one this runner generated for this container. */
export function parseNativeResult(doc, expectedNonce) {
  if (!isObject(doc)) throw new VerdictError('native result must be an object');
  if (typeof doc.nonce !== 'string' || doc.nonce !== expectedNonce) throw new VerdictError('native result nonce does not match');
  if (typeof doc.ok !== 'boolean') throw new VerdictError('native result ok must be a boolean');
  const checks = parseChecks(doc.checks, { max: 20, label: 'native' });
  if (doc.ok !== checks.every((c) => c.ok)) throw new VerdictError('native result ok disagrees with its checks');
  return { ok: doc.ok, checks };
}

/**
 * Classifies one container run: {kind: 'ran'} when the harness exited normally (0 or 1), else
 * 'budget' (wall cap, OOM kill), 'runner' (harness crash), 'infra' (podman or image broken; no receipt)
 * or 'aborted' (runner shutdown; no receipt). Exit codes measured on spark-1507 with podman 4.9:
 * --timeout gives 255, an OOM kill 137, pids exhaustion inside the harness 254.
 */
export function classifyRun(run, { label, timeoutS }) {
  if (run.aborted) return { kind: 'aborted' };
  if (run.spawnError) return { kind: 'infra', reason: `podman could not start: ${run.spawnError}` };
  const atCap = run.exitCode === 255 && run.wallMs >= timeoutS * 1000 - 1000;
  if (run.timedOut || atCap) return { kind: 'budget', reason: `${label}: exceeded the ${timeoutS} s wall cap` };
  if ([125, 126, 127].includes(run.exitCode)) return { kind: 'infra', reason: `${label}: podman or harness invocation failed (exit ${run.exitCode})` };
  if (run.exitCode === 137 || run.signal === 'SIGKILL') return { kind: 'budget', reason: `${label}: killed by the memory cap` };
  if (run.exitCode !== 0 && run.exitCode !== 1) return { kind: 'runner', reason: `${label}: harness exited with status ${run.exitCode}` };
  return { kind: 'ran' };
}

/** A failed outcome with the runner's own check appended. */
function runnerFailure(checks, id, reason) {
  return { verdict: 'FAIL', checks: [...checks, { id, ok: false }], reason };
}

/**
 * Merges phase outcomes into {verdict, checks, metric, reason, toolchain}.
 * phase1: {kind: 'ok', result} | {kind: 'budget'|'runner', reason}
 * native: undefined (not run) | {kind: 'ok', result} | {kind: 'budget'|'runner', reason}
 * PASS requires every check ok, which @proofyard/receipts also enforces.
 */
export function mergeOutcome({ phase1, native, fallbackToolchain }) {
  if (phase1.kind !== 'ok') {
    return { ...runnerFailure([], phase1.kind, phase1.reason), metric: {}, toolchain: { ...fallbackToolchain } };
  }
  const r = phase1.result;
  const base = { metric: r.metric, toolchain: r.toolchain };
  if (r.verdict === 'REJECTED') return { ...base, verdict: 'REJECTED', checks: r.checks, reason: r.reason ?? 'rejected by the gate' };
  const allOk = r.checks.every((c) => c.ok);
  if (r.verdict === 'PASS' && !allOk) return { ...base, ...runnerFailure(r.checks, 'runner', 'harness reported PASS with a failing check') };
  if (r.verdict === 'FAIL') {
    if (allOk) return { ...base, ...runnerFailure(r.checks, 'runner', r.reason ?? 'harness reported FAIL with every check ok') };
    return { ...base, verdict: 'FAIL', checks: r.checks, reason: r.reason };
  }
  if (!native) return { ...base, verdict: 'PASS', checks: r.checks, reason: r.reason };
  if (native.kind !== 'ok') return { ...base, ...runnerFailure(r.checks, native.kind, native.reason) };
  const clash = native.result.checks.find((c) => r.checks.some((x) => x.id === c.id));
  if (clash) return { ...base, ...runnerFailure(r.checks, 'runner', `native check ${clash.id} duplicates a phase 1 check`) };
  const checks = [...r.checks, ...native.result.checks];
  if (!native.result.ok) return { ...base, verdict: 'FAIL', checks, reason: `native execution checks failed: ${native.result.checks.filter((c) => !c.ok).map((c) => c.id).join(', ')}` };
  return { ...base, verdict: 'PASS', checks, reason: r.reason };
}

export function archName(nodeArch = process.arch) {
  if (nodeArch === 'arm64') return 'aarch64';
  if (nodeArch === 'x64') return 'x86_64';
  throw new Error(`unsupported arch ${nodeArch}`);
}

/** The deterministic receipt core: a function of the submission, the pinned challenge and the harness output only. */
export function buildCore({ challenge, harnessSha256, submissionSha256, merged, arch = archName() }) {
  const core = {
    challenge_id: challenge.id,
    challenge_version: challenge.version,
    harness_sha256: harnessSha256,
    image_digest: challenge.digest,
    submission_sha256: submissionSha256,
    toolchain: merged.toolchain,
    checks: merged.checks,
    verdict: merged.verdict,
    metric: merged.metric,
    arch,
  };
  const reason = merged.reason ? cleanReason(merged.reason) : undefined;
  if (reason) core.reason = reason;
  return core;
}
