// One job from claim to receipt core: check the claim against local pins, fetch and verify every
// file blob, recompute submission_sha256, unpack into a fresh job dir, run phase 1 (`verify`), then
// phase 2 (`native`) in a fresh container when the challenge has one and phase 1 passed.

import { chmod, mkdtemp, mkdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { checkFileList, assembleSubmission, writeSubmission, SubmissionError } from './submission.js';
import { buildPodmanArgs, harnessCommand, newContainerName, newNonce, LogCapture } from './sandbox.js';
import { classifyRun, readResultFile, parseResult, parseNativeResult, mergeOutcome, buildCore, VerdictError, RESULT_FILE, NATIVE_RESULT_FILE } from './verdict.js';
import { harnessSha256 } from './harness-hash.js';
import { ProtocolError, SERVER_MAX_LOG_BYTES } from './protocol.js';

/** Turns captured bytes into the UTF-8 log string sent to /complete: no NULs, at most the server cap. */
export function finalizeLog(buf, maxBytes = SERVER_MAX_LOG_BYTES) {
  let b = Buffer.from(buf);
  for (;;) {
    const s = b.toString('utf8').replaceAll('\u0000', '');
    const len = Buffer.byteLength(s, 'utf8');
    if (len <= maxBytes) return s;
    b = b.subarray(0, Math.max(0, b.length - (len - maxBytes) - 4));
  }
}

const err = (code, message, retryable) => ({ kind: 'error', code, message: String(message).slice(0, 500), retryable });

async function removeJobDir(driver, dir) {
  const ok = await driver.unshareRemove(dir).catch(() => false);
  if (!ok) await rm(dir, { recursive: true, force: true }).catch(() => {});
}

/**
 * Runs phase 1 (`verify`) and, when the challenge has a native step and phase 1 passed, phase 2 in a fresh
 * container, against the submission already written to `subDir`. Returns {kind: 'merged', merged},
 * {kind: 'aborted'} on shutdown, or {kind: 'error', ...} for infrastructure failures that yield no receipt.
 */
export async function runPhases({ challenge, subDir, jobDir, driver, capture, signal, elapsedMs, cpusetCpus }) {
  const runPhase = async (phase, timeoutS, nonce) => {
    const outDir = join(jobDir, `out-${phase}`);
    await mkdir(outDir);
    await driver.prepareOutDir(outDir);
    const name = newContainerName(`${challenge.id}-${phase}`);
    const argv = buildPodmanArgs({
      image: challenge.image,
      digest: challenge.digest,
      timeoutS,
      harnessDir: challenge.harness_dir,
      subDir,
      outDir,
      command: harnessCommand(phase),
      name,
      nonce,
      cpusetCpus,
    });
    const run = await driver.run(argv, { name, timeoutS, signal });
    capture.push(`== ${phase} exit=${run.exitCode ?? 'none'}${run.signal ? ` signal=${run.signal}` : ''} ==\n`);
    capture.push(run.log);
    const cls = classifyRun(run, { label: phase, timeoutS });
    if (cls.kind !== 'ran') return cls;
    const file = phase === 'verify' ? RESULT_FILE : NATIVE_RESULT_FILE;
    await driver.reclaimResult(outDir, file);
    try {
      const doc = await readResultFile(outDir, file);
      return { kind: 'ok', result: phase === 'verify' ? parseResult(doc) : parseNativeResult(doc, nonce) };
    } catch (e) {
      if (!(e instanceof VerdictError)) throw e;
      return { kind: 'runner', reason: `${phase}: ${e.message}` };
    }
  };

  let phase1;
  try {
    phase1 = await runPhase('verify', challenge.timeout_s);
  } catch (e) {
    return err('SANDBOX_FAILED', e.message, true);
  }
  if (phase1.kind === 'aborted') return { kind: 'aborted' };
  if (phase1.kind === 'infra') return err('SANDBOX_FAILED', phase1.reason, true);

  let native;
  const passed = phase1.kind === 'ok' && phase1.result.verdict === 'PASS' && phase1.result.checks.every((c) => c.ok);
  if (challenge.has_native_step && passed) {
    const remainingS = Math.floor(challenge.timeout_s - elapsedMs() / 1000);
    if (remainingS < 1) {
      native = { kind: 'budget', reason: `native: no time left in the ${challenge.timeout_s} s budget` };
    } else {
      try {
        native = await runPhase('native', remainingS, newNonce());
      } catch (e) {
        return err('SANDBOX_FAILED', e.message, true);
      }
      if (native.kind === 'aborted') return { kind: 'aborted' };
      if (native.kind === 'infra') return err('SANDBOX_FAILED', native.reason, true);
    }
  }
  return { kind: 'merged', merged: mergeOutcome({ phase1, native, fallbackToolchain: challenge.fallback_toolchain }) };
}

/**
 * Runs one job. Returns one of:
 *   {kind: 'result', core, log, started_at, wall_ms}   sign and deliver a receipt
 *   {kind: 'error', code, message, retryable}          no receipt; the server requeues or marks ERROR
 *   {kind: 'aborted'}                                  shutdown; the lease expires and the job requeues
 * @param {object} o
 * @param {object} o.job         validated claim job (protocol.parseJob)
 * @param {Map} o.challenges     local challenge pins (config.loadChallenges)
 * @param {Function} o.fetchFile async (sha256, {maxBytes, signal}) => Buffer, sha256 already verified
 * @param {object} o.driver      PodmanDriver-compatible
 * @param {string} o.jobsDir     absolute dir for per-job dirs
 */
export async function executeJob({ job, challenges, fetchFile, driver, jobsDir, signal, arch, cpusetCpus, now = () => Date.now() }) {
  const startedMs = now();
  const started_at = new Date(startedMs).toISOString();
  const elapsedMs = () => Math.max(0, Math.round(now() - startedMs));
  const challenge = challenges.get(job.challenge.id);
  if (!challenge) return err('UNSUPPORTED_CHALLENGE', `challenge ${job.challenge.id} is not configured on this runner`, false);
  if (challenge.pending) return err('CHALLENGE_PENDING', `challenge ${challenge.id} is not runnable: ${challenge.pending_reason}`, false);
  if (challenge.version !== job.challenge.version) return err('VERSION_MISMATCH', `runner pins ${challenge.id} ${challenge.version}, job wants ${job.challenge.version}`, false);
  if (job.challenge.image_digest && job.challenge.image_digest !== challenge.digest) return err('PIN_MISMATCH', 'server image_digest differs from the runner pin', false);

  let harness;
  try {
    harness = await harnessSha256(challenge.harness_dir);
  } catch (e) {
    return err('HARNESS_UNREADABLE', e.message, false);
  }
  if (harness !== challenge.harness_sha256) return err('HARNESS_CHANGED', 'harness tree changed on disk since the runner started', false);
  if (job.challenge.harness_sha256 && job.challenge.harness_sha256 !== harness) return err('PIN_MISMATCH', 'server harness_sha256 differs from the runner harness', false);

  try {
    checkFileList(job.files, challenge.allowlist);
  } catch (e) {
    if (e instanceof SubmissionError) return err(e.code, e.message, false);
    throw e;
  }
  const contents = new Map();
  for (const f of job.files) {
    try {
      contents.set(f.path, await fetchFile(f.sha256, { maxBytes: f.size, signal }));
    } catch (e) {
      if (signal?.aborted) return { kind: 'aborted' };
      return err(e.code ?? 'BLOB_FETCH_FAILED', e.message, !(e instanceof ProtocolError));
    }
  }
  let files;
  try {
    files = assembleSubmission(job.files, contents, { allowlist: challenge.allowlist, submissionSha256: job.submission_sha256 });
  } catch (e) {
    if (e instanceof SubmissionError) return err(e.code, e.message, false);
    throw e;
  }

  await mkdir(jobsDir, { recursive: true, mode: 0o700 });
  const jobDir = await mkdtemp(join(jobsDir, `${job.job_id}-`));
  const capture = new LogCapture({ headBytes: 72 * 1024, tailBytes: 24 * 1024 });
  try {
    const subDir = join(jobDir, 'sub');
    await mkdir(subDir);
    await chmod(subDir, 0o755);
    await writeSubmission(subDir, files);

    const outcome = await runPhases({ challenge, subDir, jobDir, driver, capture, signal, elapsedMs, cpusetCpus });
    if (outcome.kind !== 'merged') return outcome;
    const core = buildCore({ challenge, harnessSha256: harness, submissionSha256: job.submission_sha256, merged: outcome.merged, arch });
    return { kind: 'result', core, log: finalizeLog(capture.toBuffer()), started_at, wall_ms: elapsedMs() };
  } finally {
    await removeJobDir(driver, jobDir);
  }
}
