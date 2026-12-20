// Wire contract with the web server's /internal/v1 endpoints (packages/web/server src/app.js and src/service.js).
//
// POST claim      {runner_id, wait_s}  ->  204, or 200 {job}
//   job = {job_id, attempt, lease_expires_at, submission_sha256, chain_head,
//          challenge: {id, version, image_repo, image_digest, harness_sha256, timeout_s, metric},
//          files: [{path, sha256, size}]}
// GET  blobs/:sha256                   ->  raw bytes of one submitted file, addressed by its own sha256
// POST complete   {runner_id, job_id, receipt, log}            -> 200 {ok, receipt_hash, chain_head} | {ok, duplicate}
//                 {runner_id, job_id, error, retryable}        -> 200 {ok, status}
//   409 not_claimed | chain_mismatch (details.chain_head) | receipt_exists; 422 invalid_receipt | receipt_binding_mismatch | log_hash_mismatch
// POST heartbeat  {runner_id, version, busy, job_id?, selftest_ok, selftest_at, host} -> 200 {ok, server_time, chain_head}
//
// submission_sha256 = sha256(UTF-8(JCS({"files": {path: sha256(UTF-8 content)}}))), which an agent can recompute.

import { canonicalize, sha256Hex } from '@proofyard/receipts';

export const PATHS = Object.freeze({
  claim: '/internal/v1/claim',
  blob: (sha256) => `/internal/v1/blobs/${sha256}`,
  complete: '/internal/v1/complete',
  heartbeat: '/internal/v1/heartbeat',
});

export const JOB_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
export const CHALLENGE_ID_RE = /^CE-[0-9]{3}$/;
export const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

/** The web server caps stored logs at 100,000 bytes. */
export const SERVER_MAX_LOG_BYTES = 100_000;
export const MAX_FILE_BLOB_BYTES = 128 * 1024;
export const MAX_JSON_BYTES = 256 * 1024;
export const MAX_FILES = 16;

export class ProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
  }
}

export function submissionHash(fileDigests) {
  return sha256Hex(Buffer.from(canonicalize({ files: fileDigests }), 'utf8'));
}

const nullableHex = (v) => v === null || v === undefined || SHA256_RE.test(v);
const nullableDigest = (v) => v === null || v === undefined || DIGEST_RE.test(v);

/** Validates a claim response's job. Unknown keys are ignored; known keys must be well-formed. */
export function parseJob(job) {
  const bad = (m) => new ProtocolError('BAD_JOB', m);
  if (!job || typeof job !== 'object' || Array.isArray(job)) throw bad('job must be an object');
  if (typeof job.job_id !== 'string' || !JOB_ID_RE.test(job.job_id)) throw bad('bad job_id');
  if (typeof job.submission_sha256 !== 'string' || !SHA256_RE.test(job.submission_sha256)) throw bad('bad submission_sha256');
  const ch = job.challenge;
  if (!ch || typeof ch !== 'object') throw bad('challenge must be an object');
  if (typeof ch.id !== 'string' || !CHALLENGE_ID_RE.test(ch.id)) throw bad('bad challenge.id');
  if (typeof ch.version !== 'string' || !VERSION_RE.test(ch.version)) throw bad('bad challenge.version');
  if (!nullableDigest(ch.image_digest)) throw bad('bad challenge.image_digest');
  if (!nullableHex(ch.harness_sha256)) throw bad('bad challenge.harness_sha256');
  if (!nullableHex(job.chain_head)) throw bad('bad chain_head');
  if (!Array.isArray(job.files) || job.files.length === 0 || job.files.length > MAX_FILES) throw bad(`files must list 1 to ${MAX_FILES} entries`);
  const files = job.files.map((f) => {
    if (!f || typeof f.path !== 'string' || typeof f.sha256 !== 'string' || !SHA256_RE.test(f.sha256)) throw bad('bad file entry');
    if (!Number.isInteger(f.size) || f.size < 0 || f.size > MAX_FILE_BLOB_BYTES) throw bad(`bad size for ${f.path}`);
    return { path: f.path, sha256: f.sha256, size: f.size };
  });
  return {
    job_id: job.job_id,
    attempt: Number.isInteger(job.attempt) ? job.attempt : null,
    submission_sha256: job.submission_sha256,
    chain_head: job.chain_head ?? null,
    challenge: { id: ch.id, version: ch.version, image_digest: ch.image_digest ?? null, harness_sha256: ch.harness_sha256 ?? null },
    files,
  };
}
