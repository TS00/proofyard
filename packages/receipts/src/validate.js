// Dependency-free validator for proofyard.receipt/v1. Behaviour matches receiptSchema in schema.js
// (a test cross-checks the two with Ajv); validateReceipt adds the one rule JSON Schema cannot express.

import { SCHEMA_ID } from './schema.js';

const SHA256_HEX = /^[0-9a-f]{64}$/;
const IMAGE_DIGEST = /^sha256:[0-9a-f]{64}$/;
const SIG_HEX = /^[0-9a-f]{128}$/;
const SLUG = /^[a-z0-9_.-]{1,64}$/;
const CHALLENGE_ID = /^CE-[0-9]{3}$/;
const SEMVER = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const RUNNER_ID = /^[A-Za-z0-9_./-]{1,64}$/;
const TIMESTAMP = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$/;

const VERDICTS = ['PASS', 'FAIL', 'REJECTED'];
const ARCHES = ['aarch64', 'x86_64'];

function isObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function pointer(path, key) {
  return `${path}/${String(key).replace(/~/g, '~0').replace(/\//g, '~1')}`;
}

function checkKeys(obj, path, required, allowed, errors) {
  for (const key of required) {
    if (!Object.hasOwn(obj, key)) errors.push({ path, message: `missing required property "${key}"` });
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) errors.push({ path: pointer(path, key), message: 'unknown property' });
  }
}

function str(v, path, re, errors) {
  if (typeof v !== 'string') errors.push({ path, message: 'must be a string' });
  else if (!re.test(v)) errors.push({ path, message: `must match ${re}` });
}

function safeInt(v, path, errors) {
  if (!Number.isSafeInteger(v) || v < 0) errors.push({ path, message: 'must be an integer between 0 and 2^53-1' });
}

function dictionary(v, path, maxProps, minProps, valueCheck, errors) {
  if (!isObject(v)) {
    errors.push({ path, message: 'must be an object' });
    return;
  }
  const keys = Object.keys(v);
  if (keys.length > maxProps) errors.push({ path, message: `must have at most ${maxProps} properties` });
  if (keys.length < minProps) errors.push({ path, message: `must have at least ${minProps} properties` });
  for (const key of keys) {
    const p = pointer(path, key);
    if (!SLUG.test(key)) errors.push({ path: p, message: `property name must match ${SLUG}` });
    valueCheck(v[key], p, errors);
  }
}

function checkCore(core, path, errors) {
  if (!isObject(core)) {
    errors.push({ path, message: 'must be an object' });
    return;
  }
  const required = [
    'challenge_id',
    'challenge_version',
    'harness_sha256',
    'image_digest',
    'submission_sha256',
    'toolchain',
    'checks',
    'verdict',
    'metric',
    'arch',
  ];
  checkKeys(core, path, required, [...required, 'reason'], errors);
  const at = (k) => pointer(path, k);
  if (Object.hasOwn(core, 'challenge_id')) str(core.challenge_id, at('challenge_id'), CHALLENGE_ID, errors);
  if (Object.hasOwn(core, 'challenge_version')) str(core.challenge_version, at('challenge_version'), SEMVER, errors);
  if (Object.hasOwn(core, 'harness_sha256')) str(core.harness_sha256, at('harness_sha256'), SHA256_HEX, errors);
  if (Object.hasOwn(core, 'image_digest')) str(core.image_digest, at('image_digest'), IMAGE_DIGEST, errors);
  if (Object.hasOwn(core, 'submission_sha256')) str(core.submission_sha256, at('submission_sha256'), SHA256_HEX, errors);
  if (Object.hasOwn(core, 'toolchain')) {
    dictionary(
      core.toolchain,
      at('toolchain'),
      16,
      1,
      (v, p, errs) => {
        if (typeof v !== 'string') errs.push({ path: p, message: 'must be a string' });
        else if (v.length < 1 || v.length > 64) errs.push({ path: p, message: 'must be 1 to 64 characters' });
      },
      errors,
    );
  }
  if (Object.hasOwn(core, 'checks')) {
    const p = at('checks');
    if (!Array.isArray(core.checks)) errors.push({ path: p, message: 'must be an array' });
    else {
      if (core.checks.length < 1 || core.checks.length > 64) errors.push({ path: p, message: 'must have 1 to 64 items' });
      core.checks.forEach((c, i) => {
        const cp = pointer(p, i);
        if (!isObject(c)) {
          errors.push({ path: cp, message: 'must be an object' });
          return;
        }
        checkKeys(c, cp, ['id', 'ok'], ['id', 'ok'], errors);
        if (Object.hasOwn(c, 'id')) str(c.id, pointer(cp, 'id'), SLUG, errors);
        if (Object.hasOwn(c, 'ok') && typeof c.ok !== 'boolean') errors.push({ path: pointer(cp, 'ok'), message: 'must be a boolean' });
      });
    }
  }
  if (Object.hasOwn(core, 'verdict') && !VERDICTS.includes(core.verdict)) {
    errors.push({ path: at('verdict'), message: `must be one of ${VERDICTS.join(', ')}` });
  }
  if (Object.hasOwn(core, 'metric')) dictionary(core.metric, at('metric'), 16, 0, safeInt, errors);
  if (Object.hasOwn(core, 'arch') && !ARCHES.includes(core.arch)) {
    errors.push({ path: at('arch'), message: `must be one of ${ARCHES.join(', ')}` });
  }
  if (Object.hasOwn(core, 'reason')) {
    const r = core.reason;
    if (typeof r !== 'string') errors.push({ path: at('reason'), message: 'must be a string' });
    else if (r.length < 1 || r.length > 256) errors.push({ path: at('reason'), message: 'must be 1 to 256 characters' });
  }
}

function checkRun(run, path, errors) {
  if (!isObject(run)) {
    errors.push({ path, message: 'must be an object' });
    return;
  }
  const required = ['runner_id', 'started_at', 'wall_ms', 'log_sha256', 'prev_receipt_hash'];
  checkKeys(run, path, required, required, errors);
  const at = (k) => pointer(path, k);
  if (Object.hasOwn(run, 'runner_id')) str(run.runner_id, at('runner_id'), RUNNER_ID, errors);
  if (Object.hasOwn(run, 'started_at')) str(run.started_at, at('started_at'), TIMESTAMP, errors);
  if (Object.hasOwn(run, 'wall_ms')) safeInt(run.wall_ms, at('wall_ms'), errors);
  if (Object.hasOwn(run, 'log_sha256')) str(run.log_sha256, at('log_sha256'), SHA256_HEX, errors);
  if (Object.hasOwn(run, 'prev_receipt_hash') && run.prev_receipt_hash !== null) {
    str(run.prev_receipt_hash, at('prev_receipt_hash'), SHA256_HEX, errors);
  }
}

/** Validates `core` alone. Returns {valid, errors}. */
export function validateCore(core) {
  const errors = [];
  checkCore(core, '/core', errors);
  return { valid: errors.length === 0, errors };
}

/** Validates `run` alone. Returns {valid, errors}. */
export function validateRun(run) {
  const errors = [];
  checkRun(run, '/run', errors);
  return { valid: errors.length === 0, errors };
}

/** Structural validation against proofyard.receipt/v1. Returns {valid, errors: [{path, message}]}. */
export function validateReceiptSchema(receipt) {
  const errors = [];
  if (!isObject(receipt)) {
    return { valid: false, errors: [{ path: '', message: 'receipt must be an object' }] };
  }
  const required = ['schema', 'core', 'core_hash', 'run', 'receipt_hash', 'sig'];
  checkKeys(receipt, '', required, required, errors);
  if (Object.hasOwn(receipt, 'schema') && receipt.schema !== SCHEMA_ID) {
    errors.push({ path: '/schema', message: `must be "${SCHEMA_ID}"` });
  }
  if (Object.hasOwn(receipt, 'core')) checkCore(receipt.core, '/core', errors);
  if (Object.hasOwn(receipt, 'core_hash')) str(receipt.core_hash, '/core_hash', SHA256_HEX, errors);
  if (Object.hasOwn(receipt, 'run')) checkRun(receipt.run, '/run', errors);
  if (Object.hasOwn(receipt, 'receipt_hash')) str(receipt.receipt_hash, '/receipt_hash', SHA256_HEX, errors);
  if (Object.hasOwn(receipt, 'sig')) str(receipt.sig, '/sig', SIG_HEX, errors);
  return { valid: errors.length === 0, errors };
}

/**
 * Schema validation plus the semantic rule that a PASS verdict requires every check to be ok.
 * Returns {valid, errors: [{path, message}]}.
 */
export function validateReceipt(receipt) {
  const result = validateReceiptSchema(receipt);
  if (!result.valid) return result;
  const { verdict, checks } = receipt.core;
  if (verdict === 'PASS' && !checks.every((c) => c.ok)) {
    return { valid: false, errors: [{ path: '/core/verdict', message: 'PASS requires every check to be ok' }] };
  }
  return result;
}
