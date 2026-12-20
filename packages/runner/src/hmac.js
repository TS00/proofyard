// HMAC-SHA256 request signing for the runner -> web /internal/v1 API (matches the web server's hmacAuth).
//
// string_to_sign = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + BODY_SHA256
//   METHOD       uppercase HTTP method
//   PATH         the request target exactly as sent, including the mount prefix and any query string
//                (e.g. /proofyard/internal/v1/claim); the server compares it with req.originalUrl
//   TIMESTAMP    integer unix seconds
//   NONCE        16 to 64 characters of [A-Za-z0-9_-]; the runner sends 32 lowercase hex, fresh per request
//   BODY_SHA256  lowercase hex SHA-256 of the exact raw body bytes (an empty body hashes "")
// X-PY-Signature = lowercase hex HMAC-SHA256(UTF-8(secret), UTF-8(string_to_sign))
// The server accepts timestamps within +/-60 s and rejects a nonce it has already seen.

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const HEADERS = Object.freeze({
  timestamp: 'x-py-timestamp',
  nonce: 'x-py-nonce',
  signature: 'x-py-signature',
});

export const WINDOW_S = 60;
export const MIN_SECRET_LENGTH = 32;

const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const TS_RE = /^[0-9]{1,12}$/;
const METHOD_RE = /^[A-Za-z]{3,7}$/;
const PATH_RE = /^\/[\x21-\x7e]{0,511}$/;

export class HmacError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'HmacError';
    this.code = code;
  }
}

export function bodySha256(body) {
  return createHash('sha256')
    .update(body ?? '')
    .digest('hex');
}

export function newNonce() {
  return randomBytes(16).toString('hex');
}

function checkSecret(secret) {
  const len = typeof secret === 'string' ? Buffer.byteLength(secret, 'utf8') : secret?.length;
  if (!len || len < MIN_SECRET_LENGTH) throw new HmacError('BAD_SECRET', `HMAC secret must be at least ${MIN_SECRET_LENGTH} bytes`);
}

export function stringToSign({ method, path, timestamp, nonce, bodySha }) {
  if (!METHOD_RE.test(method)) throw new HmacError('BAD_METHOD', 'bad method');
  if (!PATH_RE.test(path)) throw new HmacError('BAD_PATH', 'path must start with / and hold printable ASCII only');
  if (!TS_RE.test(String(timestamp))) throw new HmacError('BAD_TIMESTAMP', 'timestamp must be integer unix seconds');
  if (!NONCE_RE.test(nonce)) throw new HmacError('BAD_NONCE', 'nonce must be 16 to 64 characters of [A-Za-z0-9_-]');
  if (!HEX64_RE.test(bodySha)) throw new HmacError('BAD_BODY_SHA', 'body sha256 must be 64 lowercase hex characters');
  return `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodySha}`;
}

export function computeSignature(secret, parts) {
  checkSecret(secret);
  return createHmac('sha256', Buffer.from(secret)).update(stringToSign(parts), 'utf8').digest('hex');
}

/**
 * Headers for one signed request. `path` is the request target as sent (pathname plus search),
 * `body` the exact string or bytes sent. `now` (ms) and `nonce` are injectable for tests.
 */
export function signRequest({ secret, method, path, body = '', now = Date.now(), nonce = newNonce() }) {
  const timestamp = String(Math.floor(now / 1000));
  const signature = computeSignature(secret, { method, path, timestamp, nonce, bodySha: bodySha256(body) });
  return { [HEADERS.timestamp]: timestamp, [HEADERS.nonce]: nonce, [HEADERS.signature]: signature };
}

/** Bounded in-memory nonce replay cache; entries live for 2 * window so a replay inside the window is caught. */
export class NonceCache {
  constructor({ windowS = WINDOW_S, max = 100_000 } = {}) {
    this.ttlMs = 2 * windowS * 1000;
    this.max = max;
    this.seen = new Map();
  }

  checkAndRemember(nonce, nowMs = Date.now()) {
    for (const [n, exp] of this.seen) {
      if (exp > nowMs) break;
      this.seen.delete(n);
    }
    if (this.seen.has(nonce) || this.seen.size >= this.max) return false;
    this.seen.set(nonce, nowMs + this.ttlMs);
    return true;
  }
}

function header(headers, name) {
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined;
  const v = headers[name];
  return Array.isArray(v) ? v[0] : v;
}

/**
 * Reference verifier with the web server's semantics, used by the runner's mock server and tests.
 * Checks shape, then the signature in constant time, then the clock window, and records the nonce
 * last, so unauthenticated traffic never fills the cache. Returns {ok, code?, message?}.
 */
export function verifyRequest({ secret, method, path, headers, rawBody, nonceCache, windowS = WINDOW_S, now = Date.now() }) {
  const timestamp = header(headers, HEADERS.timestamp) ?? '';
  const nonce = header(headers, HEADERS.nonce) ?? '';
  const signature = String(header(headers, HEADERS.signature) ?? '').toLowerCase();
  const fail = (code, message) => ({ ok: false, code, message });
  if (!TS_RE.test(timestamp) || !NONCE_RE.test(nonce) || !HEX64_RE.test(signature)) return fail('bad_signature', 'missing or malformed HMAC headers');
  let expected;
  try {
    expected = computeSignature(secret, { method, path, timestamp, nonce, bodySha: bodySha256(rawBody ?? '') });
  } catch (e) {
    return fail('bad_signature', e.message);
  }
  if (!timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'))) return fail('bad_signature', 'signature does not match');
  if (Math.abs(now / 1000 - Number(timestamp)) > windowS) return fail('stale_timestamp', `timestamp outside +/-${windowS} s`);
  if (nonceCache && !nonceCache.checkAndRemember(nonce, now)) return fail('replayed_nonce', 'nonce was already used');
  return { ok: true };
}
