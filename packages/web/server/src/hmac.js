import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { ApiError } from './errors.js';

export const WINDOW_S = 60;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const SIG_RE = /^[0-9a-f]{64}$/;

export const sha256Buf = (buf) => createHash('sha256').update(buf).digest('hex');

/** `method \n path \n timestamp \n nonce \n body_sha256`. `path` is the request target including any query string. */
export function signingString({ method, path, timestamp, nonce, bodySha256 }) {
  return `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodySha256}`;
}

export function signRequest(secret, parts) {
  return createHmac('sha256', secret).update(signingString(parts)).digest('hex');
}

/** Headers a runner sends. Handy for tests and for S6. */
export function signedHeaders(secret, { method, path, body = Buffer.alloc(0), timestamp, nonce }) {
  const ts = String(timestamp ?? Math.floor(Date.now() / 1000));
  const n = nonce ?? createHash('sha256').update(`${Math.random()}${Date.now()}`).digest('base64url').slice(0, 32);
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return {
    'x-py-timestamp': ts,
    'x-py-nonce': n,
    'x-py-signature': signRequest(secret, { method, path, timestamp: ts, nonce: n, bodySha256: sha256Buf(buf) }),
  };
}

/**
 * Express middleware (after express.raw) that authenticates a runner request.
 * The nonce is recorded only after the signature checks out, so unauthenticated
 * traffic cannot fill the table, and a replay inside the window is rejected.
 */
export function hmacAuth({ secret, db, now = Date.now }) {
  const insert = db.prepare('INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)');
  const prune = db.prepare('DELETE FROM nonces WHERE expires_at < ?');
  const key = Buffer.from(secret);
  return (req, _res, next) => {
    const timestamp = req.get('x-py-timestamp') ?? '';
    const nonce = req.get('x-py-nonce') ?? '';
    const signature = (req.get('x-py-signature') ?? '').toLowerCase();
    if (!/^\d{1,12}$/.test(timestamp) || !NONCE_RE.test(nonce) || !SIG_RE.test(signature)) {
      throw new ApiError(401, 'bad_signature', 'missing or malformed X-PY-Timestamp, X-PY-Nonce or X-PY-Signature');
    }
    const nowMs = now();
    if (Math.abs(nowMs / 1000 - Number(timestamp)) > WINDOW_S) {
      throw new ApiError(401, 'stale_timestamp', `timestamp is outside the +/-${WINDOW_S}s window`);
    }
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const expected = createHmac('sha256', key)
      .update(signingString({ method: req.method, path: req.originalUrl, timestamp, nonce, bodySha256: sha256Buf(body) }))
      .digest();
    const given = Buffer.from(signature, 'hex');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
      throw new ApiError(401, 'bad_signature', 'signature does not match');
    }
    prune.run(nowMs);
    try {
      insert.run(nonce, nowMs + 2 * WINDOW_S * 1000);
    } catch (error) {
      if (/UNIQUE/i.test(String(error?.message))) throw new ApiError(401, 'replayed_nonce', 'nonce was already used');
      throw error;
    }
    next();
  };
}
