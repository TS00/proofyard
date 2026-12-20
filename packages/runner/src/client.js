// Outbound HTTPS client for /internal/v1. Every request, including each retry, is signed with a fresh
// timestamp and nonce, so the server's replay table never sees a nonce twice.

import { setTimeout as sleep } from 'node:timers/promises';
import { signRequest } from './hmac.js';
import { PATHS, MAX_FILE_BLOB_BYTES, MAX_JSON_BYTES, SHA256_RE, parseJob, ProtocolError } from './protocol.js';
import { sha256Hex } from '@proofyard/receipts';

export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

export function isRetryable(err) {
  if (err instanceof HttpError) return RETRYABLE_STATUS.has(err.status);
  if (err instanceof ProtocolError) return false;
  if (err?.name === 'AbortError') return false;
  return true;
}

async function readCapped(res, maxBytes) {
  const len = Number(res.headers.get('content-length'));
  if (Number.isFinite(len) && len > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new ProtocolError('TOO_LARGE', `response of ${len} bytes exceeds ${maxBytes}`);
  }
  if (!res.body) return Buffer.alloc(0);
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.byteLength;
    if (total > maxBytes) throw new ProtocolError('TOO_LARGE', `response exceeds ${maxBytes} bytes`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

export function checkBaseUrl(baseUrl, allowHttp = false) {
  const u = new URL(baseUrl);
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && (loopback || allowHttp))) {
    throw new Error(`api base must be https (got ${u.protocol}//${u.hostname}); http needs loopback or allow_http`);
  }
  if (u.search || u.hash || u.username || u.password) throw new Error('api base must not carry a query, fragment, or credentials');
  return u.href.replace(/\/+$/, '');
}

export class ApiClient {
  /**
   * @param {object} o
   * @param {string} o.baseUrl  app mount, e.g. https://lab.ixxa.com/proofyard
   * @param {string} o.secret   HMAC secret; never logged and never passed to child processes
   * @param {string} o.runnerId
   */
  constructor({ baseUrl, secret, runnerId, allowHttp = false, fetchImpl = globalThis.fetch, timeoutMs = 30_000, retry = {}, sleepImpl = sleep, now = () => Date.now() }) {
    this.base = checkBaseUrl(baseUrl, allowHttp);
    this.secret = secret;
    this.runnerId = runnerId;
    this.fetch = fetchImpl;
    this.timeoutMs = timeoutMs;
    this.retry = { attempts: 6, baseMs: 1000, maxMs: 60_000, ...retry };
    this.sleep = sleepImpl;
    this.now = now;
  }

  async #once(method, path, { body, timeoutMs = this.timeoutMs, maxBytes = MAX_JSON_BYTES, signal }) {
    const url = new URL(this.base + path);
    const target = url.pathname + url.search;
    const raw = body === undefined ? '' : JSON.stringify(body);
    const headers = signRequest({ secret: this.secret, method, path: target, body: raw, now: this.now() });
    if (raw) headers['content-type'] = 'application/json';
    const timeout = AbortSignal.timeout(timeoutMs);
    const res = await this.fetch(url.href, {
      method,
      headers,
      body: raw || undefined,
      redirect: 'error',
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    const bytes = await readCapped(res, maxBytes);
    if (!res.ok) {
      let err = {};
      try {
        err = JSON.parse(bytes.toString('utf8'))?.error ?? {};
      } catch {
        err = {};
      }
      const code = typeof err.code === 'string' ? err.code : `http_${res.status}`;
      throw new HttpError(res.status, code, `${method} ${path} -> ${res.status} ${code}`, err.details);
    }
    return { status: res.status, bytes };
  }

  /** Signed request with jittered exponential backoff on network errors, 408, 425, 429 and 5xx. */
  async request(method, path, opts = {}) {
    const attempts = opts.attempts ?? this.retry.attempts;
    for (let i = 0; ; i++) {
      try {
        return await this.#once(method, path, opts);
      } catch (err) {
        if (opts.signal?.aborted || !isRetryable(err) || i >= attempts - 1) throw err;
        const backoff = Math.min(this.retry.maxMs, this.retry.baseMs * 2 ** i);
        await this.sleep(backoff / 2 + Math.random() * (backoff / 2), undefined, opts.signal ? { signal: opts.signal } : undefined);
      }
    }
  }

  static json(bytes) {
    if (!bytes.length) return null;
    try {
      return JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new ProtocolError('BAD_JSON', 'response is not JSON');
    }
  }

  /** Long-polls for one job; returns a validated job or null. */
  async claim({ waitS = 25, signal } = {}) {
    const res = await this.request('POST', PATHS.claim, {
      body: { runner_id: this.runnerId, wait_s: waitS },
      timeoutMs: (waitS + 15) * 1000,
      attempts: 1,
      signal,
    });
    if (res.status === 204) return null;
    const body = ApiClient.json(res.bytes);
    if (!body || body.job == null) return null;
    return parseJob(body.job);
  }

  /** Downloads one file blob; its sha256 must equal the address before anything uses the bytes. */
  async fetchBlob(sha256, { maxBytes = MAX_FILE_BLOB_BYTES, signal } = {}) {
    if (!SHA256_RE.test(sha256)) throw new ProtocolError('BAD_SHA', 'bad blob sha256');
    const res = await this.request('GET', PATHS.blob(sha256), { maxBytes, signal });
    const actual = sha256Hex(res.bytes);
    if (actual !== sha256) throw new ProtocolError('BLOB_SHA_MISMATCH', `blob sha256 ${actual} does not match ${sha256}`);
    return res.bytes;
  }

  /**
   * POST /complete. Retries resend the same body (re-signed). A repeat of a stored receipt returns 200
   * {duplicate: true}. Non-retryable failures throw HttpError with the server's error code and details.
   */
  async complete(payload, { signal, attempts } = {}) {
    const res = await this.request('POST', PATHS.complete, { body: { runner_id: this.runnerId, ...payload }, signal, attempts });
    return ApiClient.json(res.bytes) ?? {};
  }

  async heartbeat(payload, { signal } = {}) {
    const res = await this.request('POST', PATHS.heartbeat, { body: { runner_id: this.runnerId, ...payload }, attempts: 1, timeoutMs: 10_000, signal });
    return ApiClient.json(res.bytes) ?? {};
  }
}
