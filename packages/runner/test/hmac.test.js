import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { signRequest, stringToSign, verifyRequest, NonceCache, bodySha256, HEADERS, computeSignature } from '../src/hmac.js';
import { SECRET } from './helpers.js';

const EMPTY_SHA = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** Mirrors the web server's hmacAuth (packages/web/server/src/hmac.js) line for line. */
function webServerAccepts(secret, { method, originalUrl, headers, body }) {
  const timestamp = headers['x-py-timestamp'] ?? '';
  const nonce = headers['x-py-nonce'] ?? '';
  const signature = (headers['x-py-signature'] ?? '').toLowerCase();
  if (!/^\d{1,12}$/.test(timestamp) || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(signature)) return false;
  const bodySha = createHash('sha256').update(body).digest('hex');
  const expected = createHmac('sha256', Buffer.from(secret)).update(`${method.toUpperCase()}\n${originalUrl}\n${timestamp}\n${nonce}\n${bodySha}`).digest('hex');
  return expected === signature;
}

test('string to sign is METHOD, request target, timestamp, nonce and body sha256 joined by newlines', () => {
  const s = stringToSign({ method: 'POST', path: '/proofyard/internal/v1/claim', timestamp: '1800000000', nonce: 'a'.repeat(32), bodySha: EMPTY_SHA });
  assert.equal(s, `POST\n/proofyard/internal/v1/claim\n1800000000\n${'a'.repeat(32)}\n${EMPTY_SHA}`);
});

test('empty body hashes as sha256("")', () => {
  assert.equal(bodySha256(''), EMPTY_SHA);
  assert.equal(bodySha256(Buffer.alloc(0)), EMPTY_SHA);
});

test('signRequest emits exactly X-PY-Timestamp, X-PY-Nonce and X-PY-Signature in the web server format', () => {
  const h = signRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', body: '{"runner_id":"spark-1507/ce","wait_s":25}', now: 1_800_000_000_123 });
  assert.deepEqual(Object.keys(h).sort(), ['x-py-nonce', 'x-py-signature', 'x-py-timestamp']);
  assert.equal(h[HEADERS.timestamp], '1800000000');
  assert.match(h[HEADERS.nonce], /^[0-9a-f]{32}$/);
  assert.match(h[HEADERS.signature], /^[0-9a-f]{64}$/);
  const expected = createHmac('sha256', SECRET)
    .update(`POST\n/proofyard/internal/v1/claim\n1800000000\n${h['x-py-nonce']}\n${createHash('sha256').update('{"runner_id":"spark-1507/ce","wait_s":25}').digest('hex')}`)
    .digest('hex');
  assert.equal(h['x-py-signature'], expected);
});

test('the web server algorithm accepts runner signatures for every endpoint, including BASE_PATH and query', () => {
  for (const [method, target, body] of [
    ['POST', '/proofyard/internal/v1/claim', '{"runner_id":"r","wait_s":25}'],
    ['GET', `/proofyard/internal/v1/blobs/${'ab'.repeat(32)}`, ''],
    ['POST', '/proofyard/internal/v1/complete', '{"job_id":"sub_x"}'],
    ['POST', '/proofyard/internal/v1/heartbeat?ok=1', '{}'],
    ['POST', '/internal/v1/heartbeat', '{}'],
  ]) {
    const headers = signRequest({ secret: SECRET, method, path: target, body });
    assert.ok(webServerAccepts(SECRET, { method, originalUrl: target, headers, body }), `${method} ${target}`);
  }
});

test('every signed component is covered: method, target, query, timestamp, nonce, body, secret', () => {
  const base = { method: 'POST', path: '/proofyard/internal/v1/heartbeat', body: '{"a":1}' };
  const h = signRequest({ secret: SECRET, ...base });
  const ok = (over = {}) => webServerAccepts(over.secret ?? SECRET, { method: over.method ?? 'POST', originalUrl: over.url ?? base.path, headers: { ...h, ...over.headers }, body: over.body ?? base.body });
  assert.ok(ok());
  assert.ok(!ok({ method: 'PUT' }));
  assert.ok(!ok({ url: '/internal/v1/heartbeat' }), 'base path is part of the target');
  assert.ok(!ok({ url: `${base.path}?x=1` }), 'query is part of the target');
  assert.ok(!ok({ body: '{"a":2}' }));
  assert.ok(!ok({ headers: { 'x-py-timestamp': String(Number(h['x-py-timestamp']) + 1) } }));
  assert.ok(!ok({ headers: { 'x-py-nonce': 'b'.repeat(32) } }));
  assert.ok(!ok({ secret: 'x'.repeat(40) }));
});

test('verifyRequest enforces the +/-60 s window and single-use nonces', () => {
  const t0 = 1_800_000_000_000;
  const cache = new NonceCache();
  const args = (now, headers) => ({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', headers, rawBody: '{}', nonceCache: cache, now });
  const h = signRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', body: '{}', now: t0 });
  assert.equal(verifyRequest(args(t0 + 61_000, h)).code, 'stale_timestamp');
  assert.equal(verifyRequest(args(t0 - 61_000, h)).code, 'stale_timestamp');
  assert.ok(verifyRequest(args(t0 + 59_000, h)).ok);
  assert.equal(verifyRequest(args(t0 + 59_000, h)).code, 'replayed_nonce');
  const h2 = signRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', body: '{}', now: t0 });
  assert.notEqual(h2['x-py-nonce'], h['x-py-nonce'], 'fresh nonce per request');
  assert.ok(verifyRequest(args(t0, h2)).ok);
});

test('a bad signature never consumes a nonce', () => {
  const cache = new NonceCache();
  const h = signRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', body: '{}' });
  const bad = { ...h, 'x-py-signature': '0'.repeat(64) };
  assert.equal(verifyRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', headers: bad, rawBody: '{}', nonceCache: cache }).code, 'bad_signature');
  assert.ok(verifyRequest({ secret: SECRET, method: 'POST', path: '/proofyard/internal/v1/claim', headers: h, rawBody: '{}', nonceCache: cache }).ok);
});

test('malformed inputs and short secrets are refused', () => {
  assert.throws(() => computeSignature('short', { method: 'GET', path: '/x', timestamp: '1', nonce: 'a'.repeat(32), bodySha: EMPTY_SHA }), /at least 32/);
  assert.throws(() => stringToSign({ method: 'GET', path: 'relative', timestamp: '1', nonce: 'a'.repeat(32), bodySha: EMPTY_SHA }), /path/);
  assert.throws(() => stringToSign({ method: 'GET', path: '/a\nb', timestamp: '1', nonce: 'a'.repeat(32), bodySha: EMPTY_SHA }), /path/);
  assert.throws(() => stringToSign({ method: 'GET', path: '/a', timestamp: '1', nonce: 'short', bodySha: EMPTY_SHA }), /nonce/);
  assert.throws(() => stringToSign({ method: 'GET', path: '/a', timestamp: '1.5', nonce: 'a'.repeat(32), bodySha: EMPTY_SHA }), /timestamp/);
  assert.equal(verifyRequest({ secret: SECRET, method: 'GET', path: '/a', headers: {}, rawBody: '' }).code, 'bad_signature');
});
