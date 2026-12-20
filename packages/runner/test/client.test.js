import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { sha256Hex } from '@proofyard/receipts';
import { ApiClient, HttpError, checkBaseUrl } from '../src/client.js';
import { parseJob, ProtocolError, submissionHash } from '../src/protocol.js';
import { SECRET, startMockServer, keys } from './helpers.js';

let srv;
before(async () => {
  srv = await startMockServer({ publicKey: keys().publicKeyHex });
});
after(() => srv.close());

const client = (over = {}) => new ApiClient({ baseUrl: srv.base, secret: SECRET, runnerId: 'spark-1507/ce', retry: { baseMs: 1, maxMs: 2 }, ...over });

test('claim long-polls POST {base}/internal/v1/claim with {runner_id, wait_s} and maps 204 to null', async () => {
  assert.equal(await client().claim({ waitS: 0 }), null);
  const last = srv.state.requests.at(-1);
  assert.equal(last.method, 'POST');
  assert.equal(last.url, '/proofyard/internal/v1/claim');
  assert.deepEqual(JSON.parse(last.body), { runner_id: 'spark-1507/ce', wait_s: 0 });
});

test('claim returns the validated job in the web server shape', async () => {
  const id = srv.enqueue({ files: { 'src/lib.rs': 'fn main() {}\n' } });
  const job = await client().claim({ waitS: 1 });
  assert.equal(job.job_id, id);
  assert.equal(job.challenge.id, 'CE-001');
  assert.equal(job.chain_head, null);
  assert.deepEqual(job.files, [{ path: 'src/lib.rs', sha256: sha256Hex('fn main() {}\n'), size: 13 }]);
  assert.equal(job.submission_sha256, submissionHash({ 'src/lib.rs': sha256Hex('fn main() {}\n') }));
});

test('fetchBlob GETs {base}/internal/v1/blobs/:sha256 and verifies the bytes', async () => {
  const data = Buffer.from('hello blob');
  const sha = sha256Hex(data);
  srv.state.blobs.set(sha, data);
  assert.deepEqual(await client().fetchBlob(sha), data);
  assert.equal(srv.state.requests.at(-1).url, `/proofyard/internal/v1/blobs/${sha}`);
  assert.equal(srv.state.requests.at(-1).headers['content-type'], undefined);
});

test('a blob whose bytes do not hash to its address is rejected', async () => {
  const sha = sha256Hex('expected');
  srv.state.blobs.set(sha, Buffer.from('tampered'));
  await assert.rejects(client().fetchBlob(sha), (e) => e instanceof ProtocolError && e.code === 'BLOB_SHA_MISMATCH');
});

test('blob downloads are capped at the file size from the claim', async () => {
  const data = Buffer.alloc(5000, 97);
  const sha = sha256Hex(data);
  srv.state.blobs.set(sha, data);
  await assert.rejects(client().fetchBlob(sha, { maxBytes: 4096 }), (e) => e.code === 'TOO_LARGE');
});

test('5xx is retried with a fresh nonce and timestamp on every attempt; 4xx is not retried', async () => {
  const before = srv.state.requests.length;
  srv.state.fail.push({ status: 503 }, { status: 502 });
  const res = await client().heartbeat({ busy: false }).catch((e) => e);
  assert.ok(res instanceof HttpError, 'heartbeat is single-attempt');
  srv.state.fail.length = 0;
  srv.state.fail.push({ status: 503 }, { status: 500 });
  const ok = await client().request('POST', '/internal/v1/heartbeat', { body: { runner_id: 'spark-1507/ce' } });
  assert.equal(ok.status, 200);
  const nonces = srv.state.requests.slice(before).map((r) => r.headers['x-py-nonce']);
  assert.equal(new Set(nonces).size, nonces.length, 'no nonce is reused');
  srv.state.fail.push({ status: 400, code: 'bad_request' });
  const n = srv.state.requests.length;
  await assert.rejects(client().request('POST', '/internal/v1/heartbeat', { body: {} }), (e) => e.status === 400);
  assert.equal(srv.state.requests.length, n + 1);
});

test('complete surfaces the server error code and details (409 chain_mismatch)', async () => {
  srv.state.fail.push({ status: 409, code: 'chain_mismatch', details: { chain_head: 'a'.repeat(64) } });
  await assert.rejects(client().complete({ job_id: 'sub_x', receipt: {} }), (e) => e instanceof HttpError && e.status === 409 && e.code === 'chain_mismatch' && e.details.chain_head === 'a'.repeat(64));
});

test('complete and heartbeat always carry runner_id', async () => {
  await client().heartbeat({ busy: true, job_id: 'sub_y' });
  assert.deepEqual(JSON.parse(srv.state.requests.at(-1).body), { runner_id: 'spark-1507/ce', busy: true, job_id: 'sub_y' });
});

test('a wrong secret gets 401 bad_signature', async () => {
  await assert.rejects(client({ secret: 'w'.repeat(40) }).heartbeat({}), (e) => e.status === 401 && e.code === 'bad_signature');
});

test('the base URL must be https except on loopback or with allow_http, and carries no credentials', () => {
  assert.throws(() => checkBaseUrl('http://lab.ixxa.com/proofyard'), /https/);
  assert.equal(checkBaseUrl('http://100.64.0.5:8790/proofyard', true), 'http://100.64.0.5:8790/proofyard');
  assert.equal(checkBaseUrl('https://lab.ixxa.com/proofyard/'), 'https://lab.ixxa.com/proofyard');
  assert.throws(() => checkBaseUrl('https://u:p@lab.ixxa.com/proofyard'), /credentials/);
  assert.throws(() => checkBaseUrl('https://lab.ixxa.com/proofyard?x=1'), /query/);
});

test('redirects are refused rather than followed', async () => {
  const s = createServer((req, res) => {
    res.writeHead(302, { location: 'http://127.0.0.1:1/' });
    res.end();
  });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const c = new ApiClient({ baseUrl: `http://127.0.0.1:${s.address().port}/proofyard`, secret: SECRET, runnerId: 'r', retry: { attempts: 1 } });
  await assert.rejects(c.heartbeat({}));
  await new Promise((r) => s.close(r));
});

test('parseJob rejects malformed jobs', () => {
  const good = { job_id: 'sub_0123456789abcdef', submission_sha256: 'a'.repeat(64), chain_head: null, challenge: { id: 'CE-001', version: '1.0.0' }, files: [{ path: 'src/lib.rs', sha256: 'b'.repeat(64), size: 1 }] };
  assert.equal(parseJob(good).job_id, good.job_id);
  for (const bad of [
    { ...good, job_id: '../x' },
    { ...good, submission_sha256: 'A'.repeat(64) },
    { ...good, chain_head: 'zz' },
    { ...good, challenge: { id: 'XX-1', version: '1.0.0' } },
    { ...good, challenge: { id: 'CE-001', version: '1.0.0', image_digest: 'sha256:nope' } },
    { ...good, files: [] },
    { ...good, files: [{ path: 'a', sha256: 'b'.repeat(64), size: -1 }] },
    { ...good, files: [{ path: 'a', sha256: 'b'.repeat(64), size: 10 * 1024 * 1024 }] },
  ]) {
    assert.throws(() => parseJob(bad), ProtocolError);
  }
});
