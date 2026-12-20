import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, mkdir, symlink, chmod, unlink, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { canonicalize, sha256Hex, generateKeyPair } from '@proofyard/receipts';
import { harnessSha256, harnessManifest } from '../src/harness-hash.js';
import { loadChallenges, normalizeChallenge, loadImagePins, ConfigError, REPO_ROOT } from '../src/config.js';
import { loadSigningKey, loadHmacSecret, SecretFileError } from '../src/keys.js';
import { makeTree, tmp, KANI_DIGEST, VERUS_DIGEST } from './helpers.js';

test('harness_sha256 = sha256(JCS({files: {path: sha256(bytes)}})) over every regular file', async () => {
  const d = await tmp();
  await mkdir(join(d, 'src'));
  await writeFile(join(d, 'run'), '#!/bin/sh\n');
  await writeFile(join(d, 'src', 'verify.rs'), 'fn main(){}');
  const expected = sha256Hex(Buffer.from(canonicalize({ files: { run: sha256Hex('#!/bin/sh\n'), 'src/verify.rs': sha256Hex('fn main(){}') } })));
  assert.equal(await harnessSha256(d), expected);
  assert.deepEqual(Object.keys(await harnessManifest(d)), ['run', 'src/verify.rs']);
  await writeFile(join(d, 'src', 'verify.rs'), 'fn main(){ }');
  assert.notEqual(await harnessSha256(d), expected, 'any content change changes the hash');
});

test('a harness tree with a symlink is refused', async () => {
  const d = await tmp();
  await writeFile(join(d, 'run'), 'x');
  await symlink('/etc/passwd', join(d, 'link'));
  await assert.rejects(harnessSha256(d), /symlink/);
});

test('challenge.json overlays the web server defaults; S2 image digests come from images.json', async () => {
  const t = await makeTree();
  const ch = (await loadChallenges(t)).get('CE-001');
  assert.equal(ch.pending, false, ch.pending_reason);
  assert.equal(ch.image, 'localhost/proofyard-kani');
  assert.equal(ch.digest, KANI_DIGEST);
  assert.equal(ch.timeout_s, 120);
  assert.equal(ch.has_native_step, true);
  assert.deepEqual(ch.allowlist, [{ path: 'src/lib.rs', max_bytes: 16384 }]);
  assert.equal(ch.harness_sha256, t.harnessHash);
  assert.equal(ch.reference_dir, join(t.refsDir, 'challenges', 'CE-001', 'reference'));
  const all = await loadChallenges(t);
  assert.equal(all.get('CE-002').digest, VERUS_DIGEST);
  assert.equal(all.get('CE-002').pending, true, 'no challenge dir yet');
});

test('the image and budget_s aliases are accepted', async () => {
  const t = await makeTree({ challengeJson: { image: `localhost/proofyard-kani@${KANI_DIGEST}`, budget_s: 90, allowlist: ['src/lib.rs'] } });
  const ch = (await loadChallenges(t)).get('CE-001');
  assert.equal(ch.timeout_s, 90);
  assert.equal(ch.digest, KANI_DIGEST);
  assert.deepEqual(ch.allowlist, [{ path: 'src/lib.rs', max_bytes: 16384 }]);
});

test('a challenge.json digest that differs from the S2 pin is a config error', async () => {
  const t = await makeTree({ challengeJson: { image_digest: `sha256:${'9'.repeat(64)}` } });
  await assert.rejects(loadChallenges(t), (e) => e instanceof ConfigError && /differs from the images.json pin/.test(e.message));
});

test('a pinned harness_sha256 that does not match the tree keeps the challenge pending', async () => {
  const t = await makeTree({ challengeJson: { harness_sha256: 'a'.repeat(64) } });
  const ch = (await loadChallenges(t)).get('CE-001');
  assert.equal(ch.pending, true);
  assert.match(ch.pending_reason, /pins a{64}/);
  const t2 = await makeTree();
  await writeFile(join(t2.challengeDir, 'challenge.json'), JSON.stringify({ harness_sha256: t2.harnessHash }));
  assert.equal((await loadChallenges(t2)).get('CE-001').pending, false);
});

test('a missing or non-executable harness/run keeps the challenge pending', async () => {
  const t = await makeTree({ harness: false });
  assert.match((await loadChallenges(t)).get('CE-001').pending_reason, /harness\/run/);
  const t2 = await makeTree();
  await chmod(join(t2.challengeDir, 'harness', 'run'), 0o644);
  assert.match((await loadChallenges(t2)).get('CE-001').pending_reason, /not executable/);
});

test('bad definitions are refused', () => {
  const ok = { version: '1.0.0', image_repo: 'localhost/proofyard-kani', timeout_s: 120, allowlist: [{ path: 'src/lib.rs', max_bytes: 16384 }] };
  assert.equal(normalizeChallenge('CE-001', ok).digest, null);
  for (const bad of [{ version: 'x' }, { image_repo: 'localhost/proofyard-kani:latest' }, { timeout_s: 0 }, { allowlist: [] }, { allowlist: [{ path: '../x', max_bytes: 1 }] }, { harness_sha256: 'nope' }, { image_digest: 'sha256:abc' }]) {
    assert.throws(() => normalizeChallenge('CE-001', { ...ok, ...bad }), JSON.stringify(bad));
  }
});

test('the shipped deploy/runner/images.json pins the S2 digests', async () => {
  const pins = await loadImagePins(join(REPO_ROOT, 'deploy', 'runner', 'images.json'));
  assert.equal(pins.get('localhost/proofyard-kani').digest, KANI_DIGEST);
  assert.equal(pins.get('localhost/proofyard-verus').digest, VERUS_DIGEST);
  assert.equal(pins.get('localhost/proofyard-kani').toolchain.kani, '0.68.0');
});

test('the signing key must be a 0600 regular file owned by the runner and an Ed25519 key', async () => {
  const d = await tmp();
  const kp = generateKeyPair();
  const p = join(d, 'private.pem');
  await writeFile(p, kp.privateKeyPem, { mode: 0o600 });
  const k = await loadSigningKey(p);
  assert.equal(k.publicKeyHex, kp.publicKeyHex);
  await chmod(p, 0o644);
  await assert.rejects(loadSigningKey(p), (e) => e instanceof SecretFileError && /0600/.test(e.message));
  await chmod(p, 0o640);
  await assert.rejects(loadSigningKey(p), /0600/);
  await chmod(p, 0o600);
  const l = join(d, 'link.pem');
  await symlink(p, l);
  await assert.rejects(loadSigningKey(l), /symlink/);
  await assert.rejects(loadSigningKey(p, { uid: 12345 }), /owned by uid/);
  const notKey = join(d, 'junk.pem');
  await writeFile(notKey, 'hello', { mode: 0o600 });
  await assert.rejects(loadSigningKey(notKey), /PKCS#8/);
});

test('the HMAC secret file must be 0600 and at least 32 bytes', async () => {
  const d = await tmp();
  const p = join(d, 'hmac.secret');
  await writeFile(p, 'short\n', { mode: 0o600 });
  await assert.rejects(loadHmacSecret(p), /32 bytes/);
  await unlink(p);
  await writeFile(p, `${'k'.repeat(48)}\n`, { mode: 0o600 });
  assert.equal(await loadHmacSecret(p), 'k'.repeat(48));
  await chmod(p, 0o604);
  await assert.rejects(loadHmacSecret(p), /0600/);
  assert.ok((await readFile(p, 'utf8')).length > 0);
});
