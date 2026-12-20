import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, symlink, writeFile, readFile, stat, link } from 'node:fs/promises';
import { join } from 'node:path';
import { sha256Hex } from '@proofyard/receipts';
import { validateRelativePath, checkFileList, assembleSubmission, writeSubmission, assertPlainTree, filesFromDir, SubmissionError } from '../src/submission.js';
import { submissionHash } from '../src/protocol.js';
import { tmp } from './helpers.js';

const ALLOW = [{ path: 'src/lib.rs', max_bytes: 16 }];

test('safe relative paths pass', () => {
  for (const p of ['src/lib.rs', 'der.c', 'a/b/c/d.rs', 'Cargo_x-1.toml']) assert.equal(validateRelativePath(p), p);
});

test('traversal, absolute, NUL, control, backslash, dotfiles, non-ASCII and deep paths are rejected', () => {
  for (const p of ['', '/etc/passwd', '../x', 'src/../lib.rs', 'src/./lib.rs', './lib.rs', 'src//lib.rs', 'src/', 'lib.rs\u0000.txt', 'a\nb', 'src\\lib.rs', '.git/config', 'src/.hidden', '-rf', 'sr\u00e7/lib.rs', 'a/b/c/d/e', 'x'.repeat(129), '..', '.']) {
    assert.throws(() => validateRelativePath(p), SubmissionError, JSON.stringify(p));
  }
});

test('the claimed file list must match the allowlist exactly and respect size caps', () => {
  const f = (path, size = 1) => ({ path, sha256: 'a'.repeat(64), size });
  checkFileList([f('src/lib.rs')], ALLOW);
  assert.throws(() => checkFileList([f('src/main.rs')], ALLOW), (e) => e.code === 'NOT_ALLOWLISTED');
  assert.throws(() => checkFileList([f('src/lib.rs'), f('src/lib.rs')], ALLOW), (e) => e.code === 'DUPLICATE_PATH');
  assert.throws(() => checkFileList([f('src/lib.rs', 17)], ALLOW), (e) => e.code === 'FILE_TOO_LARGE');
  assert.throws(() => checkFileList([], ALLOW), (e) => e.code === 'MISSING_FILE');
  assert.throws(() => checkFileList([f('../src/lib.rs')], ALLOW), (e) => e.code === 'BAD_PATH');
});

function job(content) {
  const bytes = Buffer.from(content);
  const sha = sha256Hex(bytes);
  return { files: [{ path: 'src/lib.rs', sha256: sha, size: bytes.length }], contents: new Map([['src/lib.rs', bytes]]), submissionSha256: submissionHash({ 'src/lib.rs': sha }) };
}

test('assembleSubmission recomputes submission_sha256 = sha256(JCS({files: {path: sha256}}))', () => {
  const j = job('fn x() {}');
  const out = assembleSubmission(j.files, j.contents, { allowlist: ALLOW, submissionSha256: j.submissionSha256 });
  assert.deepEqual(out, [{ path: 'src/lib.rs', bytes: Buffer.from('fn x() {}') }]);
  assert.equal(j.submissionSha256, sha256Hex(`{"files":{"src/lib.rs":"${sha256Hex('fn x() {}')}"}}`));
});

test('assembleSubmission rejects a wrong submission hash, size, content hash, NUL and invalid UTF-8', () => {
  const j = job('fn x() {}');
  const opts = { allowlist: ALLOW, submissionSha256: j.submissionSha256 };
  assert.throws(() => assembleSubmission(j.files, j.contents, { ...opts, submissionSha256: 'f'.repeat(64) }), (e) => e.code === 'SUBMISSION_SHA_MISMATCH');
  assert.throws(() => assembleSubmission([{ ...j.files[0], size: 3 }], j.contents, opts), (e) => e.code === 'SIZE_MISMATCH');
  assert.throws(() => assembleSubmission(j.files, new Map([['src/lib.rs', Buffer.from('fn y() {}')]]), opts), (e) => e.code === 'BLOB_SHA_MISMATCH');
  const nul = job('a\u0000b');
  assert.throws(() => assembleSubmission(nul.files, nul.contents, { allowlist: ALLOW, submissionSha256: nul.submissionSha256 }), (e) => e.code === 'BAD_ENCODING');
  const bad = Buffer.from([0xff, 0xfe, 0x41]);
  const badSha = sha256Hex(bad);
  assert.throws(
    () => assembleSubmission([{ path: 'src/lib.rs', sha256: badSha, size: 3 }], new Map([['src/lib.rs', bad]]), { allowlist: ALLOW, submissionSha256: submissionHash({ 'src/lib.rs': badSha }) }),
    (e) => e.code === 'BAD_ENCODING',
  );
});

test('writeSubmission creates 0644 files and 0755 dirs and leaves a plain tree', async () => {
  const dir = await tmp();
  await writeSubmission(dir, [{ path: 'src/lib.rs', bytes: Buffer.from('ok') }]);
  assert.equal(await readFile(join(dir, 'src', 'lib.rs'), 'utf8'), 'ok');
  assert.equal((await stat(join(dir, 'src', 'lib.rs'))).mode & 0o777, 0o644);
  assert.equal((await stat(join(dir, 'src'))).mode & 0o777, 0o755);
});

test('writeSubmission never follows a pre-planted symlinked directory or file', async () => {
  const outside = await tmp();
  const dir = await tmp();
  await symlink(outside, join(dir, 'src'));
  await assert.rejects(writeSubmission(dir, [{ path: 'src/lib.rs', bytes: Buffer.from('x') }]), (e) => e.code === 'SYMLINK');
  const dir2 = await tmp();
  await mkdir(join(dir2, 'src'));
  await symlink(join(outside, 'target'), join(dir2, 'src', 'lib.rs'));
  await assert.rejects(writeSubmission(dir2, [{ path: 'src/lib.rs', bytes: Buffer.from('x') }]));
  await assert.rejects(readFile(join(outside, 'target')), { code: 'ENOENT' });
});

test('assertPlainTree rejects symlinks and hard links', async () => {
  const dir = await tmp();
  await writeFile(join(dir, 'a'), 'x');
  await assertPlainTree(dir);
  await symlink('/etc/passwd', join(dir, 'b'));
  await assert.rejects(assertPlainTree(dir), (e) => e.code === 'SYMLINK');
  const dir2 = await tmp();
  await writeFile(join(dir2, 'a'), 'x');
  await link(join(dir2, 'a'), join(dir2, 'c'));
  await assert.rejects(assertPlainTree(dir2), (e) => e.code === 'HARDLINK');
});

test('filesFromDir reads only allowlisted files and refuses symlinks', async () => {
  const dir = await tmp();
  await mkdir(join(dir, 'src'));
  await writeFile(join(dir, 'src', 'lib.rs'), 'abc');
  await writeFile(join(dir, 'Cargo.toml'), 'ignored');
  const r = await filesFromDir(dir, ALLOW);
  assert.deepEqual(r.files, [{ path: 'src/lib.rs', sha256: sha256Hex('abc'), size: 3 }]);
  assert.equal(r.submissionSha256, submissionHash({ 'src/lib.rs': sha256Hex('abc') }));
  const dir2 = await tmp();
  await mkdir(join(dir2, 'src'));
  await symlink('/etc/hostname', join(dir2, 'src', 'lib.rs'));
  await assert.rejects(filesFromDir(dir2, ALLOW), { code: 'ELOOP' });
});
