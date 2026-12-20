// Validates a claimed submission and writes it into a fresh job directory.
// Only allowlisted relative paths are accepted, files are created with O_EXCL|O_NOFOLLOW, and the
// resulting tree is re-walked with lstat so nothing but plain files and directories can exist.

import { chmod, open, mkdir, lstat, readdir } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, posix } from 'node:path';
import { sha256Hex } from '@proofyard/receipts';
import { ProtocolError, submissionHash } from './protocol.js';

const SEGMENT_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/;
const MAX_PATH_LEN = 128;
const MAX_DEPTH = 4;

export class SubmissionError extends ProtocolError {
  constructor(code, message) {
    super(code, message);
    this.name = 'SubmissionError';
  }
}

/**
 * Rejects anything that is not a plain relative path made of safe segments:
 * absolute paths, `.` and `..`, empty segments, backslashes, NUL and control characters,
 * non-ASCII, and segments starting with `.` or `-`.
 */
export function validateRelativePath(p) {
  if (typeof p !== 'string' || p.length === 0) throw new SubmissionError('BAD_PATH', 'path must be a non-empty string');
  if (p.length > MAX_PATH_LEN) throw new SubmissionError('BAD_PATH', `path longer than ${MAX_PATH_LEN}`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(p)) throw new SubmissionError('BAD_PATH', 'path contains NUL, a control character, or a backslash');
  if (p.startsWith('/')) throw new SubmissionError('BAD_PATH', 'path must be relative');
  const segs = p.split('/');
  if (segs.length > MAX_DEPTH) throw new SubmissionError('BAD_PATH', `path deeper than ${MAX_DEPTH}`);
  for (const s of segs) {
    if (s === '' || s === '.' || s === '..') throw new SubmissionError('BAD_PATH', `path segment "${s}" is not allowed`);
    if (!SEGMENT_RE.test(s)) throw new SubmissionError('BAD_PATH', `path segment "${s}" has disallowed characters`);
  }
  if (posix.normalize(p) !== p) throw new SubmissionError('BAD_PATH', 'path is not normalized');
  return p;
}

/**
 * Checks the claimed file list against the local allowlist before any download:
 * every path must be safe and allowlisted, no duplicates, sizes within caps, every allowlisted path present.
 * `allowlist` is [{path, max_bytes}].
 */
export function checkFileList(files, allowlist) {
  const rules = new Map(allowlist.map((a) => [a.path, a]));
  const seen = new Set();
  for (const f of files) {
    validateRelativePath(f.path);
    const rule = rules.get(f.path);
    if (!rule) throw new SubmissionError('NOT_ALLOWLISTED', `path ${f.path} is not in the challenge allowlist`);
    if (seen.has(f.path)) throw new SubmissionError('DUPLICATE_PATH', `path ${f.path} is listed twice`);
    seen.add(f.path);
    if (f.size > rule.max_bytes) throw new SubmissionError('FILE_TOO_LARGE', `${f.path} is ${f.size} bytes, cap ${rule.max_bytes}`);
  }
  for (const rule of allowlist) if (!seen.has(rule.path)) throw new SubmissionError('MISSING_FILE', `required file ${rule.path} is missing`);
}

/**
 * Validates downloaded file bytes (already sha256-checked against their address) and recomputes
 * submission_sha256. Returns [{path, bytes}] sorted by path.
 */
export function assembleSubmission(files, contents, { allowlist, submissionSha256 }) {
  checkFileList(files, allowlist);
  const digests = {};
  const out = [];
  for (const f of files) {
    const bytes = contents.get(f.path);
    if (!bytes) throw new SubmissionError('MISSING_FILE', `no content for ${f.path}`);
    if (bytes.length !== f.size) throw new SubmissionError('SIZE_MISMATCH', `${f.path} is ${bytes.length} bytes, job says ${f.size}`);
    if (sha256Hex(bytes) !== f.sha256) throw new SubmissionError('BLOB_SHA_MISMATCH', `${f.path} does not match its sha256`);
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      throw new SubmissionError('BAD_ENCODING', `${f.path} is not valid UTF-8`);
    }
    if (bytes.includes(0)) throw new SubmissionError('BAD_ENCODING', `${f.path} contains a NUL byte`);
    digests[f.path] = f.sha256;
    out.push({ path: f.path, bytes });
  }
  const actual = submissionHash(digests);
  if (actual !== submissionSha256) throw new SubmissionError('SUBMISSION_SHA_MISMATCH', `files hash to ${actual}, job says ${submissionSha256}`);
  out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return out;
}

/** Reads the allowlisted files of a local case directory (selftest), refusing symlinks. */
export async function filesFromDir(dir, allowlist) {
  const files = [];
  const contents = new Map();
  for (const { path } of allowlist) {
    validateRelativePath(path);
    let fh;
    try {
      fh = await open(join(dir, ...path.split('/')), constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (e) {
      if (e.code === 'ENOENT') throw new SubmissionError('MISSING_FILE', `${dir} has no ${path}`);
      throw e;
    }
    try {
      const bytes = await fh.readFile();
      files.push({ path, sha256: sha256Hex(bytes), size: bytes.length });
      contents.set(path, bytes);
    } finally {
      await fh.close();
    }
  }
  return { files, contents, submissionSha256: submissionHash(Object.fromEntries(files.map((f) => [f.path, f.sha256]))) };
}

/**
 * Writes files under `dir` (which the caller created fresh). Parent directories are created one level
 * at a time and checked with lstat; files are opened O_CREAT|O_EXCL|O_NOFOLLOW, so a pre-planted
 * symlink can never redirect a write. Files are 0644 and directories 0755 so the container's
 * unprivileged uid can read them through the read-only mount.
 */
export async function writeSubmission(dir, files) {
  const root = await lstat(dir);
  if (!root.isDirectory() || root.isSymbolicLink()) throw new SubmissionError('BAD_DIR', 'submission dir must be a real directory');
  for (const { path, bytes } of files) {
    validateRelativePath(path);
    const segs = path.split('/');
    let cur = dir;
    for (const seg of segs.slice(0, -1)) {
      cur = join(cur, seg);
      try {
        await mkdir(cur, { mode: 0o755 });
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
      }
      const st = await lstat(cur);
      if (!st.isDirectory() || st.isSymbolicLink()) throw new SubmissionError('SYMLINK', `${cur} is not a plain directory`);
      await chmod(cur, 0o755);
    }
    const target = join(dir, ...segs);
    const fh = await open(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o644);
    try {
      await fh.writeFile(bytes);
      await fh.chmod(0o644);
    } finally {
      await fh.close();
    }
  }
  await assertPlainTree(dir);
}

/** Walks `dir` with lstat and throws on anything that is not a regular file or directory. */
export async function assertPlainTree(dir, { maxEntries = 256 } = {}) {
  let count = 0;
  const walk = async (d) => {
    for (const ent of await readdir(d, { withFileTypes: true })) {
      if (++count > maxEntries) throw new SubmissionError('TOO_MANY_FILES', 'too many entries');
      const p = join(d, ent.name);
      const st = await lstat(p);
      if (st.isSymbolicLink()) throw new SubmissionError('SYMLINK', `${p} is a symlink`);
      if (st.isDirectory()) await walk(p);
      else if (!st.isFile()) throw new SubmissionError('BAD_FILE_TYPE', `${p} is not a regular file`);
      else if (st.nlink > 1) throw new SubmissionError('HARDLINK', `${p} has multiple links`);
    }
  };
  await walk(dir);
}
