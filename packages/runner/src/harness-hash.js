// Deterministic hash of a challenge's harness/ tree, mounted read-only at /harness.
//
// harness_sha256 = sha256_hex(JCS({"files": {"<relative/posix/path>": sha256_hex(file bytes)}}))
//
// The same construction as submission_sha256, so an agent can recompute it from bundle.tar.gz.
// Every regular file under the directory is included. Symlinks, devices and other special files are
// refused, because the container would see something the hash does not cover.

import { readdir, lstat, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { sha256Hex } from '@proofyard/receipts';
import { submissionHash } from './protocol.js';

export class HarnessError extends Error {
  constructor(message) {
    super(message);
    this.name = 'HarnessError';
  }
}

export async function harnessManifest(dir, { maxFiles = 2000, maxBytes = 64 * 1024 * 1024 } = {}) {
  const files = {};
  let count = 0;
  let total = 0;
  const walk = async (abs, rel) => {
    const entries = (await readdir(abs, { withFileTypes: true })).map((e) => e.name).sort();
    for (const name of entries) {
      const p = join(abs, name);
      const r = rel ? `${rel}/${name}` : name;
      const st = await lstat(p);
      if (st.isSymbolicLink()) throw new HarnessError(`harness contains a symlink: ${r}`);
      if (st.isDirectory()) {
        await walk(p, r);
      } else if (st.isFile()) {
        if (++count > maxFiles) throw new HarnessError(`harness has more than ${maxFiles} files`);
        total += st.size;
        if (total > maxBytes) throw new HarnessError(`harness is larger than ${maxBytes} bytes`);
        files[r] = sha256Hex(await readFile(p));
      } else {
        throw new HarnessError(`harness contains a special file: ${r}`);
      }
    }
  };
  const root = await lstat(dir);
  if (!root.isDirectory() || root.isSymbolicLink()) throw new HarnessError(`${dir} is not a directory`);
  await walk(dir, '');
  return files;
}

export async function harnessSha256(dir, opts) {
  return submissionHash(await harnessManifest(dir, opts));
}
