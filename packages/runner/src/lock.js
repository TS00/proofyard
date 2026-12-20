// Single-instance lock: concurrency is exactly one job, so a second runner process must not start.
//
// The lock lives in the runner's private state_dir, never a shared directory such as /tmp, where another
// local user could pre-plant it (with a live PID) or race the stale-lock reclaim.

import { open, readFile, unlink, mkdir, lstat, chmod } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, join } from 'node:path';

export const LOCK_NAME = 'runner.lock';

export function lockPath(config) {
  return join(config.state_dir, LOCK_NAME);
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

/** Creates `dir` 0700 if needed and requires it to be a real directory owned by this uid with no group or other access. */
export async function ensurePrivateDir(dir, { uid = process.getuid?.() } = {}) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const st = await lstat(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${dir} must be a directory, not a symlink`);
  if (uid !== undefined && st.uid !== uid) throw new Error(`${dir} is owned by uid ${st.uid}, not this runner (uid ${uid}); the lock needs a private state_dir`);
  if ((st.mode & 0o077) !== 0) await chmod(dir, 0o700);
}

export async function acquireLock(path) {
  await ensurePrivateDir(dirname(path));
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fh = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      await fh.write(`${process.pid}\n`);
      await fh.close();
      return {
        release: async () => {
          await unlink(path).catch(() => {});
        },
      };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const pid = Number((await readFile(path, 'utf8').catch(() => '')).trim());
      if (Number.isInteger(pid) && pid > 0 && alive(pid)) throw new Error(`another runner holds ${path} (pid ${pid})`);
      await unlink(path).catch(() => {});
    }
  }
  throw new Error(`could not acquire ${path}`);
}
