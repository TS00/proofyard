// Single-instance lock: concurrency is exactly one job, so a second runner process must not start.

import { open, readFile, unlink, mkdir } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname } from 'node:path';

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

export async function acquireLock(path) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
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
