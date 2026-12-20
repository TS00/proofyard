// Local receipt state. The server's chain_head is authoritative for run.prev_receipt_hash, so:
//   ReceiptChain  append-only JSON Lines mirror of every receipt the server accepted (audit copy;
//                 verifyChain() in @proofyard/receipts checks it)
//   Outbox        signed receipts not yet acknowledged, one file per job, kept across restarts so a
//                 verdict is never lost and can be re-signed onto a new chain head
//   DeadLetter    receipts the server permanently refused, kept for inspection

import { open, mkdir, readFile, writeFile, readdir, unlink, rename } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, join } from 'node:path';
import { verifyReceipt } from '@proofyard/receipts';

const TAIL_CHUNK = 64 * 1024;
const JOB_FILE_RE = /^[A-Za-z0-9_-]{1,64}$/;

export class ReceiptChain {
  constructor(path) {
    this.path = path;
  }

  async lastReceipt() {
    let fh;
    try {
      fh = await open(this.path, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
    try {
      const { size } = await fh.stat();
      let pos = size;
      let text = '';
      while (pos > 0) {
        const len = Math.min(TAIL_CHUNK, pos);
        pos -= len;
        const buf = Buffer.alloc(len);
        await fh.read(buf, 0, len, pos);
        text = buf.toString('utf8') + text;
        const trimmed = text.replace(/\n+$/, '');
        if (!trimmed) continue;
        const nl = trimmed.lastIndexOf('\n');
        if (nl >= 0 || pos === 0) return JSON.parse(trimmed.slice(nl + 1));
      }
      return null;
    } finally {
      await fh.close();
    }
  }

  async head() {
    return (await this.lastReceipt())?.receipt_hash ?? null;
  }

  /** Throws when the log tail does not verify under our key (tampered, or written by another key). */
  async assertHeadValid(publicKey) {
    const last = await this.lastReceipt();
    if (!last) return null;
    const res = verifyReceipt(last, publicKey);
    if (!res.ok) throw new Error(`local receipt log tail does not verify: ${res.errors.map((e) => e.code).join(', ')}`);
    return last.receipt_hash;
  }

  async append(receipt) {
    await mkdir(dirname(this.path), { recursive: true, mode: 0o700 });
    const fh = await open(this.path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
    try {
      await fh.write(JSON.stringify(receipt) + '\n');
      await fh.sync();
    } finally {
      await fh.close();
    }
  }
}

/** A directory of JSON files keyed by job_id, each written atomically. */
export class JobFileStore {
  constructor(dir) {
    this.dir = dir;
  }

  #file(jobId) {
    if (!JOB_FILE_RE.test(jobId)) throw new Error(`bad job id ${jobId}`);
    return join(this.dir, `${jobId}.json`);
  }

  async put(jobId, value) {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const target = this.#file(jobId);
    const tmp = `${target}.tmp`;
    await writeFile(tmp, JSON.stringify(value), { mode: 0o600 });
    const fh = await open(tmp, constants.O_RDONLY);
    await fh.sync();
    await fh.close();
    await rename(tmp, target);
  }

  async list() {
    let names;
    try {
      names = await readdir(this.dir);
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
    const out = [];
    for (const n of names.filter((x) => x.endsWith('.json')).sort()) out.push(JSON.parse(await readFile(join(this.dir, n), 'utf8')));
    return out;
  }

  async remove(jobId) {
    await unlink(this.#file(jobId)).catch((e) => {
      if (e.code !== 'ENOENT') throw e;
    });
  }
}
