// Host memory guards. Reads /proc only. A job is claimed only when MemAvailable >= the floor and
// memory PSI "some avg10" is below the ceiling; otherwise the runner backs off. Missing or unparsable
// files fail closed, because claiming on a host we cannot measure is the unsafe choice.

import { readFile } from 'node:fs/promises';

export const GIB = 1024 ** 3;

export function parseMemAvailable(text) {
  const m = /^MemAvailable:\s+([0-9]+)\s+kB\s*$/m.exec(text);
  if (!m) throw new Error('MemAvailable not found in meminfo');
  return Number(m[1]) * 1024;
}

export function parsePsiSomeAvg10(text) {
  const m = /^some\s+avg10=([0-9]+(?:\.[0-9]+)?)\s/m.exec(text);
  if (!m) throw new Error('"some avg10" not found in memory pressure file');
  return Number(m[1]);
}

export class HostGuard {
  constructor({
    meminfoPath = '/proc/meminfo',
    psiPath = '/proc/pressure/memory',
    minMemAvailableBytes = 24 * GIB,
    maxPsiSomeAvg10 = 10,
    backoffBaseMs = 15_000,
    backoffMaxMs = 300_000,
    readFileImpl = readFile,
    random = Math.random,
  } = {}) {
    Object.assign(this, { meminfoPath, psiPath, minMemAvailableBytes, maxPsiSomeAvg10, backoffBaseMs, backoffMaxMs });
    this.readFile = readFileImpl;
    this.random = random;
    this.failures = 0;
    this.last = null;
  }

  /** Returns {ok, mem_available_bytes, psi_some_avg10, reason?}. Never throws. */
  async check() {
    const result = { ok: false, mem_available_bytes: null, psi_some_avg10: null };
    try {
      result.mem_available_bytes = parseMemAvailable(await this.readFile(this.meminfoPath, 'utf8'));
    } catch (e) {
      result.reason = `meminfo unreadable: ${e.message}`;
      return this.#record(result);
    }
    try {
      result.psi_some_avg10 = parsePsiSomeAvg10(await this.readFile(this.psiPath, 'utf8'));
    } catch (e) {
      result.reason = `memory PSI unreadable: ${e.message}`;
      return this.#record(result);
    }
    if (result.mem_available_bytes < this.minMemAvailableBytes) {
      result.reason = `MemAvailable ${(result.mem_available_bytes / GIB).toFixed(1)} GiB < ${(this.minMemAvailableBytes / GIB).toFixed(1)} GiB`;
    } else if (!(result.psi_some_avg10 < this.maxPsiSomeAvg10)) {
      result.reason = `memory PSI some avg10 ${result.psi_some_avg10} >= ${this.maxPsiSomeAvg10}`;
    } else {
      result.ok = true;
    }
    return this.#record(result);
  }

  #record(result) {
    this.failures = result.ok ? 0 : this.failures + 1;
    this.last = result;
    return result;
  }

  /** Delay before the next check after a failed one: exponential, capped, with 0 to 20 percent jitter. */
  backoffMs() {
    if (this.failures === 0) return 0;
    const base = Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** (this.failures - 1));
    return Math.round(base * (1 + 0.2 * this.random()));
  }
}
