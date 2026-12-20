// The runner main loop. Exactly one job at a time:
//   host guard -> flush outbox -> long-poll claim -> execute -> sign onto chain_head -> complete
// plus a heartbeat loop that reports host state and extends the current job's lease.

import { setTimeout as sleep } from 'node:timers/promises';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { buildReceipt, sha256Hex } from '@proofyard/receipts';
import { executeJob } from './job.js';
import { HttpError, isRetryable } from './client.js';
import { archName } from './verdict.js';
import { silentLogger } from './log.js';

export const RUNNER_VERSION = '0.1.0';

/** 4xx codes after which a signed receipt can never be accepted for that job. */
const PERMANENT = new Set(['not_claimed', 'receipt_exists', 'invalid_receipt', 'receipt_binding_mismatch', 'log_hash_mismatch', 'log_too_large', 'unknown_job']);

export function signResult({ core, runBase, prev, privateKey }) {
  return buildReceipt({ core, run: { ...runBase, prev_receipt_hash: prev } }, privateKey);
}

export class Runner {
  /**
   * @param {object} d
   * @param {object} d.config       loadRunnerConfig() result
   * @param {Map} d.challenges      loadChallenges() result
   * @param {ApiClient} d.client
   * @param {PodmanDriver} d.driver
   * @param {HostGuard} d.guard
   * @param {ReceiptChain} d.chain
   * @param {JobFileStore} d.outbox
   * @param {JobFileStore} d.deadLetter
   * @param {{privateKey, keyId}} d.key
   */
  constructor({ config, challenges, client, driver, guard, chain, outbox, deadLetter, key, log = silentLogger, sleepImpl = sleep, now = () => Date.now(), arch = archName() }) {
    Object.assign(this, { config, challenges, client, driver, guard, chain, outbox, deadLetter, key, log, now, arch });
    this.sleep = sleepImpl;
    this.controller = new AbortController();
    this.stopping = false;
    this.currentJobId = null;
    this.serverHead = undefined;
    this.stats = { jobs: 0, delivered: 0, errors: 0 };
    this.startedAt = now();
  }

  get signal() {
    return this.controller.signal;
  }

  async #pause(ms) {
    if (ms <= 0 || this.stopping) return;
    await this.sleep(ms, undefined, { signal: this.signal }).catch(() => {});
  }

  claimable() {
    return [...this.challenges.values()].filter((c) => !c.pending).map((c) => c.id);
  }

  /** Delivers one outbox entry. Returns 'delivered', 'rejected' (dead-lettered) or 'deferred'. */
  async deliver(entry) {
    for (let round = 0; round < 3; round++) {
      try {
        const res = await this.client.complete({ job_id: entry.job_id, receipt: entry.receipt, log: entry.log }, { signal: this.signal });
        if (!res.duplicate) await this.chain.append(entry.receipt);
        await this.outbox.remove(entry.job_id);
        this.serverHead = res.chain_head ?? entry.receipt.receipt_hash;
        this.stats.delivered++;
        this.log.info('receipt delivered', { job_id: entry.job_id, verdict: entry.receipt.core.verdict, receipt_hash: entry.receipt.receipt_hash, duplicate: Boolean(res.duplicate) });
        return 'delivered';
      } catch (e) {
        if (e instanceof HttpError && e.status === 409 && e.code === 'chain_mismatch') {
          const head = e.details?.chain_head ?? null;
          if (head !== null && !/^[0-9a-f]{64}$/.test(head)) break;
          this.log.warn('chain head moved; re-signing', { job_id: entry.job_id, chain_head: head });
          entry.receipt = signResult({ core: entry.receipt.core, runBase: entry.run_base, prev: head, privateKey: this.key.privateKey });
          await this.outbox.put(entry.job_id, entry);
          continue;
        }
        if (e instanceof HttpError && (PERMANENT.has(e.code) || (e.status >= 400 && e.status < 500 && !isRetryable(e)))) {
          this.log.error('receipt refused by server', { job_id: entry.job_id, status: e.status, code: e.code, details: e.details });
          await this.deadLetter.put(entry.job_id, { ...entry, refused: { status: e.status, code: e.code, details: e.details ?? null, at: new Date(this.now()).toISOString() } });
          await this.outbox.remove(entry.job_id);
          return 'rejected';
        }
        this.log.warn('receipt delivery deferred', { job_id: entry.job_id, error: e.message });
        return 'deferred';
      }
    }
    return 'deferred';
  }

  /** Delivers every pending receipt in job order. True when the outbox is empty afterwards. */
  async flushOutbox() {
    for (const entry of await this.outbox.list()) {
      if (this.stopping) return false;
      if ((await this.deliver(entry)) === 'deferred') return false;
    }
    return true;
  }

  async reportError(job, result) {
    this.stats.errors++;
    this.log.warn('job error', { job_id: job.job_id, code: result.code, message: result.message, retryable: result.retryable });
    try {
      await this.client.complete({ job_id: job.job_id, error: `${result.code}: ${result.message}`, retryable: result.retryable }, { signal: this.signal });
    } catch (e) {
      this.log.warn('could not report job error; the lease will expire', { job_id: job.job_id, error: e.message });
    }
  }

  /** Runs one claimed job to a delivered (or outboxed) receipt or a reported error. */
  async process(job) {
    this.currentJobId = job.job_id;
    this.stats.jobs++;
    this.log.info('job claimed', { job_id: job.job_id, challenge: job.challenge.id, attempt: job.attempt });
    try {
      const result = await executeJob({
        job,
        challenges: this.challenges,
        fetchFile: (sha, opts) => this.client.fetchBlob(sha, opts),
        driver: this.driver,
        jobsDir: join(this.config.state_dir, 'jobs'),
        signal: this.signal,
        arch: this.arch,
        cpusetCpus: this.config.cpuset_cpus,
        now: this.now,
      });
      if (result.kind === 'aborted') {
        this.log.warn('job aborted by shutdown; lease will expire', { job_id: job.job_id });
        return result;
      }
      if (result.kind === 'error') {
        await this.reportError(job, result);
        return result;
      }
      const runBase = { runner_id: this.config.runner_id, started_at: result.started_at, wall_ms: result.wall_ms, log_sha256: sha256Hex(Buffer.from(result.log, 'utf8')) };
      const localHead = await this.chain.head();
      if (job.chain_head !== localHead) this.log.warn('server chain_head differs from local log head; following the server', { server: job.chain_head, local: localHead });
      const receipt = signResult({ core: result.core, runBase, prev: job.chain_head, privateKey: this.key.privateKey });
      const entry = { job_id: job.job_id, receipt, run_base: runBase, log: result.log };
      await this.outbox.put(job.job_id, entry);
      await this.deliver(entry);
      return { kind: 'result', receipt };
    } finally {
      this.currentJobId = null;
    }
  }

  async readSelftest() {
    try {
      const s = JSON.parse(await readFile(join(this.config.state_dir, 'selftest.json'), 'utf8'));
      return { selftest_ok: s.ok === true, selftest_at: typeof s.at === 'string' ? s.at : undefined };
    } catch {
      return {};
    }
  }

  async heartbeatOnce() {
    const g = this.guard.last;
    const host = {};
    if (g?.mem_available_bytes != null) host.mem_available_bytes = g.mem_available_bytes;
    if (g?.psi_some_avg10 != null) host.psi_some_avg10 = g.psi_some_avg10;
    if (g) host.guard_ok = g.ok ? 1 : 0;
    host.jobs = this.stats.jobs;
    host.uptime_s = Math.round((this.now() - this.startedAt) / 1000);
    const body = { version: RUNNER_VERSION, busy: this.currentJobId !== null, host, ...(await this.readSelftest()) };
    if (this.currentJobId) body.job_id = this.currentJobId;
    try {
      const res = await this.client.heartbeat(body, { signal: this.signal });
      if (res && 'chain_head' in res) this.serverHead = res.chain_head;
      return res;
    } catch (e) {
      if (!this.stopping) this.log.warn('heartbeat failed', { error: e.message });
      return null;
    }
  }

  async heartbeatLoop() {
    while (!this.stopping) {
      await this.heartbeatOnce();
      await this.#pause(this.config.heartbeat_interval_s * 1000);
    }
  }

  /** One iteration of the main loop; returns what happened (for tests). */
  async tick() {
    const g = await this.guard.check();
    if (!g.ok) {
      const wait = this.guard.backoffMs();
      this.log.warn('host guard: backing off', { reason: g.reason, wait_ms: wait });
      await this.#pause(wait);
      return 'backoff';
    }
    if (!(await this.flushOutbox())) {
      await this.#pause(15_000);
      return 'outbox';
    }
    if (this.claimable().length === 0) {
      await this.#pause(60_000);
      return 'nothing-runnable';
    }
    let job;
    try {
      job = await this.client.claim({ waitS: this.config.claim_wait_s, signal: this.signal });
    } catch (e) {
      if (this.stopping) return 'stopped';
      this.log.warn('claim failed', { error: e.message, code: e.code });
      await this.#pause(10_000);
      return 'claim-error';
    }
    if (!job) return 'idle';
    await this.process(job);
    return 'job';
  }

  async run() {
    const hb = this.heartbeatLoop();
    this.log.info('runner started', { runner_id: this.config.runner_id, key_id: this.key.keyId, challenges: this.claimable(), version: RUNNER_VERSION });
    try {
      while (!this.stopping) await this.tick();
    } finally {
      this.stopping = true;
      this.controller.abort();
      await hb;
    }
  }

  /** SIGINT/SIGTERM: stop claiming, abort the long-poll and kill the running container. */
  async stop(reason = 'signal') {
    if (this.stopping) return;
    this.log.info('runner stopping', { reason, job_id: this.currentJobId });
    this.stopping = true;
    this.controller.abort();
    await this.driver.stopAll?.();
  }
}
