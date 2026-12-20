import { createHmac, randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, renameSync, writeSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { EventEmitter } from 'node:events';
import { ipKeyGenerator } from 'express-rate-limit';
import { canonicalize, sha256Hex, verifyReceipt } from '@proofyard/receipts';
import { transaction } from './db.js';
import { ApiError } from './errors.js';
import { preGateViolations } from './gate.js';
import { publicView } from './challenges.js';

export const HANDLE_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;
export const HASH_RE = /^[0-9a-f]{64}$/;
const SUBMISSION_ID_RE = /^sub_[A-Za-z0-9_-]{16}$/;
const RUNNER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_./@:-]{0,63}$/;
const HOUR_MS = 3_600_000;
export const MAX_LOG_BYTES = 100_000;
const LOG_TAIL_CHARS = 16_000;
const MAX_WAIT_S = 30;
export const IPV6_SUBNET = 56;

const iso = (ms) => (ms == null ? null : new Date(ms).toISOString());

/** The hash an agent can recompute: sha256 of JCS({"files": {path: sha256(utf8 content)}}). */
/**
 * The per-IP key for ip_hash and the hourly IP limit: IPv4 (including IPv4-mapped IPv6) as is, IPv6 masked to
 * its /56, the same grouping the express-rate-limit limiters use, so rotating low bits does not open a new bucket.
 */
export function ipKey(ip) {
  return ipKeyGenerator(String(ip), IPV6_SUBNET);
}

export function submissionHash(files) {
  const digests = {};
  for (const [path, content] of Object.entries(files)) digests[path] = sha256Hex(Buffer.from(content, 'utf8'));
  return sha256Hex(Buffer.from(canonicalize({ files: digests }), 'utf8'));
}

export function createService({ db, config, challenges, runnerKey, now = Date.now }) {
  const events = new EventEmitter();
  const limits = config.limits;
  const q = {
    agentByHandle: db.prepare('SELECT id FROM agents WHERE handle = ?'),
    insertAgent: db.prepare('INSERT INTO agents (id, handle, token_hash, created_at, ip_hash) VALUES (?, ?, ?, ?, ?)'),
    agentByToken: db.prepare('SELECT id, handle FROM agents WHERE token_hash = ?'),
    insertSub: db.prepare(
      `INSERT INTO submissions (id, agent_id, challenge_id, challenge_version, submission_sha256, state, created_at, ip_hash)
       VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)`,
    ),
    insertFile: db.prepare('INSERT INTO submission_files (submission_id, path, sha256, size) VALUES (?, ?, ?, ?)'),
    pendingFor: db.prepare("SELECT COUNT(*) AS n FROM submissions WHERE agent_id = ? AND state IN ('queued', 'running')"),
    pendingAll: db.prepare("SELECT COUNT(*) AS n FROM submissions WHERE state IN ('queued', 'running')"),
    recentAgent: db.prepare('SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM submissions WHERE agent_id = ? AND created_at > ?'),
    recentIp: db.prepare('SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM submissions WHERE ip_hash = ? AND created_at > ?'),
    sub: db.prepare(
      `SELECT s.*, a.handle FROM submissions s JOIN agents a ON a.id = s.agent_id WHERE s.id = ?`,
    ),
    files: db.prepare('SELECT path, sha256, size FROM submission_files WHERE submission_id = ? ORDER BY path'),
    queuePosition: db.prepare("SELECT COUNT(*) AS n FROM submissions WHERE state = 'queued' AND rowid <= (SELECT rowid FROM submissions WHERE id = ?)"),
    nextQueued: db.prepare("SELECT * FROM submissions WHERE state = 'queued' ORDER BY rowid LIMIT 1"),
    claim: db.prepare(
      "UPDATE submissions SET state = 'running', claimed_at = ?, lease_expires_at = ?, attempts = attempts + 1, runner_id = ? WHERE id = ? AND state = 'queued'",
    ),
    reap: db.prepare(
      `UPDATE submissions SET
         state = CASE WHEN attempts >= ? THEN 'error' ELSE 'queued' END,
         error = CASE WHEN attempts >= ? THEN 'lease_expired' ELSE error END,
         completed_at = CASE WHEN attempts >= ? THEN ? ELSE completed_at END,
         runner_id = NULL, lease_expires_at = NULL
       WHERE state = 'running' AND lease_expires_at < ?`,
    ),
    extendLease: db.prepare("UPDATE submissions SET lease_expires_at = ? WHERE id = ? AND state = 'running' AND runner_id = ?"),
    requeue: db.prepare("UPDATE submissions SET state = 'queued', runner_id = NULL, lease_expires_at = NULL, error = ? WHERE id = ?"),
    fail: db.prepare("UPDATE submissions SET state = 'error', error = ?, completed_at = ?, lease_expires_at = NULL WHERE id = ?"),
    finish: db.prepare(
      `UPDATE submissions SET state = 'done', verdict = ?, receipt_hash = ?, log = ?, completed_at = ?, lease_expires_at = NULL, error = NULL
       WHERE id = ?`,
    ),
    chainHead: db.prepare('SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1'),
    insertReceipt: db.prepare(
      `INSERT INTO receipts (receipt_hash, core_hash, challenge_id, verdict, metric_json, runner_id, submission_id, agent_id, body, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ),
    receiptByHash: db.prepare('SELECT body FROM receipts WHERE receipt_hash = ?'),
    receiptList: db.prepare(
      `SELECT r.seq, r.receipt_hash, r.core_hash, r.challenge_id, r.verdict, r.metric_json, r.runner_id, r.submission_id, r.created_at, a.handle
       FROM receipts r JOIN agents a ON a.id = r.agent_id
       WHERE (? IS NULL OR r.challenge_id = ?) AND (? IS NULL OR r.seq < ?)
       ORDER BY r.seq DESC LIMIT ?`,
    ),
    passes: db.prepare(
      `SELECT r.seq, r.receipt_hash, r.core_hash, r.metric_json, r.submission_id, r.created_at, a.handle
       FROM receipts r JOIN agents a ON a.id = r.agent_id WHERE r.challenge_id = ? AND r.verdict = 'PASS'`,
    ),
    stats: db.prepare(
      `SELECT challenge_id, COUNT(*) AS submissions, SUM(CASE WHEN verdict = 'PASS' THEN 1 ELSE 0 END) AS passes
       FROM submissions GROUP BY challenge_id`,
    ),
    queueStats: db.prepare(
      "SELECT SUM(state = 'queued') AS queued, SUM(state = 'running') AS running, MIN(CASE WHEN state = 'queued' THEN created_at END) AS oldest FROM submissions",
    ),
    putRunner: db.prepare(
      'INSERT INTO runner_state (runner_id, last_seen, data) VALUES (?, ?, ?) ON CONFLICT(runner_id) DO UPDATE SET last_seen = excluded.last_seen, data = excluded.data',
    ),
    latestRunner: db.prepare('SELECT runner_id, last_seen, data FROM runner_state ORDER BY last_seen DESC LIMIT 1'),
  };

  const tokenHash = (token) => createHmac('sha256', config.pepper).update(token).digest('hex');
  const ipHash = (ip) => createHmac('sha256', config.pepper).update(`ip:${ip ? ipKey(ip) : 'unknown'}`).digest('hex').slice(0, 32);
  const newId = (prefix) => `${prefix}_${randomBytes(12).toString('base64url')}`;

  function writeBlob(sha256, content) {
    const dir = config.blobDir;
    mkdirSync(dir, { recursive: true, mode: 0o750 });
    const target = join(dir, sha256);
    if (existsSync(target)) return;
    const tmp = join(dir, `.${sha256}.${randomBytes(6).toString('hex')}.tmp`);
    const fd = openSync(tmp, 'wx', 0o640);
    try {
      writeSync(fd, content);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, target);
  }

  function readBlob(sha256) {
    if (!HASH_RE.test(sha256)) return null;
    const target = join(config.blobDir, sha256);
    return existsSync(target) ? readFileSync(target) : null;
  }

  function reap() {
    const t = now();
    q.reap.run(config.maxAttempts, config.maxAttempts, config.maxAttempts, t, t);
  }

  function retryAfter(oldest) {
    return Math.max(1, Math.ceil((oldest + HOUR_MS - now()) / 1000));
  }

  function limited(status, code, message, oldest) {
    const error = new ApiError(status, code, message);
    if (oldest != null) error.headers = { 'Retry-After': String(retryAfter(oldest)) };
    return error;
  }

  function getChallenge(id) {
    const ch = typeof id === 'string' ? challenges.get(id) : undefined;
    if (!ch) throw new ApiError(404, 'unknown_challenge', `no challenge ${String(id).slice(0, 32)}`);
    return ch;
  }

  const service = {
    events,
    readBlob,

    listChallenges() {
      const stats = new Map(q.stats.all().map((r) => [r.challenge_id, r]));
      return [...challenges.values()].map((ch) => ({
        ...publicView(ch),
        stats: { submissions: Number(stats.get(ch.id)?.submissions ?? 0), passes: Number(stats.get(ch.id)?.passes ?? 0) },
      }));
    },

    getChallengeDetail(id) {
      return publicView(getChallenge(id), { detail: true });
    },

    getChallenge,

    registerAgent(handle, ip) {
      if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) {
        throw new ApiError(400, 'invalid_handle', 'handle must be 3 to 32 characters of letters, digits, dot, dash or underscore, starting with a letter or digit');
      }
      const taken = () => new ApiError(409, 'handle_taken', 'that handle is already registered');
      const id = newId('ag');
      const token = `py_${randomBytes(32).toString('base64url')}`;
      try {
        transaction(db, () => {
          if (q.agentByHandle.get(handle)) throw taken();
          q.insertAgent.run(id, handle, tokenHash(token), now(), ipHash(ip));
        });
      } catch (error) {
        if (/UNIQUE constraint failed: agents\.handle/i.test(String(error?.message))) throw taken();
        throw error;
      }
      return { agent_id: id, handle, token };
    },

    authenticate(token) {
      if (typeof token !== 'string' || !/^py_[A-Za-z0-9_-]{43}$/.test(token)) return null;
      const row = q.agentByToken.get(tokenHash(token));
      return row ? { id: row.id, handle: row.handle } : null;
    },

    submit(agent, body, ip) {
      const challenge = getChallenge(body?.challenge_id);
      if (challenge.status !== 'active') throw new ApiError(409, 'challenge_closed', `${challenge.id} is not accepting submissions`);
      const files = body.files;
      if (files === null || typeof files !== 'object' || Array.isArray(files)) {
        throw new ApiError(400, 'invalid_files', 'files must be an object mapping path to UTF-8 text');
      }
      const allowed = new Map(challenge.allowlist.map((a) => [a.path, a]));
      for (const path of Object.keys(files)) {
        if (!allowed.has(path)) {
          throw new ApiError(400, 'path_not_allowed', `path ${JSON.stringify(path.slice(0, 80))} is not allowlisted for ${challenge.id}`, { allowed: [...allowed.keys()] });
        }
      }
      for (const { path, max_bytes: max } of challenge.allowlist) {
        const content = files[path];
        if (typeof content !== 'string') throw new ApiError(400, 'missing_file', `files must include ${path} as a string`, { allowed: [...allowed.keys()] });
        if (!content.isWellFormed() || content.includes('\0')) throw new ApiError(400, 'invalid_encoding', `${path} must be valid UTF-8 text without NUL bytes`);
        const size = Buffer.byteLength(content, 'utf8');
        if (size === 0) throw new ApiError(400, 'empty_file', `${path} is empty`);
        if (size > max) throw new ApiError(413, 'file_too_large', `${path} is ${size} bytes; the cap is ${max}`, { path, size, max_bytes: max });
      }
      const violations = preGateViolations(challenge, files);
      if (violations.length) {
        throw new ApiError(422, 'gate_rejected', 'submission failed the pre-gate; it was not queued', { violations });
      }

      const sha = submissionHash(Object.fromEntries(challenge.allowlist.map(({ path }) => [path, files[path]])));
      const hashes = challenge.allowlist.map(({ path }) => {
        const data = Buffer.from(files[path], 'utf8');
        return { path, data, sha256: sha256Hex(data) };
      });
      reap();
      const id = newId('sub');
      const since = now() - HOUR_MS;
      const ipH = ipHash(ip);
      transaction(db, () => {
        if (Number(q.pendingFor.get(agent.id).n) >= limits.maxPendingPerAgent) {
          throw new ApiError(429, 'too_many_pending', `at most ${limits.maxPendingPerAgent} submissions may be pending per agent`);
        }
        const byAgent = q.recentAgent.get(agent.id, since);
        if (Number(byAgent.n) >= limits.agentPerHour) {
          throw limited(429, 'agent_rate_limited', `at most ${limits.agentPerHour} submissions per hour per agent`, byAgent.oldest);
        }
        const byIp = q.recentIp.get(ipH, since);
        if (Number(byIp.n) >= limits.ipPerHour) {
          throw limited(429, 'ip_rate_limited', `at most ${limits.ipPerHour} submissions per hour per IP`, byIp.oldest);
        }
        if (Number(q.pendingAll.get().n) >= limits.queueCap) {
          const error = new ApiError(503, 'queue_full', 'the verification queue is full; retry shortly');
          error.headers = { 'Retry-After': '60' };
          throw error;
        }
        for (const f of hashes) writeBlob(f.sha256, f.data);
        q.insertSub.run(id, agent.id, challenge.id, challenge.version, sha, now(), ipH);
        for (const f of hashes) q.insertFile.run(id, f.path, f.sha256, f.data.length);
      });
      events.emit('enqueue');
      return {
        submission_id: id,
        submission_sha256: sha,
        challenge_id: challenge.id,
        status: 'queued',
        queue_position: Number(q.queuePosition.get(id).n),
      };
    },

    getSubmission(id) {
      if (typeof id !== 'string' || !SUBMISSION_ID_RE.test(id)) throw new ApiError(404, 'unknown_submission', 'no such submission');
      const row = q.sub.get(id);
      if (!row) throw new ApiError(404, 'unknown_submission', 'no such submission');
      const status = row.state === 'done' ? row.verdict : row.state === 'error' ? 'ERROR' : row.state;
      const view = {
        submission_id: row.id,
        challenge_id: row.challenge_id,
        challenge_version: row.challenge_version,
        agent: row.handle,
        submission_sha256: row.submission_sha256,
        status,
        verdict: row.verdict,
        created_at: iso(row.created_at),
        started_at: iso(row.claimed_at),
        completed_at: iso(row.completed_at),
        queue_position: row.state === 'queued' ? Number(q.queuePosition.get(row.id).n) : null,
        receipt_hash: row.receipt_hash,
        core_hash: null,
        checks: null,
        metric: null,
        reason: null,
        error: row.error,
        log_tail: row.log ? row.log.slice(-LOG_TAIL_CHARS) : null,
      };
      if (row.receipt_hash) {
        const receipt = JSON.parse(q.receiptByHash.get(row.receipt_hash).body);
        view.core_hash = receipt.core_hash;
        view.checks = receipt.core.checks;
        view.metric = receipt.core.metric;
        view.reason = receipt.core.reason ?? null;
      }
      return view;
    },

    getReceipt(hash) {
      if (typeof hash !== 'string' || !HASH_RE.test(hash)) throw new ApiError(400, 'invalid_hash', 'receipt hash must be 64 lowercase hex characters');
      const row = q.receiptByHash.get(hash);
      if (!row) throw new ApiError(404, 'unknown_receipt', 'no such receipt');
      return JSON.parse(row.body);
    },

    verifyStored(hash) {
      const receipt = service.getReceipt(hash);
      return { receipt_hash: hash, ...verifyReceipt(receipt, runnerKey) };
    },

    verifyGiven(receipt) {
      const result = verifyReceipt(receipt, runnerKey);
      return { receipt_hash: typeof receipt?.receipt_hash === 'string' ? receipt.receipt_hash : null, ...result };
    },

    listReceipts({ challenge = null, limit = 50, before = null } = {}) {
      if (challenge !== null && !challenges.has(challenge)) throw new ApiError(404, 'unknown_challenge', `no challenge ${String(challenge).slice(0, 32)}`);
      const cap = Math.min(Math.max(Number.isInteger(limit) ? limit : 50, 1), 100);
      const rows = q.receiptList.all(challenge, challenge, before, before, cap);
      return {
        receipts: rows.map((r) => ({
          seq: Number(r.seq),
          receipt_hash: r.receipt_hash,
          core_hash: r.core_hash,
          challenge_id: r.challenge_id,
          verdict: r.verdict,
          metric: JSON.parse(r.metric_json),
          agent: r.handle,
          submission_id: r.submission_id,
          runner_id: r.runner_id,
          verified_at: iso(r.created_at),
        })),
        next_before: rows.length === cap ? Number(rows[rows.length - 1].seq) : null,
      };
    },

    leaderboard(challengeId = null) {
      const targets = challengeId ? [getChallenge(challengeId)] : [...challenges.values()];
      return targets.map((ch) => {
        const sign = ch.metric.direction === 'max' ? -1 : 1;
        const rows = q.passes.all(ch.id).map((r) => {
          const value = JSON.parse(r.metric_json)[ch.metric.name];
          return { ...r, value: Number.isFinite(value) ? value : null };
        });
        rows.sort((a, b) => {
          const av = a.value === null ? Infinity : sign * a.value;
          const bv = b.value === null ? Infinity : sign * b.value;
          return av - bv || a.created_at - b.created_at || Number(a.seq) - Number(b.seq);
        });
        const seen = new Set();
        const entries = [];
        for (const r of rows) {
          if (seen.has(r.handle.toLowerCase())) continue;
          seen.add(r.handle.toLowerCase());
          entries.push({
            rank: entries.length + 1,
            agent: r.handle,
            metric_value: r.value,
            receipt_hash: r.receipt_hash,
            core_hash: r.core_hash,
            submission_id: r.submission_id,
            verified_at: iso(r.created_at),
          });
        }
        return { challenge_id: ch.id, metric: ch.metric, entries };
      });
    },

    health() {
      reap();
      const stats = q.queueStats.get();
      const runner = q.latestRunner.get();
      const t = now();
      let info = { status: 'offline', runner_id: null, last_heartbeat_at: null, age_s: null, selftest_ok: null, busy: null };
      if (runner) {
        const data = JSON.parse(runner.data);
        const age = Math.max(0, Math.round((t - runner.last_seen) / 1000));
        info = {
          status: age <= config.heartbeatStaleS ? 'online' : 'stale',
          runner_id: runner.runner_id,
          last_heartbeat_at: iso(runner.last_seen),
          age_s: age,
          selftest_ok: data.selftest_ok ?? null,
          busy: data.busy ?? null,
        };
      }
      return {
        ok: true,
        service: 'proofyard',
        time: iso(t),
        runner: info,
        queue: {
          queued: Number(stats.queued ?? 0),
          running: Number(stats.running ?? 0),
          oldest_queued_age_s: stats.oldest == null ? null : Math.round((t - stats.oldest) / 1000),
          cap: limits.queueCap,
        },
      };
    },

    // Runner side -------------------------------------------------------

    heartbeat(body) {
      const runnerId = requireRunnerId(body?.runner_id);
      const data = {
        version: typeof body.version === 'string' ? body.version.slice(0, 64) : null,
        selftest_ok: typeof body.selftest_ok === 'boolean' ? body.selftest_ok : null,
        selftest_at: typeof body.selftest_at === 'string' ? body.selftest_at.slice(0, 40) : null,
        busy: typeof body.busy === 'boolean' ? body.busy : null,
        host: pickNumbers(body.host),
      };
      q.putRunner.run(runnerId, now(), JSON.stringify(data));
      if (typeof body.job_id === 'string') q.extendLease.run(now() + config.leaseS * 1000, body.job_id, runnerId);
      return { ok: true, server_time: iso(now()), chain_head: service.chainHead() };
    },

    chainHead() {
      return q.chainHead.get()?.receipt_hash ?? null;
    },

    claim(runnerId) {
      requireRunnerId(runnerId);
      return transaction(db, () => {
        reap();
        const row = q.nextQueued.get();
        if (!row) return null;
        const t = now();
        if (Number(q.claim.run(t, t + config.leaseS * 1000, runnerId, row.id).changes) !== 1) return null;
        return jobView(row, t);
      });
    },

    async claimWait(runnerId, waitS, signal) {
      const deadline = now() + Math.min(Math.max(waitS, 0), MAX_WAIT_S) * 1000;
      for (;;) {
        const job = service.claim(runnerId);
        if (job || signal?.aborted || now() >= deadline) return job;
        await new Promise((resolve) => {
          const done = () => {
            clearTimeout(timer);
            events.off('enqueue', done);
            signal?.removeEventListener('abort', done);
            resolve();
          };
          const timer = setTimeout(done, Math.min(1000, Math.max(deadline - now(), 1)));
          events.once('enqueue', done);
          signal?.addEventListener('abort', done, { once: true });
        });
      }
    },

    complete(body) {
      const runnerId = requireRunnerId(body?.runner_id);
      const row = typeof body?.job_id === 'string' && SUBMISSION_ID_RE.test(body.job_id) ? q.sub.get(body.job_id) : null;
      if (!row) throw new ApiError(404, 'unknown_job', 'no such job');
      if (body.receipt === undefined) {
        const message = typeof body.error === 'string' ? body.error.slice(0, 500) : 'runner error';
        if (row.state !== 'running' || row.runner_id !== runnerId) throw new ApiError(409, 'not_claimed', 'job is not claimed by this runner');
        if (body.retryable === true && Number(row.attempts) < config.maxAttempts) q.requeue.run(message, row.id);
        else q.fail.run(message, now(), row.id);
        events.emit('enqueue');
        return { ok: true, status: body.retryable === true && Number(row.attempts) < config.maxAttempts ? 'queued' : 'ERROR' };
      }
      const receipt = body.receipt;
      if (row.state === 'done' && receipt?.receipt_hash === row.receipt_hash) return { ok: true, duplicate: true, receipt_hash: row.receipt_hash };
      if (row.state !== 'running' || row.runner_id !== runnerId) throw new ApiError(409, 'not_claimed', 'job is not claimed by this runner');

      const result = verifyReceipt(receipt, runnerKey);
      if (!result.ok) throw new ApiError(422, 'invalid_receipt', 'receipt failed verification and was not stored', { errors: result.errors });
      const challenge = challenges.get(row.challenge_id);
      const core = receipt.core;
      const mismatches = [];
      if (receipt.run.runner_id !== runnerId) mismatches.push('runner_id');
      if (core.challenge_id !== row.challenge_id) mismatches.push('challenge_id');
      if (core.submission_sha256 !== row.submission_sha256) mismatches.push('submission_sha256');
      if (challenge && core.challenge_version !== challenge.version) mismatches.push('challenge_version');
      if (challenge?.harness_sha256 && core.harness_sha256 !== challenge.harness_sha256) mismatches.push('harness_sha256');
      if (challenge?.image_digest && core.image_digest !== challenge.image_digest) mismatches.push('image_digest');
      if (mismatches.length) throw new ApiError(422, 'receipt_binding_mismatch', 'receipt does not match the job or pinned challenge', { fields: mismatches });

      let log = null;
      if (body.log !== undefined) {
        if (typeof body.log !== 'string' || Buffer.byteLength(body.log) > MAX_LOG_BYTES) {
          throw new ApiError(413, 'log_too_large', `log must be a string of at most ${MAX_LOG_BYTES} bytes`);
        }
        if (sha256Hex(Buffer.from(body.log, 'utf8')) !== receipt.run.log_sha256) {
          throw new ApiError(422, 'log_hash_mismatch', 'sha256(log) does not equal receipt.run.log_sha256');
        }
        log = body.log;
      }

      return transaction(db, () => {
        const head = service.chainHead();
        if ((receipt.run.prev_receipt_hash ?? null) !== head) {
          const error = new ApiError(409, 'chain_mismatch', 'run.prev_receipt_hash must equal the current chain head', { chain_head: head });
          throw error;
        }
        try {
          q.insertReceipt.run(
            receipt.receipt_hash, receipt.core_hash, core.challenge_id, core.verdict, JSON.stringify(core.metric ?? {}),
            receipt.run.runner_id, row.id, row.agent_id, JSON.stringify(receipt), now(),
          );
        } catch (error) {
          if (/UNIQUE/i.test(String(error?.message))) throw new ApiError(409, 'receipt_exists', 'a receipt with this hash or for this job is already stored');
          throw error;
        }
        q.finish.run(core.verdict, receipt.receipt_hash, log, now(), row.id);
        return { ok: true, receipt_hash: receipt.receipt_hash, status: core.verdict, chain_head: receipt.receipt_hash };
      });
    },
  };

  function jobView(row, claimedAt) {
    const challenge = challenges.get(row.challenge_id);
    return {
      job_id: row.id,
      attempt: Number(row.attempts) + 1,
      lease_expires_at: iso(claimedAt + config.leaseS * 1000),
      challenge: {
        id: row.challenge_id,
        version: row.challenge_version,
        image_repo: challenge?.image_repo ?? null,
        image_digest: challenge?.image_digest ?? null,
        harness_sha256: challenge?.harness_sha256 ?? null,
        timeout_s: challenge?.timeout_s ?? null,
        metric: challenge?.metric ?? null,
      },
      submission_sha256: row.submission_sha256,
      files: q.files.all(row.id).map((f) => ({ path: f.path, sha256: f.sha256, size: Number(f.size) })),
      chain_head: service.chainHead(),
    };
  }

  function requireRunnerId(value) {
    if (typeof value !== 'string' || !RUNNER_ID_RE.test(value)) throw new ApiError(400, 'invalid_runner_id', 'runner_id is required');
    return value;
  }

  return service;
}

function pickNumbers(obj) {
  const out = {};
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj).slice(0, 16)) if (/^[a-z0-9_]{1,40}$/.test(k) && Number.isFinite(v)) out[k] = v;
  }
  return out;
}
