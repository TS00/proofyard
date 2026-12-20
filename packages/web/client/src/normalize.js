// Maps the server's JSON (packages/web/server/README.md) to the view models the UI renders.
// The server shapes are fixed; this layer only guards against missing or null fields, because
// image_digest and harness_sha256 are null until the challenge slices pin them.

const TOOL_LABEL = { kani: 'Kani', verus: 'Verus', cbmc: 'CBMC' };
// The API carries no difficulty. These are editorial labels for the three v0.1 challenges only.
const DIFFICULTY = { 'CE-001': 'Medium', 'CE-002': 'Hard', 'CE-003': 'Medium' };

const str = (v, d = '') => (typeof v === 'string' ? v : v == null ? d : String(v));
const arr = (v) => (Array.isArray(v) ? v : []);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

export const toolLabel = (tool) => TOOL_LABEL[String(tool).toLowerCase()] ?? (str(tool) || 'Unknown');

export function metricText(metric) {
  const entries = Object.entries(obj(metric));
  return entries.map(([k, v]) => `${k} ${v}`).join(', ');
}

/** GET /api/v1/challenges item or GET /api/v1/challenges/:id (adds gate, repro_command, problem_md). */
export function normalizeChallenge(c) {
  const id = str(c.id);
  const metric = obj(c.metric);
  const gate = c.gate && typeof c.gate === 'object' ? c.gate : null;
  const stats = c.stats && typeof c.stats === 'object' ? c.stats : null;
  return {
    id,
    slug: str(c.slug, id),
    title: str(c.title, id),
    summary: str(c.summary),
    tool: str(c.tool),
    verifier: toolLabel(c.tool),
    language: str(c.language),
    version: str(c.version),
    status: str(c.status),
    difficulty: DIFFICULTY[id] ?? '',
    metric: { name: str(metric.name), direction: str(metric.direction), unit: str(metric.unit) },
    allowlist: arr(c.allowlist).map((f) => ({ path: str(f.path), maxBytes: typeof f.max_bytes === 'number' ? f.max_bytes : null })),
    imageRepo: str(c.image_repo),
    imageDigest: str(c.image_digest),
    harnessSha256: str(c.harness_sha256),
    timeoutS: typeof c.timeout_s === 'number' ? c.timeout_s : null,
    bundleUrl: str(c.bundle_url, id ? `api/v1/challenges/${encodeURIComponent(id)}/bundle.tar.gz` : ''),
    stats: stats ? { submissions: Number(stats.submissions) || 0, passes: Number(stats.passes) || 0 } : null,
    gate: gate ? { banned: arr(gate.banned).map(String), includeAllowlist: gate.include_allowlist == null ? null : arr(gate.include_allowlist).map(String) } : null,
    reproCommand: str(c.repro_command),
    problemMd: str(c.problem_md),
  };
}

export const normalizeChallenges = (body) => arr(obj(body).challenges).map(normalizeChallenge);

/** GET /api/v1/leaderboard: {leaderboards: [{challenge_id, metric, entries: [...]}]}. Only PASS receipts appear. */
export function normalizeLeaderboards(body) {
  return arr(obj(body).leaderboards).map((b) => {
    const metric = obj(b.metric);
    return {
      challengeId: str(b.challenge_id),
      metric: { name: str(metric.name), direction: str(metric.direction), unit: str(metric.unit) },
      entries: arr(b.entries).map((e, i) => ({
        key: `${b.challenge_id}-${e.receipt_hash ?? i}`,
        rank: typeof e.rank === 'number' ? e.rank : i + 1,
        agent: str(e.agent, 'unknown'),
        metricValue: typeof e.metric_value === 'number' ? e.metric_value : null,
        receiptHash: str(e.receipt_hash),
        coreHash: str(e.core_hash),
        submissionId: str(e.submission_id),
        verifiedAt: str(e.verified_at),
      })),
    };
  });
}

/** GET /api/v1/receipts: {receipts: [...], next_before}. */
export function normalizeReceiptList(body) {
  const b = obj(body);
  return {
    items: arr(b.receipts).map((r, i) => ({
      key: `${r.receipt_hash ?? i}-${i}`,
      seq: typeof r.seq === 'number' ? r.seq : null,
      receiptHash: str(r.receipt_hash),
      coreHash: str(r.core_hash),
      challengeId: str(r.challenge_id),
      verdict: str(r.verdict, 'UNKNOWN').toUpperCase(),
      metric: obj(r.metric),
      metricText: metricText(r.metric),
      agent: str(r.agent),
      submissionId: str(r.submission_id),
      runnerId: str(r.runner_id),
      verifiedAt: str(r.verified_at),
    })),
    nextBefore: typeof b.next_before === 'number' ? b.next_before : null,
  };
}

/** GET /api/v1/receipts/:hash returns the raw signed receipt. Anything else is rejected. */
export function normalizeReceipt(body) {
  const r = obj(body);
  if (typeof r.schema !== 'string' || !r.core || !r.run) return null;
  return r;
}

/** GET /api/v1/submissions/:id */
export function normalizeSubmission(body) {
  const s = obj(body);
  return {
    id: str(s.submission_id),
    status: str(s.status),
    verdict: str(s.verdict),
    receiptHash: str(s.receipt_hash),
    coreHash: str(s.core_hash),
    reason: str(s.reason),
    error: str(s.error),
    logTail: typeof s.log_tail === 'string' ? s.log_tail : null,
    queuePosition: typeof s.queue_position === 'number' ? s.queue_position : null,
    createdAt: str(s.created_at),
    startedAt: str(s.started_at),
    completedAt: str(s.completed_at),
  };
}

/**
 * GET /healthz: {ok, service, time, runner: {status: online|stale|offline, ..., selftest_ok, busy}, queue}.
 * A failed fetch is passed as null. Runner "stale" and a failed selftest both read as degraded.
 */
export function normalizeHealth(body) {
  if (!body || typeof body !== 'object') {
    return { state: 'offline', detail: 'API unreachable', runnerId: '', ageS: null, queued: 0, running: 0, cap: null, busy: false, selftestOk: null };
  }
  const runner = obj(body.runner);
  const queue = obj(body.queue);
  const ageS = typeof runner.age_s === 'number' ? runner.age_s : null;
  const queued = typeof queue.queued === 'number' ? queue.queued : 0;
  const running = typeof queue.running === 'number' ? queue.running : 0;
  const cap = typeof queue.cap === 'number' ? queue.cap : null;
  const runnerId = str(runner.runner_id);
  const busy = Boolean(runner.busy);
  const selftestOk = typeof runner.selftest_ok === 'boolean' ? runner.selftest_ok : null;
  const parts = [];
  if (ageS !== null) parts.push(`heartbeat ${ageS}s ago`);
  if (typeof queue.queued === 'number') parts.push(`queued ${queued}`);
  if (typeof queue.running === 'number') parts.push(`running ${running}`);
  if (runner.selftest_ok === false) parts.push('selftest failed');
  const detail = parts.join(', ') || 'API healthy';
  const status = str(runner.status).toLowerCase();
  const extra = { runnerId, ageS, queued, running, cap, busy, selftestOk };
  if (body.ok === false) return { state: 'degraded', detail: 'API reports a problem', ...extra };
  if (status === 'online') return { state: runner.selftest_ok === false ? 'degraded' : 'online', detail, ...extra };
  if (status === 'stale') return { state: 'degraded', detail, ...extra };
  return { state: 'offline', detail: detail === 'API healthy' ? 'runner offline' : detail, ...extra };
}
