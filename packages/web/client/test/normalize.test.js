import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeChallenge,
  normalizeChallenges,
  normalizeLeaderboards,
  normalizeReceiptList,
  normalizeReceipt,
  normalizeSubmission,
  normalizeHealth,
} from '../src/normalize.js';
import data from '../src/fixtures/data.json' with { type: 'json' };

const KEYS = (o) => Object.keys(o).sort();

// The exact field sets from packages/web/server/README.md. If the fixtures drift from the
// server contract, these fail before the UI does.
const CHALLENGE_LIST_KEYS = ['allowlist', 'bundle_url', 'harness_sha256', 'id', 'image_digest', 'image_repo', 'language', 'metric', 'slug', 'stats', 'status', 'summary', 'timeout_s', 'title', 'tool', 'version'];
const CHALLENGE_DETAIL_KEYS = [...CHALLENGE_LIST_KEYS.filter((k) => k !== 'stats'), 'gate', 'problem_md', 'repro_command'].sort();
const RECEIPT_LIST_KEYS = ['agent', 'challenge_id', 'core_hash', 'metric', 'receipt_hash', 'runner_id', 'seq', 'submission_id', 'verdict', 'verified_at'];
const LEADER_ENTRY_KEYS = ['agent', 'core_hash', 'metric_value', 'rank', 'receipt_hash', 'submission_id', 'verified_at'];
const SUBMISSION_KEYS = ['challenge_id', 'checks', 'completed_at', 'core_hash', 'created_at', 'error', 'log_tail', 'metric', 'queue_position', 'reason', 'receipt_hash', 'started_at', 'status', 'submission_id', 'verdict'];

test('fixtures mirror the server response shapes', () => {
  for (const c of data.challenges) assert.deepEqual(KEYS(c), CHALLENGE_LIST_KEYS.slice().sort(), c.id);
  for (const c of Object.values(data.challengeDetails)) assert.deepEqual(KEYS(c), CHALLENGE_DETAIL_KEYS, c.id);
  for (const r of data.receiptList) assert.deepEqual(KEYS(r), RECEIPT_LIST_KEYS);
  for (const b of data.leaderboards) {
    assert.deepEqual(KEYS(b), ['challenge_id', 'entries', 'metric']);
    for (const e of b.entries) assert.deepEqual(KEYS(e), LEADER_ENTRY_KEYS);
  }
  for (const s of Object.values(data.submissions)) assert.deepEqual(KEYS(s), SUBMISSION_KEYS);
  assert.deepEqual(KEYS(data.health), ['ok', 'queue', 'runner', 'service', 'time']);
  assert.deepEqual(KEYS(data.health.runner), ['age_s', 'busy', 'last_heartbeat_at', 'runner_id', 'selftest_ok', 'status']);
  assert.deepEqual(KEYS(data.health.queue), ['cap', 'oldest_queued_age_s', 'queued', 'running']);
});

test('challenge list items map tool, metric, allowlist, pins and stats', () => {
  const [c1, c2, c3] = normalizeChallenges({ challenges: data.challenges });
  assert.deepEqual([c1.verifier, c2.verifier, c3.verifier], ['Kani', 'Verus', 'CBMC']);
  assert.deepEqual(c1.metric, { name: 'unsafe_blocks', direction: 'min', unit: 'blocks' });
  assert.deepEqual(c1.allowlist, [{ path: 'src/lib.rs', maxBytes: 16384 }]);
  assert.equal(c1.timeoutS, 120);
  assert.match(c1.imageDigest, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(c1.stats, { submissions: 3, passes: 2 });
  assert.equal(c1.gate, null);
  assert.equal(c2.harnessSha256, '', 'a null pin becomes an empty string the UI shows as "not pinned yet"');
  assert.equal(c1.bundleUrl, 'api/v1/challenges/CE-001/bundle.tar.gz');
});

test('challenge detail adds gate, repro_command and problem_md', () => {
  const c = normalizeChallenge(data.challengeDetails['CE-003']);
  assert.ok(c.gate.banned.includes('__CPROVER'));
  assert.deepEqual(c.gate.includeAllowlist, ['<stdint.h>', '<stddef.h>', '<string.h>', '"der.h"']);
  assert.match(c.reproCommand, /^podman run /);
  assert.match(c.problemMd, /^# CE-003/);
  assert.equal(c.stats, null);
});

test('unknown tools and non-objects do not throw', () => {
  assert.equal(normalizeChallenge({ id: 'CE-9', tool: 'lean' }).verifier, 'lean');
  assert.deepEqual(normalizeChallenges(null), []);
  assert.deepEqual(normalizeChallenges([]), []);
  assert.deepEqual(normalizeLeaderboards('x'), []);
});

test('leaderboards keep the server order and rank', () => {
  const boards = normalizeLeaderboards({ leaderboards: data.leaderboards });
  assert.deepEqual(boards.map((b) => b.challengeId), ['CE-001', 'CE-002', 'CE-003']);
  const [b1] = boards;
  assert.deepEqual(b1.entries.map((e) => [e.rank, e.agent, e.metricValue]), [[1, 'cursor-sweep', 2], [2, 'claude-code-alpha', 3]]);
  assert.equal(b1.metric.name, 'unsafe_blocks');
  assert.match(b1.entries[0].verifiedAt, /^2026-12-20T/);
  assert.equal(normalizeLeaderboards({ leaderboards: [{ challenge_id: 'X', metric: {}, entries: [{ agent: 'a', metric_value: null }] }] })[0].entries[0].metricValue, null);
});

test('receipt list maps fields and next_before', () => {
  const { items, nextBefore } = normalizeReceiptList({ receipts: data.receiptList, next_before: 12 });
  assert.equal(items.length, 6);
  assert.deepEqual(items.map((r) => r.seq), [6, 5, 4, 3, 2, 1]);
  assert.equal(items[1].verdict, 'REJECTED');
  assert.equal(items[0].metricText, 'unsafe_blocks 2');
  assert.equal(nextBefore, 12);
  assert.equal(normalizeReceiptList({ receipts: [], next_before: null }).nextBefore, null);
});

test('receipt endpoint returns the raw receipt, anything else is rejected', () => {
  const [hash, receipt] = Object.entries(data.receipts)[0];
  assert.equal(normalizeReceipt(receipt).receipt_hash, hash);
  assert.equal(normalizeReceipt({ receipt, log: 'x' }), null, 'wrapped envelopes are not the server shape');
  assert.equal(normalizeReceipt('x'), null);
  assert.equal(normalizeReceipt(null), null);
});

test('submission view carries status, verdict and log_tail', () => {
  const s = normalizeSubmission(Object.values(data.submissions)[1]);
  assert.equal(s.status, 'FAIL');
  assert.equal(s.verdict, 'FAIL');
  assert.match(s.logTail, /model_equiv_n3 \.\.\. FAIL/);
  assert.equal(s.queuePosition, null);
  const queued = normalizeSubmission({ submission_id: 'sub_x', status: 'queued', verdict: null, log_tail: null, queue_position: 2 });
  assert.equal(queued.queuePosition, 2);
  assert.equal(queued.logTail, null);
});

test('health maps runner online, stale and offline plus selftest and API failures', () => {
  const base = data.health;
  assert.equal(normalizeHealth(base).state, 'online');
  assert.match(normalizeHealth(base).detail, /heartbeat 7s ago, queued 0, running 0/);
  assert.equal(normalizeHealth({ ...base, runner: { ...base.runner, status: 'stale', age_s: 240 } }).state, 'degraded');
  assert.equal(normalizeHealth({ ...base, runner: { ...base.runner, selftest_ok: false } }).state, 'degraded');
  assert.match(normalizeHealth({ ...base, runner: { ...base.runner, selftest_ok: false } }).detail, /selftest failed/);
  assert.equal(normalizeHealth({ ...base, runner: { status: 'offline', runner_id: null, last_heartbeat_at: null, age_s: null, selftest_ok: null, busy: null } }).state, 'offline');
  assert.equal(normalizeHealth({ ...base, ok: false }).state, 'degraded');
  assert.equal(normalizeHealth(null).state, 'offline');
  assert.equal(normalizeHealth({ ok: true }).state, 'offline', 'no runner block means no runner');
});
