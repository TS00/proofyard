// Service-level races and keys: atomic job claim, race-safe agent registration, and the IPv6 /56 IP key.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { DEFAULT_LIMITS } from '../src/config.js';
import { openDatabase } from '../src/db.js';
import { createService, ipKey } from '../src/service.js';

const PEPPER = 'test-pepper-0123456789abcdef0123456789abcd';

function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'proofyard-service-'));
  const config = { pepper: PEPPER, limits: { ...DEFAULT_LIMITS }, blobDir: join(dir, 'blobs'), maxAttempts: 3, leaseS: 600, heartbeatStaleS: 90 };
  const dbPath = join(dir, 'proofyard.db');
  const db = openDatabase(dbPath);
  return { dir, config, dbPath, db, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function enqueue(db, n) {
  db.prepare("INSERT OR IGNORE INTO agents (id, handle, token_hash, created_at) VALUES ('ag_1', 'queue-agent', 'h', 0)").run();
  const ins = db.prepare("INSERT INTO submissions (id, agent_id, challenge_id, challenge_version, submission_sha256, state, created_at) VALUES (?, 'ag_1', 'CE-001', '1.0.0', ?, 'queued', ?)");
  const ids = [];
  for (let i = 0; i < n; i++) {
    const id = `sub_${String(i).padStart(16, '0')}`;
    ins.run(id, 'a'.repeat(64), i);
    ids.push(id);
  }
  return ids;
}

/** A db whose statement for `sql` returns `get()` from `fake`, to replay the window between a read and its write. */
function withStaleRead(db, sql, fake) {
  return new Proxy(db, {
    get(target, prop) {
      if (prop === 'prepare') {
        return (text) => {
          const stmt = target.prepare(text);
          return text === sql ? { get: (...args) => fake(stmt, ...args), all: (...a) => stmt.all(...a), run: (...a) => stmt.run(...a) } : stmt;
        };
      }
      const value = target[prop];
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function runWorkers(n, workerData) {
  const start = new SharedArrayBuffer(4);
  const workers = Array.from({ length: n }, (_, i) => new Worker(new URL('./service-worker.js', import.meta.url), { workerData: { ...workerData(i), start } }));
  const results = workers.map((w) => new Promise((resolve, reject) => {
    w.once('message', resolve);
    w.once('error', reject);
  }));
  setTimeout(() => {
    Atomics.store(new Int32Array(start), 0, 1);
    Atomics.notify(new Int32Array(start), 0);
  }, 200);
  return Promise.all(results);
}

test('claim never hands out a job whose queued row was taken between the read and the update', () => {
  const s = setup();
  try {
    const [id] = enqueue(s.db, 1);
    const a = createService({ db: s.db, config: s.config, challenges: new Map(), runnerKey: null });
    const stale = s.db.prepare('SELECT * FROM submissions WHERE id = ?').get(id);
    const nextQueued = "SELECT * FROM submissions WHERE state = 'queued' ORDER BY rowid LIMIT 1";
    const b = createService({ db: withStaleRead(s.db, nextQueued, () => stale), config: s.config, challenges: new Map(), runnerKey: null });

    const first = a.claim('runner-a');
    assert.equal(first.job_id, id);
    assert.equal(b.claim('runner-b'), null, 'a stale read of an already claimed row must not be handed out again');
    const row = s.db.prepare('SELECT state, runner_id, attempts FROM submissions WHERE id = ?').get(id);
    assert.deepEqual({ ...row }, { state: 'running', runner_id: 'runner-a', attempts: 1 });
    assert.equal(a.claim('runner-a'), null);
  } finally {
    s.db.close();
    s.cleanup();
  }
});

test('concurrent claims from separate connections never hand out the same job twice', async () => {
  const s = setup();
  try {
    const ids = enqueue(s.db, 300);
    const results = await runWorkers(6, (i) => ({ dbPath: s.dbPath, config: s.config, mode: 'claim', runnerId: `runner-${i}` }));
    const claimed = results.flatMap((r) => r.claimed);
    assert.equal(new Set(claimed).size, claimed.length, 'a job was claimed twice');
    assert.deepEqual([...claimed].sort(), ids);
    const rows = s.db.prepare("SELECT COUNT(*) AS n, MAX(attempts) AS max FROM submissions WHERE state = 'running'").get();
    assert.equal(Number(rows.n), 300);
    assert.equal(Number(rows.max), 1);
  } finally {
    s.db.close();
    s.cleanup();
  }
});

test('registerAgent maps a lost UNIQUE race to 409 handle_taken, case-insensitively', () => {
  const s = setup();
  try {
    const a = createService({ db: s.db, config: s.config, challenges: new Map(), runnerKey: null });
    const b = createService({ db: withStaleRead(s.db, 'SELECT id FROM agents WHERE handle = ?', () => undefined), config: s.config, challenges: new Map(), runnerKey: null });
    a.registerAgent('Race-Handle', '192.0.2.1');
    for (const handle of ['Race-Handle', 'race-handle']) {
      assert.throws(() => b.registerAgent(handle, '192.0.2.1'), (e) => e.status === 409 && e.code === 'handle_taken', handle);
    }
    assert.equal(Number(s.db.prepare('SELECT COUNT(*) AS n FROM agents').get().n), 1);
    assert.throws(() => a.registerAgent('race-handle', '192.0.2.1'), (e) => e.status === 409 && e.code === 'handle_taken');
  } finally {
    s.db.close();
    s.cleanup();
  }
});

test('concurrent registrations of one handle yield exactly one agent and 409 for the rest', async () => {
  const s = setup();
  try {
    const results = await runWorkers(6, (i) => ({ dbPath: s.dbPath, config: s.config, mode: 'register', handle: i % 2 ? 'Shared-Handle' : 'shared-handle' }));
    assert.deepEqual(results.flatMap((r) => r.other), []);
    assert.equal(results.reduce((n, r) => n + r.registered, 0), 1);
    assert.equal(results.reduce((n, r) => n + r.taken, 0), 5);
    assert.equal(Number(s.db.prepare('SELECT COUNT(*) AS n FROM agents').get().n), 1);
  } finally {
    s.db.close();
    s.cleanup();
  }
});

test('ipKey groups IPv6 by /56 like express-rate-limit, and leaves IPv4 alone', () => {
  assert.equal(ipKey('2001:db8:abcd:1200::1'), ipKey('2001:db8:abcd:12ff:ffff:ffff:ffff:ffff'));
  assert.equal(ipKey('2001:db8:abcd:1234:5678:9abc:def0:1'), ipKey('2001:0db8:abcd:1200:0000:0000:0000:0000'));
  assert.notEqual(ipKey('2001:db8:abcd:1200::1'), ipKey('2001:db8:abcd:1300::1'));
  assert.equal(ipKey('203.0.113.7'), '203.0.113.7');
  assert.equal(ipKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.notEqual(ipKey('203.0.113.7'), ipKey('203.0.113.8'));
});

test('two IPv6 addresses in the same /56 share one ip_hash bucket; another /56 does not', () => {
  const s = setup();
  try {
    const svc = createService({ db: s.db, config: s.config, challenges: new Map(), runnerKey: null });
    svc.registerAgent('v6-one', '2001:db8:abcd:1200::1');
    svc.registerAgent('v6-two', '2001:db8:abcd:12ab:1:2:3:4');
    svc.registerAgent('v6-three', '2001:db8:abcd:1300::1');
    svc.registerAgent('v4-one', '203.0.113.7');
    svc.registerAgent('v4-mapped', '::ffff:203.0.113.7');
    const hash = (h) => s.db.prepare('SELECT ip_hash FROM agents WHERE handle = ?').get(h).ip_hash;
    assert.match(hash('v6-one'), /^[0-9a-f]{32}$/);
    assert.equal(hash('v6-one'), hash('v6-two'));
    assert.notEqual(hash('v6-one'), hash('v6-three'));
    assert.equal(hash('v4-one'), hash('v4-mapped'));
  } finally {
    s.db.close();
    s.cleanup();
  }
});
