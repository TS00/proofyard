import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  ip_hash TEXT
);
CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id),
  challenge_id TEXT NOT NULL,
  challenge_version TEXT,
  submission_sha256 TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'error')),
  verdict TEXT,
  receipt_hash TEXT,
  error TEXT,
  log TEXT,
  created_at INTEGER NOT NULL,
  claimed_at INTEGER,
  lease_expires_at INTEGER,
  completed_at INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  runner_id TEXT,
  ip_hash TEXT
);
CREATE INDEX IF NOT EXISTS submissions_state ON submissions(state);
CREATE INDEX IF NOT EXISTS submissions_agent_created ON submissions(agent_id, created_at);
CREATE INDEX IF NOT EXISTS submissions_ip_created ON submissions(ip_hash, created_at);
CREATE TABLE IF NOT EXISTS submission_files (
  submission_id TEXT NOT NULL REFERENCES submissions(id),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  PRIMARY KEY (submission_id, path)
);
CREATE TABLE IF NOT EXISTS receipts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt_hash TEXT NOT NULL UNIQUE,
  core_hash TEXT NOT NULL,
  challenge_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  metric_json TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  submission_id TEXT NOT NULL UNIQUE REFERENCES submissions(id),
  agent_id TEXT NOT NULL REFERENCES agents(id),
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_challenge ON receipts(challenge_id, seq);
CREATE TABLE IF NOT EXISTS nonces (
  nonce TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces(expires_at);
CREATE TABLE IF NOT EXISTS runner_state (
  runner_id TEXT PRIMARY KEY,
  last_seen INTEGER NOT NULL,
  data TEXT NOT NULL
);
`;

export function openDatabase(path) {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true, mode: 0o750 });
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA synchronous = NORMAL');
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec(SCHEMA);
  return db;
}

/** Runs `fn` inside BEGIN IMMEDIATE; must not be nested. */
export function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // the original error is the useful one
    }
    throw error;
  }
}
