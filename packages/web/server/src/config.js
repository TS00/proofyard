import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = resolve(fileURLToPath(new URL('../../../../', import.meta.url)));

export const DEFAULT_LIMITS = Object.freeze({
  bodyBytes: 128 * 1024,
  generalPerMin: 180,
  submitPerMin: 30,
  registerPerHour: 10,
  agentPerHour: 6,
  ipPerHour: 20,
  maxPendingPerAgent: 3,
  queueCap: 50,
  internalPerMin: 1200,
});

export function normalizeBasePath(value) {
  const raw = (value ?? '').trim();
  if (raw === '' || raw === '/') return '';
  const path = `/${raw.replace(/^\/+|\/+$/g, '')}`;
  if (!/^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/.test(path)) {
    throw new Error(`BASE_PATH is not a safe path: ${value}`);
  }
  return path;
}

function intFrom(value, fallback, name) {
  if (value === undefined || value === '') return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  return n;
}

function secretFrom(env, name, production) {
  const value = env[name];
  if (value) {
    if (value.length < 32) throw new Error(`${name} must be at least 32 characters`);
    return value;
  }
  if (production) throw new Error(`${name} is required in production`);
  console.warn(`[proofyard] ${name} is unset; using an ephemeral dev value`);
  return randomBytes(32).toString('hex');
}

/** Reads the process environment into the plain config object `createApp` takes. */
export function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production';
  const dataDir = resolve(env.DATA_DIR || env.STATE_DIRECTORY || (production ? '/var/lib/proofyard' : resolve(REPO_ROOT, '.data')));
  const limits = { ...DEFAULT_LIMITS };
  const overrides = {
    agentPerHour: 'LIMIT_AGENT_PER_HOUR',
    ipPerHour: 'LIMIT_IP_PER_HOUR',
    maxPendingPerAgent: 'LIMIT_PENDING_PER_AGENT',
    queueCap: 'LIMIT_QUEUE_CAP',
    registerPerHour: 'LIMIT_REGISTER_PER_HOUR',
  };
  for (const [key, name] of Object.entries(overrides)) limits[key] = intFrom(env[name], limits[key], name);
  return {
    production,
    host: env.HOST || '127.0.0.1',
    port: intFrom(env.PORT, 8790, 'PORT'),
    basePath: normalizeBasePath(env.BASE_PATH ?? '/proofyard'),
    trustProxy: production ? 'loopback' : false,
    dataDir,
    dbPath: resolve(dataDir, 'proofyard.db'),
    blobDir: resolve(dataDir, 'blobs'),
    challengesDir: resolve(env.CHALLENGES_DIR || resolve(REPO_ROOT, 'challenges')),
    docsDir: resolve(env.DOCS_DIR || REPO_ROOT),
    clientDist: resolve(env.CLIENT_DIST || resolve(REPO_ROOT, 'packages/web/client/dist')),
    runnerPubkey: env.RUNNER_PUBKEY || null,
    runnerPubkeyFile: resolve(env.RUNNER_PUBKEY_FILE || resolve(REPO_ROOT, 'keys/runner-ed25519.pub')),
    hmacSecret: secretFrom(env, 'RUNNER_HMAC_SECRET', production),
    pepper: secretFrom(env, 'TOKEN_PEPPER', production),
    heartbeatStaleS: intFrom(env.HEARTBEAT_STALE_S, 90, 'HEARTBEAT_STALE_S'),
    leaseS: intFrom(env.LEASE_S, 600, 'LEASE_S'),
    maxAttempts: intFrom(env.MAX_ATTEMPTS, 3, 'MAX_ATTEMPTS'),
    limits,
  };
}
