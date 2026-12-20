// Runner configuration: runner.json plus PROOFYARD_* environment overrides, and the challenge pins.
//
// Challenge pins come from the deployed repo's challenges/CE-NNN-*/challenge.json, shallow-merged
// over the same defaults the web server uses, and cross-checked against deploy/runner/images.json.
// The server's claim only names a challenge; the image, digest, harness and caps always come from
// these local files, so a compromised server cannot pick them.

import { readFile, readdir, lstat, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import { homedir, hostname, userInfo } from 'node:os';
import { isAbsolute, join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { GIB } from './host-guard.js';
import { SANDBOX, normalizeCpuset } from './sandbox.js';
import { CHALLENGE_ID_RE, VERSION_RE, SHA256_RE, DIGEST_RE } from './protocol.js';
import { validateRelativePath } from './submission.js';
import { harnessSha256 } from './harness-hash.js';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

const IMAGE_REPO_RE = /^[a-z0-9][a-z0-9._/:-]{0,127}$/;
const RUNNER_ID_RE = /^[A-Za-z0-9_./-]{1,64}$/;

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function expandPath(p, base = REPO_ROOT) {
  if (typeof p !== 'string' || !p) throw new ConfigError('path must be a non-empty string');
  if (p === '~' || p.startsWith('~/')) return join(homedir(), p.slice(1));
  return isAbsolute(p) ? p : resolve(base, p);
}

function num(v, name, { min, max, int = false }) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max || (int && !Number.isInteger(n))) throw new ConfigError(`${name} must be a number from ${min} to ${max}`);
  return n;
}

export const DEFAULTS = Object.freeze({
  api_base: 'https://lab.ixxa.com/proofyard',
  allow_http: false,
  hmac_secret_file: '~/.config/proofyard/hmac.secret',
  signing_key_file: '~/.config/proofyard/private.pem',
  state_dir: '~/.local/state/proofyard-runner',
  challenges_dir: 'challenges',
  images_file: 'deploy/runner/images.json',
  refs_dir: '~/proofyard-refs',
  podman: 'podman',
  cpuset_cpus: SANDBOX.cpusetCpus,
  claim_wait_s: 25,
  heartbeat_interval_s: 30,
  guard: { meminfo_path: '/proc/meminfo', psi_path: '/proc/pressure/memory', min_mem_available_gib: 4, max_psi_some_avg10: 10 },
});

const ENV_MAP = {
  PROOFYARD_API_BASE: 'api_base',
  PROOFYARD_RUNNER_ID: 'runner_id',
  PROOFYARD_HMAC_SECRET_FILE: 'hmac_secret_file',
  PROOFYARD_SIGNING_KEY: 'signing_key_file',
  PROOFYARD_STATE_DIR: 'state_dir',
  PROOFYARD_CHALLENGES_DIR: 'challenges_dir',
  PROOFYARD_IMAGES_FILE: 'images_file',
  PROOFYARD_REFS_DIR: 'refs_dir',
  PROOFYARD_PODMAN: 'podman',
  PROOFYARD_CPUSET_CPUS: 'cpuset_cpus',
};
const GUARD_ENV_MAP = {
  PROOFYARD_MEMINFO_PATH: 'meminfo_path',
  PROOFYARD_PSI_PATH: 'psi_path',
  PROOFYARD_MIN_MEM_AVAILABLE_GIB: 'min_mem_available_gib',
  PROOFYARD_MAX_PSI_SOME_AVG10: 'max_psi_some_avg10',
};

/** Loads runner.json (optional, PROOFYARD_CONFIG) and applies env overrides. Paths come back absolute. */
export async function loadRunnerConfig({ env = process.env, file = env.PROOFYARD_CONFIG } = {}) {
  let fromFile = {};
  if (file) {
    try {
      fromFile = JSON.parse(await readFile(expandPath(file), 'utf8'));
    } catch (e) {
      throw new ConfigError(`cannot read runner config ${file}: ${e.message}`);
    }
  }
  const cfg = { ...DEFAULTS, ...fromFile, guard: { ...DEFAULTS.guard, ...(fromFile.guard ?? {}) } };
  for (const [k, key] of Object.entries(ENV_MAP)) if (env[k]) cfg[key] = env[k];
  for (const [k, key] of Object.entries(GUARD_ENV_MAP)) if (env[k]) cfg.guard[key] = env[k];
  if (env.PROOFYARD_ALLOW_HTTP === '1') cfg.allow_http = true;
  cfg.runner_id ??= `${hostname().split('.')[0]}/${userInfo().username}`;
  if (!RUNNER_ID_RE.test(cfg.runner_id)) throw new ConfigError('runner_id must match ^[A-Za-z0-9_./-]{1,64}$');
  for (const k of ['hmac_secret_file', 'signing_key_file', 'state_dir', 'challenges_dir', 'images_file', 'refs_dir']) cfg[k] = expandPath(cfg[k]);
  try {
    cfg.cpuset_cpus = normalizeCpuset(cfg.cpuset_cpus);
  } catch (e) {
    throw new ConfigError(e.message);
  }
  cfg.claim_wait_s = num(cfg.claim_wait_s, 'claim_wait_s', { min: 1, max: 30, int: true });
  cfg.heartbeat_interval_s = num(cfg.heartbeat_interval_s, 'heartbeat_interval_s', { min: 5, max: 300 });
  cfg.guard = {
    meminfo_path: cfg.guard.meminfo_path,
    psi_path: cfg.guard.psi_path,
    min_mem_available_bytes: num(cfg.guard.min_mem_available_gib, 'min_mem_available_gib', { min: 0, max: 4096 }) * GIB,
    max_psi_some_avg10: num(cfg.guard.max_psi_some_avg10, 'max_psi_some_avg10', { min: 0, max: 100 }),
  };
  return cfg;
}

const KANI = 'localhost/proofyard-kani';
const VERUS = 'localhost/proofyard-verus';

/** The fields the runner needs from the web server's built-in definitions (packages/web/server/src/challenges.js). */
export const RUNNER_DEFAULTS = Object.freeze({
  'CE-001': { version: '1.0.0', image_repo: KANI, timeout_s: 120, allowlist: [{ path: 'src/lib.rs', max_bytes: 16384 }], has_native_step: true },
  'CE-002': { version: '1.0.0', image_repo: VERUS, timeout_s: 60, allowlist: [{ path: 'src/lib.rs', max_bytes: 65536 }], has_native_step: false },
  'CE-003': { version: '1.0.0', image_repo: KANI, timeout_s: 30, allowlist: [{ path: 'der.c', max_bytes: 8192 }], has_native_step: true },
});

/**
 * images.json: {"images": {"<image_repo>": {"digest": "sha256:<64 hex>", "toolchain": {slug: version}}}}.
 * The toolchain is the receipt's fallback when phase 1 never wrote result.json (timeout or crash).
 */
export async function loadImagePins(path) {
  let doc;
  try {
    doc = JSON.parse(await readFile(path, 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return new Map();
    throw new ConfigError(`cannot read image pins ${path}: ${e.message}`);
  }
  const pins = new Map();
  for (const [repo, pin] of Object.entries(doc.images ?? {})) {
    if (!IMAGE_REPO_RE.test(repo) || repo.includes('@')) throw new ConfigError(`bad image repo ${repo} in ${path}`);
    if (!DIGEST_RE.test(pin?.digest ?? '')) throw new ConfigError(`bad digest for ${repo} in ${path}`);
    const tc = pin.toolchain ?? {};
    const ok = Object.entries(tc).length >= 1 && Object.entries(tc).length <= 16 && Object.entries(tc).every(([k, v]) => /^[a-z0-9_.-]{1,64}$/.test(k) && typeof v === 'string' && v.length >= 1 && v.length <= 64);
    if (!ok) throw new ConfigError(`images.${repo}.toolchain must map 1 to 16 slugs to version strings`);
    pins.set(repo, { digest: pin.digest, toolchain: { ...tc } });
  }
  return pins;
}

/**
 * Normalizes one merged definition (S7 names, plus the aliases image and budget_s). `image` is the local
 * reference the runner executes; `image_repo` is the public name the server shows agents for local reproduction.
 */
export function normalizeChallenge(id, ch, pins = new Map()) {
  const where = `challenge ${id}`;
  if (!CHALLENGE_ID_RE.test(id)) throw new ConfigError(`${where}: bad id`);
  if (!VERSION_RE.test(ch.version ?? '')) throw new ConfigError(`${where}: bad version`);
  let repo = ch.image_repo;
  let digest = ch.image_digest ?? null;
  if (ch.image !== undefined) {
    const [r, d] = String(ch.image).split('@');
    repo = r;
    if (d !== undefined) {
      if (digest !== null && digest !== d) throw new ConfigError(`${where}: image digest and image_digest disagree`);
      digest = d;
    }
  }
  if (!IMAGE_REPO_RE.test(repo ?? '') || /:[^/]*$/.test(repo.split('/').pop())) throw new ConfigError(`${where}: image_repo must be a repository without tag`);
  const pin = pins.get(repo);
  const pinned = pin?.digest ?? null;
  if (digest === null) digest = pinned;
  if (digest !== null && !DIGEST_RE.test(digest)) throw new ConfigError(`${where}: image_digest must be sha256:<64 hex>`);
  if (digest !== null && pinned !== null && digest !== pinned) throw new ConfigError(`${where}: image_digest ${digest} differs from the images.json pin ${pinned}`);
  let timeout = ch.timeout_s;
  if (ch.budget_s !== undefined) {
    if (ch.timeout_s !== undefined && ch.timeout_s !== ch.budget_s && ch.timeout_s !== RUNNER_DEFAULTS[id]?.timeout_s) throw new ConfigError(`${where}: budget_s and timeout_s disagree`);
    timeout = ch.budget_s;
  }
  num(timeout, `${where}: timeout_s`, { min: 1, max: 3600, int: true });
  if (!Array.isArray(ch.allowlist) || ch.allowlist.length === 0) throw new ConfigError(`${where}: allowlist required`);
  const allowlist = ch.allowlist.map((a) => {
    const entry = typeof a === 'string' ? { path: a, max_bytes: 16384 } : a;
    validateRelativePath(entry.path);
    num(entry.max_bytes, `${where}: max_bytes`, { min: 1, max: 128 * 1024, int: true });
    return { path: entry.path, max_bytes: entry.max_bytes };
  });
  if (ch.harness_sha256 != null && !SHA256_RE.test(ch.harness_sha256)) throw new ConfigError(`${where}: harness_sha256 must be 64 hex or null`);
  return {
    id,
    slug: typeof ch.slug === 'string' ? ch.slug : null,
    version: ch.version,
    image: repo,
    digest,
    timeout_s: timeout,
    allowlist,
    has_native_step: ch.has_native_step === true,
    pinned_harness_sha256: ch.harness_sha256 ?? null,
    fallback_toolchain: pin?.toolchain ?? { image: repo.split('/').pop().slice(0, 64) },
  };
}

// Loads every challenge: defaults, overlaid by each challenges/CE-NNN-<slug>/challenge.json, with the
// harness tree hashed. A challenge is `pending` (never claimed) when it has no pinned digest, no harness
// with an executable `run`, or a harness whose hash differs from the pinned harness_sha256.
export async function loadChallenges({ challengesDir, imagesFile, refsDir }) {
  const pins = await loadImagePins(imagesFile);
  const dirs = new Map();
  let names = [];
  try {
    names = (await readdir(challengesDir)).sort();
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
  }
  for (const name of names) {
    const m = /^(CE-[0-9]{3})-/.exec(name);
    if (m && (await lstat(join(challengesDir, name))).isDirectory()) dirs.set(m[1], { dir: join(challengesDir, name), name });
  }
  const out = new Map();
  for (const id of [...new Set([...Object.keys(RUNNER_DEFAULTS), ...dirs.keys()])].sort()) {
    const loc = dirs.get(id);
    let overlay = {};
    if (loc) {
      try {
        overlay = JSON.parse(await readFile(join(loc.dir, 'challenge.json'), 'utf8'));
      } catch (e) {
        if (e.code !== 'ENOENT') throw new ConfigError(`${loc.dir}/challenge.json: ${e.message}`);
      }
    }
    const ch = normalizeChallenge(id, { ...RUNNER_DEFAULTS[id], ...overlay }, pins);
    ch.dir = loc?.dir ?? null;
    ch.harness_dir = loc ? join(loc.dir, 'harness') : null;
    ch.reference_dir = join(refsDir, 'challenges', id, 'reference');
    ch.pending_reason = null;
    if (!ch.digest) ch.pending_reason = 'no pinned image_digest';
    else if (!ch.harness_dir) ch.pending_reason = 'no challenge directory';
    else {
      try {
        await access(join(ch.harness_dir, 'run'), constants.X_OK);
        ch.harness_sha256 = await harnessSha256(ch.harness_dir);
        if (ch.pinned_harness_sha256 && ch.pinned_harness_sha256 !== ch.harness_sha256) {
          ch.pending_reason = `harness tree hashes to ${ch.harness_sha256}, challenge.json pins ${ch.pinned_harness_sha256}`;
        }
      } catch (e) {
        ch.pending_reason = e.code === 'ENOENT' || e.code === 'EACCES' ? 'harness/run missing or not executable' : e.message;
      }
    }
    ch.pending = ch.pending_reason !== null;
    out.set(id, ch);
  }
  return out;
}
