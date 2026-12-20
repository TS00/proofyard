// Rootless podman launcher. buildPodmanArgs() is the single place the sandbox flags are defined
// (plan section 3.4, plus mode=1777 on /work, which uid 1000 needs to write there). There is never
// a --device, --gpus, CDI spec, secret, or extra env or mount: the runner's HMAC secret and
// signing key stay in this process and are not in the child environment.

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';

export const SANDBOX = Object.freeze({
  memory: '6g',
  cpus: '4',
  cpusetCpus: '0-3',
  pidsLimit: '512',
  user: '1000:1000',
  workTmpfs: '/work:rw,exec,nosuid,nodev,size=1g,mode=1777',
  tmpTmpfs: '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
  env: Object.freeze(['LC_ALL=C', 'TZ=UTC', 'SOURCE_DATE_EPOCH=0', 'CARGO_NET_OFFLINE=true']),
});

const IMAGE_RE = /^[a-z0-9][a-z0-9._/:-]{0,127}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const HOST_PATH_RE = /^\/[A-Za-z0-9._/-]{1,255}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const NAME_RE = /^proofyard-[a-z0-9-]{8,80}$/;
const CPUSET_RE = /^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$/;

/** Validates and canonicalizes a Linux cpuset list (e.g. "0-3", "0,1,2,3" -> "0-3"). */
export function normalizeCpuset(spec) {
  if (typeof spec !== 'string' || spec.length === 0 || spec.length > 64 || !CPUSET_RE.test(spec)) {
    throw new Error(`bad cpuset_cpus: ${spec}`);
  }
  const cpus = new Set();
  for (const part of spec.split(',')) {
    const [aStr, bStr] = part.split('-');
    const a = Number(aStr);
    const b = bStr === undefined ? a : Number(bStr);
    if (!Number.isInteger(a) || !Number.isInteger(b) || a > b || b > 4095) {
      throw new Error(`bad cpuset_cpus: ${spec}`);
    }
    for (let i = a; i <= b; i++) {
      cpus.add(i);
      if (cpus.size > 256) throw new Error(`bad cpuset_cpus: ${spec}`);
    }
  }
  const sorted = [...cpus].sort((x, y) => x - y);
  const ranges = [];
  let start = sorted[0];
  let end = sorted[0];
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i] === end + 1) end = sorted[i];
    else {
      ranges.push(start === end ? `${start}` : `${start}-${end}`);
      start = end = sorted[i];
    }
  }
  ranges.push(start === end ? `${start}` : `${start}-${end}`);
  return ranges.join(',');
}

/** Absolute, at least three segments deep, no `..`: refuses to chown or delete anything shallow. */
export function safeJobPath(p) {
  return typeof p === 'string' && HOST_PATH_RE.test(p) && !p.split('/').includes('..') && p.split('/').filter(Boolean).length >= 3;
}

export function newContainerName(prefix = 'job') {
  return `proofyard-${prefix.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 40)}-${randomBytes(8).toString('hex')}`;
}

/**
 * Exact argv (without the podman binary) for one sandboxed container.
 * @param {object} o
 * @param {string} o.image      repository without tag, e.g. localhost/proofyard-kani
 * @param {string} o.digest     sha256:<64 hex>; the image is always referenced by digest
 * @param {number} o.timeoutS   hard wall cap enforced by conmon (--timeout)
 * @param {string} o.harnessDir host dir mounted read-only at /harness (its tree hash is harness_sha256)
 * @param {string} o.subDir     host dir mounted read-only at /submission
 * @param {string} o.outDir     host dir mounted read-write at /out
 * @param {string[]} o.command  container command, e.g. harnessCommand('verify')
 * @param {string} o.name       unique container name (fresh per run) so it can be force-removed
 * @param {string} [o.nonce]    native phase only: passed as PROOFYARD_NONCE and echoed in native-result.json
 * @param {string} [o.cpusetCpus] Linux cpuset list (default SANDBOX.cpusetCpus, e.g. '0-3')
 */
export function buildPodmanArgs({ image, digest, timeoutS, harnessDir, subDir, outDir, command, name, nonce, cpusetCpus = SANDBOX.cpusetCpus }) {
  if (!IMAGE_RE.test(image) || image.includes('@') || /:[^/]*$/.test(image.split('/').pop())) {
    throw new Error(`image must be a repository name without tag or digest: ${image}`);
  }
  if (!DIGEST_RE.test(digest)) throw new Error('digest must be sha256:<64 hex>');
  if (/^sha256:0{64}$/.test(digest)) throw new Error('refusing the all-zero placeholder digest; pin the real image digest');
  if (!Number.isInteger(timeoutS) || timeoutS < 1 || timeoutS > 3600) throw new Error('timeoutS must be an integer from 1 to 3600');
  for (const p of [harnessDir, subDir, outDir]) {
    if (typeof p !== 'string' || !HOST_PATH_RE.test(p) || p.split('/').includes('..')) throw new Error(`bad host mount path: ${p}`);
  }
  if (nonce !== undefined && !NONCE_RE.test(nonce)) throw new Error('nonce must be 32 lowercase hex characters');
  if (!NAME_RE.test(name)) throw new Error(`bad container name: ${name}`);
  if (!Array.isArray(command) || command.length === 0) throw new Error('command must be a non-empty array');
  const cpuset = normalizeCpuset(cpusetCpus);
  return [
    'run',
    '--rm',
    '--pull=never',
    '--network=none',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--read-only',
    '--tmpfs',
    SANDBOX.workTmpfs,
    '--tmpfs',
    SANDBOX.tmpTmpfs,
    `--memory=${SANDBOX.memory}`,
    `--memory-swap=${SANDBOX.memory}`,
    `--cpus=${SANDBOX.cpus}`,
    `--cpuset-cpus=${cpuset}`,
    `--pids-limit=${SANDBOX.pidsLimit}`,
    '--ulimit',
    'nofile=1024:1024',
    '--ulimit',
    'fsize=268435456',
    `--timeout=${timeoutS}`,
    '--user',
    SANDBOX.user,
    ...SANDBOX.env.flatMap((e) => ['-e', e]),
    ...(nonce === undefined ? [] : ['-e', `PROOFYARD_NONCE=${nonce}`]),
    '-v',
    `${harnessDir}:/harness:ro`,
    '-v',
    `${subDir}:/submission:ro`,
    '-v',
    `${outDir}:/out:rw`,
    `--name=${name}`,
    `${image}@${digest}`,
    ...command,
  ];
}

export const PHASES = Object.freeze(['verify', 'native']);

export function harnessCommand(phase) {
  if (!PHASES.includes(phase)) throw new Error(`unknown harness phase: ${phase}`);
  return ['/harness/run', phase];
}

export function newNonce() {
  return randomBytes(16).toString('hex');
}

const ENV_ALLOW = ['PATH', 'HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'DBUS_SESSION_BUS_ADDRESS', 'TMPDIR'];

/** Child environment for podman: an allowlist of session variables only. Anything PROOFYARD_* is dropped. */
export function sanitizedEnv(env = process.env) {
  const out = { LC_ALL: 'C' };
  for (const k of ENV_ALLOW) if (typeof env[k] === 'string' && !k.startsWith('PROOFYARD')) out[k] = env[k];
  out.PATH ??= '/usr/local/bin:/usr/bin:/bin';
  return out;
}

/** Keeps the first `headBytes` and the last `tailBytes` of a stream, with a marker for what was dropped. */
export class LogCapture {
  constructor({ headBytes = 192 * 1024, tailBytes = 64 * 1024 } = {}) {
    this.headBytes = headBytes;
    this.tailBytes = tailBytes;
    this.head = [];
    this.headLen = 0;
    this.tail = [];
    this.tailLen = 0;
    this.total = 0;
  }

  push(chunk) {
    const buf = Buffer.from(chunk);
    this.total += buf.length;
    let rest = buf;
    if (this.headLen < this.headBytes) {
      const take = rest.subarray(0, this.headBytes - this.headLen);
      this.head.push(take);
      this.headLen += take.length;
      rest = rest.subarray(take.length);
    }
    if (rest.length) {
      this.tail.push(rest);
      this.tailLen += rest.length;
      while (this.tailLen - this.tail[0].length >= this.tailBytes) this.tailLen -= this.tail.shift().length;
    }
  }

  toBuffer() {
    const head = Buffer.concat(this.head);
    let tail = Buffer.concat(this.tail);
    if (tail.length > this.tailBytes) tail = tail.subarray(tail.length - this.tailBytes);
    const dropped = this.total - head.length - tail.length;
    if (dropped <= 0) return Buffer.concat([head, tail]);
    return Buffer.concat([head, Buffer.from(`\n[proofyard-runner: ${dropped} bytes of log omitted]\n`), tail]);
  }
}

/**
 * Runs `podman <argv>` and resolves {exitCode, signal, wallMs, timedOut, log: Buffer}.
 * A watchdog force-removes the named container `graceMs` after the podman --timeout should have
 * fired, so a wedged conmon cannot hold the single job slot.
 */
export class PodmanDriver {
  constructor({ podman = 'podman', env = process.env, graceMs = 20_000, log = {} } = {}) {
    this.podman = podman;
    this.env = sanitizedEnv(env);
    this.graceMs = graceMs;
    this.logOpts = log;
    this.active = new Map();
  }

  run(argv, { name, timeoutS, signal } = {}) {
    return new Promise((resolve) => {
      const started = process.hrtime.bigint();
      const capture = new LogCapture(this.logOpts);
      let watchdogFired = false;
      let spawnError = null;
      const child = spawn(this.podman, argv, { env: this.env, stdio: ['ignore', 'pipe', 'pipe'], detached: false });
      this.active.set(name, child);
      child.stdout.on('data', (c) => capture.push(c));
      child.stderr.on('data', (c) => capture.push(c));
      const kill = () => this.forceRemove(name).finally(() => child.kill('SIGKILL'));
      const watchdog = setTimeout(() => {
        watchdogFired = true;
        kill();
      }, timeoutS * 1000 + this.graceMs);
      const onAbort = () => kill();
      signal?.addEventListener('abort', onAbort, { once: true });
      child.on('error', (e) => {
        spawnError = e;
      });
      child.on('close', (code, sig) => {
        clearTimeout(watchdog);
        signal?.removeEventListener('abort', onAbort);
        this.active.delete(name);
        const wallMs = Number((process.hrtime.bigint() - started) / 1_000_000n);
        resolve({
          exitCode: spawnError ? null : code,
          signal: sig,
          wallMs,
          timedOut: watchdogFired || (code !== 0 && wallMs >= timeoutS * 1000 - 250),
          aborted: Boolean(signal?.aborted),
          spawnError: spawnError ? spawnError.message : null,
          log: capture.toBuffer(),
        });
      });
    });
  }

  /** `podman rm -f -t 0 <name>`; resolves regardless of outcome. */
  forceRemove(name) {
    if (!NAME_RE.test(name)) return Promise.resolve();
    return new Promise((resolve) => {
      const c = spawn(this.podman, ['rm', '-f', '-t', '0', name], { env: this.env, stdio: 'ignore' });
      c.on('error', () => resolve());
      c.on('close', () => resolve());
    });
  }

  #unshare(args) {
    return new Promise((resolve) => {
      const c = spawn(this.podman, ['unshare', ...args], { env: this.env, stdio: 'ignore' });
      c.on('error', () => resolve(false));
      c.on('close', (code) => resolve(code === 0));
    });
  }

  /**
   * Container uid 1000 maps to a host subuid, so /out must be chowned inside the user namespace
   * before each run or the harness cannot write its verdict.
   */
  async prepareOutDir(outDir) {
    if (!safeJobPath(outDir)) throw new Error(`bad out dir: ${outDir}`);
    if (!(await this.#unshare(['chown', '1000:1000', '--', outDir]))) throw new Error(`podman unshare chown 1000:1000 ${outDir} failed`);
  }

  /**
   * Hands the result file back to the runner user (container root maps to the runner uid) so it is
   * readable whatever mode the harness used. -h changes a symlink itself, never its target; the
   * O_NOFOLLOW read in verdict.js then rejects the symlink.
   */
  async reclaimResult(outDir, fileName) {
    if (!safeJobPath(outDir) || !/^[a-z-]{1,32}\.json$/.test(fileName)) return false;
    return this.#unshare(['chown', '-h', '0:0', '--', outDir, `${outDir}/${fileName}`]);
  }

  /** Removes a directory that may hold files owned by subuids, via `podman unshare rm -rf`. */
  unshareRemove(dir) {
    if (!safeJobPath(dir)) return Promise.resolve(false);
    return this.#unshare(['rm', '-rf', '--', dir]);
  }

  async stopAll() {
    await Promise.all([...this.active.keys()].map((n) => this.forceRemove(n)));
    for (const child of this.active.values()) child.kill('SIGKILL');
  }
}
