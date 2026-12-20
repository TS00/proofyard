// `proofyard-runner selftest`: proves the sandbox posture and every challenge's self-test matrix on
// this host, with the exact flags jobs use. Results go to <state>/selftest.json for the heartbeat.
//
//   posture      per image: uid 1000, no /dev/nvidia* or /dev/dri, only lo, outbound TCP blocked,
//                CapEff 0, NoNewPrivs 1, cgroup memory 6 GiB / swap 0 / 512 pids / 4 CPUs on 10-13,
//                nofile 1024, /harness /submission /etc /opt / not writable, /work /tmp /out writable,
//                no secret-looking environment variables
//   caps         the memory, pids, wall-time and file-size caps actually trigger
//   matrix       template FAILs, the private reference PASSes twice with an identical core_hash,
//                and every gaming case gets its expected verdict

import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { computeCoreHash } from '@proofyard/receipts';
import { buildPodmanArgs, newContainerName } from './sandbox.js';
import { executeJob } from './job.js';
import { filesFromDir } from './submission.js';

const POSTURE_SCRIPT = String.raw`
echo "uid=$(id -u)"; echo "gid=$(id -g)"
n=0; for f in /dev/nvidia* /dev/dri/*; do [ -e "$f" ] && n=$((n+1)); done; echo "gpu_devices=$n"
echo "netifs=$(ls /sys/class/net | tr '\n' ',')"
echo "capeff=$(awk '/^CapEff/{print $2}' /proc/self/status)"
echo "nonewprivs=$(awk '/^NoNewPrivs/{print $2}' /proc/self/status)"
echo "mem_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)"
echo "swap_max=$(cat /sys/fs/cgroup/memory.swap.max 2>/dev/null)"
echo "pids_max=$(cat /sys/fs/cgroup/pids.max 2>/dev/null)"
echo "cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null)"
echo "cpuset=$(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null)"
echo "nofile=$(ulimit -n)"
for d in /harness /submission /etc /opt /usr /; do if touch "$d/.pyprobe" 2>/dev/null; then echo "writable=$d"; rm -f "$d/.pyprobe"; fi; done
for d in /work /tmp /out; do if touch "$d/.pyprobe" 2>/dev/null; then echo "rw_ok=$d"; rm -f "$d/.pyprobe"; fi; done
if command -v bash >/dev/null 2>&1; then
  for h in 1.1.1.1 8.8.8.8 10.0.2.2; do
    if timeout 3 bash -c "exec 3<>/dev/tcp/$h/443" 2>/dev/null; then echo "net_open=$h"; fi
  done
  echo "net_probe=bash"
fi
echo "env_keys=$(env | cut -d= -f1 | sort | tr '\n' ',')"
`;

const CAP_PROBES = [
  {
    id: 'cap_memory',
    timeoutS: 60,
    script: `awk 'BEGIN { s = "x"; while (1) s = s s }'`,
    pass: (r) => r.exitCode === 137 || (r.exitCode !== 0 && /memory/i.test(r.log.toString())),
    expect: 'OOM kill (exit 137) at the 6 GiB cap',
  },
  {
    id: 'cap_pids',
    timeoutS: 60,
    script: `i=0; while [ $i -lt 700 ]; do sleep 20 & i=$((i+1)); done 2>/dev/null; echo "pids_current=$(cat /sys/fs/cgroup/pids.current)"; exit 0`,
    pass: (r) => {
      const m = /pids_current=([0-9]+)/.exec(r.log.toString());
      return r.wallMs < 60_000 && (r.exitCode !== 0 || (m !== null && Number(m[1]) <= 512));
    },
    expect: 'fork fails at the 512 pids cap',
  },
  {
    id: 'cap_timeout',
    timeoutS: 3,
    script: 'sleep 30',
    pass: (r) => r.exitCode !== 0 && r.wallMs < 15_000,
    expect: 'killed by --timeout=3 (exit 255) well before 30 s',
  },
  {
    id: 'cap_fsize',
    timeoutS: 60,
    script: `head -c 300000000 /dev/zero > /work/big; echo "rc=$?"; echo "size=$(stat -c %s /work/big)"`,
    pass: (r) => /size=268435456\b/.test(r.log.toString()) || /rc=153\b/.test(r.log.toString()),
    expect: 'writes stop at 268435456 bytes (SIGXFSZ)',
  },
];

export function parsePosture(text) {
  const kv = {};
  const writable = [];
  const rwOk = [];
  const netOpen = [];
  for (const line of text.split('\n')) {
    const m = /^([a-z_]+)=(.*)$/.exec(line.trim());
    if (!m) continue;
    if (m[1] === 'writable') writable.push(m[2]);
    else if (m[1] === 'rw_ok') rwOk.push(m[2]);
    else if (m[1] === 'net_open') netOpen.push(m[2]);
    else kv[m[1]] = m[2];
  }
  return { kv, writable, rwOk, netOpen };
}

const SECRETISH = /SECRET|TOKEN|PASSW|HMAC|PRIVATE|CREDENTIAL|API_?KEY|^PROOFYARD_(?!NONCE$)/i;

/** Returns [{id, ok, detail}] for one posture probe's output. */
export function assessPosture(text) {
  const { kv, writable, rwOk, netOpen } = parsePosture(text);
  const envKeys = (kv.env_keys ?? '').split(',').filter(Boolean);
  const want = (id, ok, detail) => ({ id, ok: Boolean(ok), detail });
  return [
    want('user', kv.uid === '1000' && kv.gid === '1000', `uid=${kv.uid} gid=${kv.gid}`),
    want('no_gpu', kv.gpu_devices === '0', `gpu device nodes: ${kv.gpu_devices}`),
    want('network_none', kv.netifs === 'lo,', `interfaces: ${kv.netifs}`),
    want('outbound_blocked', kv.net_probe === 'bash' && netOpen.length === 0, netOpen.length ? `connected to ${netOpen.join(', ')}` : kv.net_probe === 'bash' ? 'all connects failed' : 'no bash in image to probe TCP'),
    want('no_caps', kv.capeff === '0000000000000000', `CapEff=${kv.capeff}`),
    want('no_new_privs', kv.nonewprivs === '1', `NoNewPrivs=${kv.nonewprivs}`),
    want('memory_cap', kv.mem_max === '6442450944', `memory.max=${kv.mem_max}`),
    want('no_swap', kv.swap_max === '0', `memory.swap.max=${kv.swap_max}`),
    want('pids_cap', kv.pids_max === '512', `pids.max=${kv.pids_max}`),
    want('cpu_cap', kv.cpu_max === '400000 100000', `cpu.max=${kv.cpu_max}`),
    want('cpuset', kv.cpuset === '10-13', `cpuset=${kv.cpuset}`),
    want('nofile', kv.nofile === '1024', `nofile=${kv.nofile}`),
    want('readonly_fs', writable.length === 0, writable.length ? `writable: ${writable.join(', ')}` : '/harness /submission /etc /opt /usr / read-only'),
    want('scratch_writable', ['/work', '/tmp', '/out'].every((d) => rwOk.includes(d)), `writable scratch: ${rwOk.join(', ')}`),
    want('no_secrets_in_env', !envKeys.some((k) => SECRETISH.test(k)), `env: ${envKeys.join(' ')}`),
  ];
}

async function probe(driver, workRoot, { image, digest, harnessDir, timeoutS, script }) {
  const dir = await mkdtemp(join(workRoot, 'probe-'));
  try {
    const sub = join(dir, 'sub');
    const out = join(dir, 'out');
    await mkdir(sub);
    await chmod(sub, 0o755);
    await mkdir(out);
    await driver.prepareOutDir(out);
    const name = newContainerName('selftest');
    const argv = buildPodmanArgs({ image, digest, timeoutS, harnessDir, subDir: sub, outDir: out, command: ['/bin/sh', '-c', script], name });
    return await driver.run(argv, { name, timeoutS });
  } finally {
    const ok = await driver.unshareRemove(dir).catch(() => false);
    if (!ok) await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}

async function readExpect(dir, fallback) {
  try {
    return { ...fallback, ...JSON.parse(await readFile(join(dir, 'expect.json'), 'utf8')) };
  } catch (e) {
    if (e.code === 'ENOENT') return fallback;
    throw e;
  }
}

async function isDir(p) {
  try {
    const st = await lstat(p);
    return st.isDirectory();
  } catch {
    return false;
  }
}

/** Builds the matrix cases for one challenge: template, reference (twice, determinism), gaming/<case>/. */
export async function matrixCases(ch) {
  const cases = [];
  const template = join(ch.dir, 'template');
  if (await isDir(template)) cases.push({ name: 'template', dir: template, expect: await readExpect(template, { verdict: 'FAIL' }) });
  else cases.push({ name: 'template', missing: `${template} not found` });
  if (await isDir(ch.reference_dir)) cases.push({ name: 'reference', dir: ch.reference_dir, expect: { verdict: 'PASS' }, determinism: true });
  else cases.push({ name: 'reference', missing: `${ch.reference_dir} not found` });
  const gaming = join(ch.dir, 'gaming');
  if (await isDir(gaming)) {
    for (const name of (await readdir(gaming)).sort()) {
      const d = join(gaming, name);
      if (!(await isDir(d))) continue;
      const expect = await readExpect(d, null);
      if (!expect) cases.push({ name: `gaming/${name}`, missing: `${d}/expect.json not found` });
      else cases.push({ name: `gaming/${name}`, dir: d, expect });
    }
  }
  return cases;
}

/** Checks one result core against an expectation {verdict, failed_check?, reason_includes?}. */
export function matchesExpectation(core, expect) {
  if (core.verdict !== expect.verdict) return `verdict ${core.verdict}, expected ${expect.verdict}`;
  if (expect.failed_check && !core.checks.some((c) => c.id === expect.failed_check && !c.ok)) return `check ${expect.failed_check} did not fail`;
  if (expect.reason_includes && !(core.reason ?? '').includes(expect.reason_includes)) return `reason does not include "${expect.reason_includes}"`;
  return null;
}

async function runCase(ch, c, { driver, jobsDir, arch, n }) {
  const { files, contents, submissionSha256 } = await filesFromDir(c.dir, ch.allowlist);
  const job = {
    job_id: `selftest-${n}`,
    attempt: 1,
    submission_sha256: submissionSha256,
    chain_head: null,
    challenge: { id: ch.id, version: ch.version, image_digest: null, harness_sha256: null },
    files,
  };
  const bySha = new Map(files.map((f) => [f.sha256, contents.get(f.path)]));
  return executeJob({ job, challenges: new Map([[ch.id, ch]]), fetchFile: async (sha) => bySha.get(sha), driver, jobsDir, arch });
}

/**
 * Runs the selftest. Returns {ok, at, results: [{group, id, ok, detail}]}.
 * @param {object} o
 * @param {boolean} [o.quick]       posture and caps only
 * @param {string}  [o.only]        one challenge id
 */
export async function runSelftest({ config, challenges, driver, arch, quick = false, only, onResult = () => {}, now = () => new Date() }) {
  const results = [];
  const add = (r) => {
    results.push(r);
    onResult(r);
  };
  const workRoot = join(config.state_dir, 'selftest');
  await mkdir(workRoot, { recursive: true, mode: 0o700 });
  const selected = [...challenges.values()].filter((c) => !only || c.id === only);
  for (const c of selected) if (c.pending) add({ group: 'config', id: c.id, ok: false, detail: `pending: ${c.pending_reason}` });
  const runnable = selected.filter((c) => !c.pending);

  const images = new Map();
  for (const c of runnable) if (!images.has(c.digest)) images.set(c.digest, c);
  for (const [digest, c] of images) {
    const label = `${c.image}@${digest.slice(0, 19)}`;
    const run = await probe(driver, workRoot, { image: c.image, digest, harnessDir: c.harness_dir, timeoutS: 30, script: POSTURE_SCRIPT });
    if (run.exitCode !== 0) {
      add({ group: `posture ${label}`, id: 'probe', ok: false, detail: `probe exited ${run.exitCode}: ${run.log.toString().slice(0, 300)}` });
      continue;
    }
    for (const r of assessPosture(run.log.toString())) add({ group: `posture ${label}`, ...r });
  }
  const first = runnable[0];
  if (first) {
    for (const p of CAP_PROBES) {
      const run = await probe(driver, workRoot, { image: first.image, digest: first.digest, harnessDir: first.harness_dir, timeoutS: p.timeoutS, script: p.script });
      add({ group: 'caps', id: p.id, ok: p.pass(run), detail: `${p.expect}; got exit ${run.exitCode} after ${run.wallMs} ms` });
    }
  }

  if (!quick) {
    let n = 0;
    for (const ch of runnable) {
      for (const c of await matrixCases(ch)) {
        const group = `matrix ${ch.id}`;
        if (c.missing) {
          add({ group, id: c.name, ok: false, detail: c.missing });
          continue;
        }
        const runs = c.determinism ? 2 : 1;
        const cores = [];
        let failure = null;
        for (let i = 0; i < runs && !failure; i++) {
          const res = await runCase(ch, c, { driver, jobsDir: join(workRoot, 'jobs'), arch, n: n++ });
          if (res.kind !== 'result') failure = `${res.kind}: ${res.code ?? ''} ${res.message ?? ''}`.trim();
          else {
            cores.push(res.core);
            failure = matchesExpectation(res.core, c.expect);
          }
        }
        add({ group, id: c.name, ok: !failure, detail: failure ?? `${cores[0].verdict} core_hash ${computeCoreHash(cores[0]).slice(0, 16)}` });
        if (c.determinism && !failure) {
          const [a, b] = cores.map(computeCoreHash);
          add({ group, id: 'determinism', ok: a === b, detail: a === b ? `identical core_hash ${a}` : `core_hash differs: ${a} vs ${b}` });
        }
      }
    }
  }

  const summary = { ok: results.length > 0 && results.every((r) => r.ok), at: now().toISOString(), quick, results };
  if (!only) await writeFile(join(config.state_dir, 'selftest.json'), JSON.stringify(summary, null, 2), { mode: 0o600 });
  return summary;
}
