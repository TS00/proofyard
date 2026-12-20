import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, chmod, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { buildPodmanArgs, normalizeCpuset, harnessCommand, sanitizedEnv, LogCapture, PodmanDriver, newContainerName, safeJobPath, SANDBOX } from '../src/sandbox.js';
import { tmp, KANI_DIGEST } from './helpers.js';

const base = {
  image: 'localhost/proofyard-kani',
  digest: KANI_DIGEST,
  timeoutS: 120,
  harnessDir: '/home/ce/.local/opt/proofyard-runner/current/challenges/CE-001-ringbuf-repair/harness',
  subDir: '/home/ce/.local/state/proofyard-runner/jobs/sub_x-abc/sub',
  outDir: '/home/ce/.local/state/proofyard-runner/jobs/sub_x-abc/out-verify',
  command: harnessCommand('verify'),
  name: 'proofyard-ce-001-verify-0123456789abcdef',
};

test('phase 1 argv is exactly the section 3.4 sandbox (with the S2 tmpfs modes) plus the harness mount', () => {
  assert.deepEqual(buildPodmanArgs(base), [
    'run', '--rm', '--pull=never', '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--read-only', '--tmpfs', '/work:rw,exec,nosuid,nodev,size=1g,mode=1777', '--tmpfs', '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
    '--memory=6g', '--memory-swap=6g', '--cpus=4', '--cpuset-cpus=0-3', '--pids-limit=512',
    '--ulimit', 'nofile=1024:1024', '--ulimit', 'fsize=268435456', '--timeout=120', '--user', '1000:1000',
    '-e', 'LC_ALL=C', '-e', 'TZ=UTC', '-e', 'SOURCE_DATE_EPOCH=0', '-e', 'CARGO_NET_OFFLINE=true',
    '-v', `${base.harnessDir}:/harness:ro`,
    '-v', `${base.subDir}:/submission:ro`,
    '-v', `${base.outDir}:/out:rw`,
    `--name=${base.name}`,
    `localhost/proofyard-kani@${KANI_DIGEST}`,
    '/harness/run', 'verify',
  ]);
});

test('cpusetCpus is configurable, canonicalized, and strictly validated', () => {
  assert.equal(normalizeCpuset('0-3'), '0-3');
  assert.equal(normalizeCpuset('0,1,2,3'), '0-3');
  assert.equal(normalizeCpuset('10-13'), '10-13');
  assert.equal(normalizeCpuset('3,0,2'), '0,2-3');
  assert.ok(buildPodmanArgs({ ...base, cpusetCpus: '10-13' }).includes('--cpuset-cpus=10-13'));
  assert.ok(buildPodmanArgs({ ...base, cpusetCpus: '0,1,2,3' }).includes('--cpuset-cpus=0-3'));
  for (const bad of ['', '3-1', '0-5000', '0-300', '0-3; id', 'all', '0,,1', '-1']) {
    assert.throws(() => normalizeCpuset(bad), /cpuset_cpus/, bad);
    assert.throws(() => buildPodmanArgs({ ...base, cpusetCpus: bad }), /cpuset_cpus/, bad);
  }
});

test('the native phase adds only PROOFYARD_NONCE and runs /harness/run native', () => {
  const nonce = 'a1'.repeat(16);
  const argv = buildPodmanArgs({ ...base, command: harnessCommand('native'), nonce, timeoutS: 40 });
  const envs = argv.flatMap((a, i) => (argv[i - 1] === '-e' ? [a] : []));
  assert.deepEqual(envs, ['LC_ALL=C', 'TZ=UTC', 'SOURCE_DATE_EPOCH=0', 'CARGO_NET_OFFLINE=true', `PROOFYARD_NONCE=${nonce}`]);
  assert.deepEqual(argv.slice(-2), ['/harness/run', 'native']);
  assert.ok(argv.includes('--timeout=40'));
  assert.throws(() => buildPodmanArgs({ ...base, nonce: 'not-hex' }), /nonce/);
});

test('no GPU, device, CDI, privilege, host namespace, secret or extra mount can appear', () => {
  for (const argv of [buildPodmanArgs(base), buildPodmanArgs({ ...base, command: harnessCommand('native'), nonce: 'b'.repeat(32) })]) {
    const joined = argv.join(' ');
    for (const bad of ['--device', '--gpus', 'nvidia', 'cdi', '--privileged', '--cap-add', '--secret', '--env-file', '--env-host', '--network=host', '--pid=host', '--ipc=host', '--userns=host', 'seccomp=unconfined', 'apparmor=unconfined', '--volumes-from', '--mount', 'docker.sock', 'HMAC', 'private.pem', 'hmac.secret']) {
      assert.ok(!joined.includes(bad), `argv must not contain ${bad}`);
    }
    const mounts = argv.flatMap((a, i) => (argv[i - 1] === '-v' ? [a] : []));
    assert.deepEqual(mounts.map((m) => m.split(':').slice(1).join(':')), ['/harness:ro', '/submission:ro', '/out:rw']);
    assert.equal(argv.filter((a) => a === '--tmpfs').length, 2);
  }
});

test('images are referenced by a real digest only', () => {
  assert.throws(() => buildPodmanArgs({ ...base, digest: 'sha256:' + '0'.repeat(64) }), /placeholder/);
  assert.throws(() => buildPodmanArgs({ ...base, digest: 'latest' }), /digest/);
  assert.throws(() => buildPodmanArgs({ ...base, image: 'localhost/proofyard-kani:0.1.0' }), /without tag/);
  assert.throws(() => buildPodmanArgs({ ...base, image: `localhost/proofyard-kani@${KANI_DIGEST}` }), /without tag/);
  assert.ok(buildPodmanArgs({ ...base, image: 'localhost:5000/proofyard-kani' }).includes(`localhost:5000/proofyard-kani@${KANI_DIGEST}`));
});

test('mount paths with podman separators, traversal or relative form are refused', () => {
  for (const p of ['relative/dir', '/a/../b', '/a:b', '/a,b', '/a b']) {
    assert.throws(() => buildPodmanArgs({ ...base, subDir: p }), /mount path/, p);
    assert.throws(() => buildPodmanArgs({ ...base, harnessDir: p }), /mount path/, p);
  }
  assert.throws(() => buildPodmanArgs({ ...base, timeoutS: 0 }), /timeoutS/);
  assert.throws(() => buildPodmanArgs({ ...base, name: 'evil; rm' }), /name/);
  assert.throws(() => harnessCommand('shell'), /phase/);
  assert.match(newContainerName('CE-001-verify'), /^proofyard-ce-001-verify-[0-9a-f]{16}$/);
  assert.ok(!safeJobPath('/tmp'));
  assert.ok(safeJobPath('/home/ce/x'));
});

test('the podman child environment carries no PROOFYARD_* or other secrets', () => {
  const env = sanitizedEnv({ PATH: '/usr/bin', HOME: '/home/ce', XDG_RUNTIME_DIR: '/run/user/1001', DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1001/bus', PROOFYARD_HMAC_SECRET_FILE: '/x', PROOFYARD_API_BASE: 'https://x', AWS_SECRET_ACCESS_KEY: 'k', GH_TOKEN: 't', SSH_AUTH_SOCK: '/s' });
  assert.deepEqual(Object.keys(env).sort(), ['DBUS_SESSION_BUS_ADDRESS', 'HOME', 'LC_ALL', 'PATH', 'XDG_RUNTIME_DIR']);
  assert.equal(SANDBOX.user, '1000:1000');
});

test('LogCapture keeps head and tail with an omission marker', () => {
  const c = new LogCapture({ headBytes: 10, tailBytes: 5 });
  c.push('0123456789');
  c.push('abcdefghij');
  c.push('KLMNO');
  const s = c.toBuffer().toString();
  assert.ok(s.startsWith('0123456789'));
  assert.ok(s.endsWith('KLMNO'));
  assert.match(s, /10 bytes of log omitted/);
  const small = new LogCapture({ headBytes: 10, tailBytes: 5 });
  small.push('abc');
  assert.equal(small.toBuffer().toString(), 'abc');
});

async function fakePodman(behaviour) {
  const dir = await tmp('pyr-fake-');
  const rec = join(dir, 'calls.jsonl');
  const script = join(dir, 'podman');
  await writeFile(
    script,
    `#!/usr/bin/env node
const fs = require('node:fs');
const argv = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(rec)}, JSON.stringify({ argv, env: process.env }) + '\\n');
const b = ${JSON.stringify(behaviour)};
if (argv[0] === 'run') {
  process.stdout.write('hello from container\\n');
  process.stderr.write('warn line\\n');
  if (b.sleepMs) setTimeout(() => process.exit(b.exit ?? 0), b.sleepMs);
  else process.exit(b.exit ?? 0);
} else process.exit(0);
`,
  );
  await chmod(script, 0o755);
  const calls = async () => (await readFile(rec, 'utf8').catch(() => '')).trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  return { script, calls };
}

test('PodmanDriver spawns podman with the exact argv, a sanitized env, and captures output and exit code', async () => {
  const fake = await fakePodman({ exit: 1 });
  const d = new PodmanDriver({ podman: fake.script, env: { ...process.env, PROOFYARD_SECRET_TEST: 'leak', HOME: '/home/ce' } });
  const argv = buildPodmanArgs(base);
  const r = await d.run(argv, { name: base.name, timeoutS: 120 });
  assert.equal(r.exitCode, 1);
  assert.equal(r.timedOut, false);
  assert.match(r.log.toString(), /hello from container/);
  assert.match(r.log.toString(), /warn line/);
  const [call] = await fake.calls();
  assert.deepEqual(call.argv, argv);
  assert.ok(!Object.keys(call.env).some((k) => k.startsWith('PROOFYARD')), 'no PROOFYARD_* reaches podman');
});

test('PodmanDriver chowns /out to container uid 1000 and reclaims result files without dereferencing', async () => {
  const fake = await fakePodman({});
  const d = new PodmanDriver({ podman: fake.script });
  await d.prepareOutDir('/home/ce/jobs/x/out-verify');
  await d.reclaimResult('/home/ce/jobs/x/out-verify', 'result.json');
  await d.unshareRemove('/home/ce/jobs/x');
  const calls = (await fake.calls()).map((c) => c.argv);
  assert.deepEqual(calls[0], ['unshare', 'chown', '1000:1000', '--', '/home/ce/jobs/x/out-verify']);
  assert.deepEqual(calls[1], ['unshare', 'chown', '-h', '0:0', '--', '/home/ce/jobs/x/out-verify', '/home/ce/jobs/x/out-verify/result.json']);
  assert.deepEqual(calls[2], ['unshare', 'rm', '-rf', '--', '/home/ce/jobs/x']);
  assert.equal(await d.reclaimResult('/home/ce/jobs/x/out', '../../private.pem'), false);
  assert.equal(await d.unshareRemove('/home'), false);
  await assert.rejects(d.prepareOutDir('/tmp'), /bad out dir/);
});

test('the watchdog force-removes a wedged container after --timeout plus grace', async () => {
  const fake = await fakePodman({ sleepMs: 20_000 });
  const d = new PodmanDriver({ podman: fake.script, graceMs: 200 });
  const t0 = Date.now();
  const r = await d.run(buildPodmanArgs({ ...base, timeoutS: 1 }), { name: base.name, timeoutS: 1 });
  assert.ok(Date.now() - t0 < 5000);
  assert.equal(r.timedOut, true);
  assert.ok((await fake.calls()).some((c) => c.argv.join(' ') === `rm -f -t 0 ${base.name}`));
});

test('aborting (shutdown) removes the running container', async () => {
  const fake = await fakePodman({ sleepMs: 20_000 });
  const d = new PodmanDriver({ podman: fake.script });
  const ac = new AbortController();
  const p = d.run(buildPodmanArgs(base), { name: base.name, timeoutS: 120, signal: ac.signal });
  setTimeout(() => ac.abort(), 200);
  const r = await p;
  assert.equal(r.aborted, true);
  assert.ok((await fake.calls()).some((c) => c.argv[0] === 'rm'));
});

test('a missing podman binary is reported as a spawn error, not a verdict', async () => {
  const d = new PodmanDriver({ podman: '/nonexistent/podman' });
  const r = await d.run(buildPodmanArgs(base), { name: base.name, timeoutS: 5 });
  assert.match(r.spawnError, /ENOENT/);
  assert.equal(r.exitCode, null);
});
