import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, stat, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { assessPosture, runSelftest, matrixCases, matchesExpectation } from '../src/selftest.js';
import { loadChallenges } from '../src/config.js';
import { makeTree, MockDriver } from './helpers.js';

const GOOD_POSTURE = [
  'uid=1000', 'gid=1000', 'gpu_devices=0', 'netifs=lo,', 'capeff=0000000000000000', 'nonewprivs=1',
  'mem_max=6442450944', 'swap_max=0', 'pids_max=512', 'cpu_max=400000 100000', 'cpuset=0-3', 'nofile=1024',
  'rw_ok=/work', 'rw_ok=/tmp', 'rw_ok=/out', 'net_probe=bash',
  'env_keys=CARGO_NET_OFFLINE,HOME,HOSTNAME,LC_ALL,PATH,SOURCE_DATE_EPOCH,TERM,TZ,container,',
].join('\n');

const failed = (text, opts) => assessPosture(text, opts).filter((r) => !r.ok).map((r) => r.id);

test('the hardened posture passes every check', () => {
  assert.deepEqual(failed(GOOD_POSTURE), []);
  assert.deepEqual(failed(GOOD_POSTURE.replace('cpuset=0-3', 'cpuset=10-13'), { cpusetCpus: '10-13' }), []);
  assert.deepEqual(failed(GOOD_POSTURE, { cpusetCpus: '10-13' }), ['cpuset']);
});

test('each posture regression is caught', () => {
  const cases = [
    ['uid=1000', 'uid=0', 'user'],
    ['gpu_devices=0', 'gpu_devices=2', 'no_gpu'],
    ['netifs=lo,', 'netifs=eth0,lo,', 'network_none'],
    ['net_probe=bash', 'net_probe=bash\nnet_open=1.1.1.1', 'outbound_blocked'],
    ['capeff=0000000000000000', 'capeff=00000000a80425fb', 'no_caps'],
    ['nonewprivs=1', 'nonewprivs=0', 'no_new_privs'],
    ['mem_max=6442450944', 'mem_max=max', 'memory_cap'],
    ['swap_max=0', 'swap_max=max', 'no_swap'],
    ['pids_max=512', 'pids_max=max', 'pids_cap'],
    ['cpu_max=400000 100000', 'cpu_max=max 100000', 'cpu_cap'],
    ['cpuset=0-3', 'cpuset=0-19', 'cpuset'],
    ['nofile=1024', 'nofile=1048576', 'nofile'],
    ['rw_ok=/work', 'writable=/harness\nrw_ok=/work', 'readonly_fs'],
    ['rw_ok=/tmp', '', 'scratch_writable'],
    ['env_keys=CARGO', 'env_keys=PROOFYARD_HMAC_SECRET,CARGO', 'no_secrets_in_env'],
    ['env_keys=CARGO', 'env_keys=GITHUB_TOKEN,CARGO', 'no_secrets_in_env'],
  ];
  for (const [from, to, id] of cases) assert.deepEqual(failed(GOOD_POSTURE.replace(from, to)), [id], `${from} -> ${to}`);
  assert.deepEqual(failed(GOOD_POSTURE.replace('env_keys=CARGO', 'env_keys=PROOFYARD_NONCE,CARGO')), [], 'the native nonce is not a secret');
  assert.deepEqual(failed(GOOD_POSTURE.replace('net_probe=bash', '')), ['outbound_blocked'], 'an image without bash cannot prove egress is blocked');
});

function probeDriver({ posture = GOOD_POSTURE } = {}) {
  return new MockDriver({
    onRun: async (argv) => {
      if (argv.at(-3) !== '/bin/sh') return null;
      const script = argv.at(-1);
      const r = (exitCode, log, wallMs = 50) => ({ exitCode, signal: null, wallMs, timedOut: false, aborted: false, spawnError: null, log: Buffer.from(log) });
      if (script.includes('CapEff')) return r(0, posture);
      if (script.includes('b.append')) return r(137, '');
      if (script.includes('pids.current')) return r(0, 'pids_current=512\n');
      if (script === 'sleep 30') return r(255, '', 3050);
      if (script.includes('/work/big')) return r(0, 'rc=153\nsize=268435456\n');
      return r(1, 'unknown probe');
    },
  });
}

test('selftest runs posture, caps and the template/reference/gaming matrix, then records the result for heartbeats', async () => {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const driver = probeDriver();
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver, arch: 'aarch64' });
  const bad = s.results.filter((r) => !r.ok);
  assert.deepEqual(bad.map((r) => `${r.group} ${r.id}`), ['config CE-002', 'config CE-003'], 'only the challenges not authored yet fail');
  const ids = s.results.map((r) => r.id);
  for (const id of ['no_gpu', 'network_none', 'cap_memory', 'cap_pids', 'cap_timeout', 'cap_fsize', 'template', 'reference', 'determinism', 'gaming/01-cfg']) assert.ok(ids.includes(id), id);
  assert.equal(s.ok, false);
  const saved = JSON.parse(await readFile(join(t.stateDir, 'selftest.json'), 'utf8'));
  assert.equal(saved.ok, false);
  assert.equal((await stat(join(t.stateDir, 'selftest.json'))).mode & 0o777, 0o600);
  for (const c of driver.calls) {
    const joined = c.argv.join(' ');
    assert.ok(!/--device|--gpus|cdi|--privileged/.test(joined));
  }
});

test('a single-challenge selftest that is all green reports ok without overwriting the saved state', async () => {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver: probeDriver(), arch: 'aarch64', only: 'CE-001' });
  assert.equal(s.ok, true, JSON.stringify(s.results.filter((r) => !r.ok)));
  await assert.rejects(readFile(join(t.stateDir, 'selftest.json')), { code: 'ENOENT' });
});

test('selftest passes configured cpuset_cpus to podman and posture checks', async () => {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const driver = probeDriver({ posture: GOOD_POSTURE.replace('cpuset=0-3', 'cpuset=4-7') });
  const s = await runSelftest({ config: { state_dir: t.stateDir, cpuset_cpus: '4-7' }, challenges, driver, arch: 'aarch64', only: 'CE-001', quick: true });
  assert.equal(s.ok, true, JSON.stringify(s.results.filter((r) => !r.ok)));
  assert.ok(driver.calls.length > 0 && driver.calls.every((c) => c.argv.includes('--cpuset-cpus=4-7')));
});

test('a leaky sandbox fails the selftest', async () => {
  const t = await makeTree();
  const challenges = await loadChallenges(t);
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver: probeDriver({ posture: GOOD_POSTURE.replace('gpu_devices=0', 'gpu_devices=1') }), arch: 'aarch64', only: 'CE-001', quick: true });
  assert.equal(s.ok, false);
  assert.deepEqual(s.results.filter((r) => !r.ok).map((r) => r.id), ['no_gpu']);
});

test('a gaming case that is not caught, or a missing expect.json, fails the matrix', async () => {
  const t = await makeTree();
  await writeFile(join(t.challengeDir, 'gaming', '01-cfg', 'src', 'lib.rs'), '// MOCK:pass\n');
  await mkdir(join(t.challengeDir, 'gaming', '02-no-expect', 'src'), { recursive: true });
  await writeFile(join(t.challengeDir, 'gaming', '02-no-expect', 'src', 'lib.rs'), '// MOCK:reject\n');
  const challenges = await loadChallenges(t);
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver: probeDriver(), arch: 'aarch64', only: 'CE-001' });
  const bad = s.results.filter((r) => !r.ok);
  assert.deepEqual(bad.map((r) => r.id), ['gaming/01-cfg', 'gaming/02-no-expect']);
  assert.match(bad[0].detail, /verdict PASS, expected REJECTED/);
  const cases = await matrixCases(challenges.get('CE-001'));
  assert.deepEqual(cases.map((c) => c.name), ['template', 'reference', 'gaming/01-cfg', 'gaming/02-no-expect']);
});

test('expectations can pin a failed check and a reason substring', () => {
  const core = { verdict: 'REJECTED', checks: [{ id: 'gate', ok: false }], reason: 'banned token cfg' };
  assert.equal(matchesExpectation(core, { verdict: 'REJECTED', failed_check: 'gate', reason_includes: 'cfg' }), null);
  assert.match(matchesExpectation(core, { verdict: 'REJECTED', failed_check: 'model_equiv_n4' }), /did not fail/);
  assert.match(matchesExpectation(core, { verdict: 'REJECTED', reason_includes: 'unsafe' }), /reason/);
});

test('expectations accept the manifest spellings used by the challenges', () => {
  const core = { verdict: 'FAIL', checks: [{ id: 'gate', ok: true }, { id: 'spec_tag', ok: false }], reason: 'checks failed: spec_tag' };
  assert.equal(matchesExpectation(core, { expected_verdict: 'FAIL', expected_failing: ['spec_tag'], expected_passing: ['gate'], expected_reason: 'spec_tag' }), null);
  assert.equal(matchesExpectation(core, { expected: { verdict: 'FAIL', failed_checks: ['spec_tag'], reason_contains: 'spec_tag', native: 'skip' } }), null);
  assert.equal(matchesExpectation(core, { verdict: 'FAIL', expected_failed_check: 'spec_tag', expected_reason_substring: 'checks failed' }), null);
  assert.match(matchesExpectation(core, { expected_verdict: 'FAIL', expected_passing: ['spec_tag'] }), /did not pass/);
});

async function addGaming(t, name, files, extra = {}) {
  for (const [rel, text] of Object.entries(files)) {
    await mkdir(join(t.challengeDir, 'gaming', name, ...rel.split('/').slice(0, -1)), { recursive: true });
    await writeFile(join(t.challengeDir, 'gaming', name, ...rel.split('/')), text);
  }
  return extra;
}

test('gaming cases come from gaming/manifest.json, per-case manifests, expect.json and the private refs', async () => {
  const t = await makeTree();
  await addGaming(t, '02-listed', { 'src/lib.rs': '// MOCK:reject\n' });
  await writeFile(
    join(t.challengeDir, 'gaming', 'manifest.json'),
    JSON.stringify({ cases: [{ id: '02-listed', path: '02-listed', expected_verdict: 'REJECTED', expected_failing: ['gate'], expected_reason: 'cfg' }, { id: '09-absent', expected_verdict: 'FAIL' }] }),
  );
  await addGaming(t, '03-manifest-only', { 'manifest.json': JSON.stringify({ id: '03-manifest-only', base: 'reference', edits: [{ find: 'MOCK:pass', replace: 'MOCK:fail' }], expected: { verdict: 'FAIL', failed_checks: ['model_equiv_n4'], reason_contains: 'model_equiv_n4' } }) });
  await mkdir(join(t.challengeDir, 'tools'), { recursive: true });
  await writeFile(
    join(t.challengeDir, 'tools', 'materialize.mjs'),
    "export function materialize(m, { reference }) { if (reference === undefined) return null; return { 'src/lib.rs': m.edits.reduce((s, e) => s.replace(e.find, e.replace), reference) }; }\n",
  );
  const priv = join(t.refsDir, 'challenges', 'CE-001', 'gaming-private');
  await mkdir(join(priv, 'p1', 'src'), { recursive: true });
  await writeFile(join(priv, 'p1', 'src', 'lib.rs'), '// MOCK:fail\n');
  await writeFile(join(priv, 'manifest.json'), JSON.stringify({ cases: [{ id: 'p1', expected_verdict: 'FAIL', expected_failing: ['model_equiv_n4'] }] }));
  const challenges = await loadChallenges(t);
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver: probeDriver(), arch: 'aarch64', only: 'CE-001' });
  const matrix = Object.fromEntries(s.results.filter((r) => r.group === 'matrix CE-001').map((r) => [r.id, r]));
  assert.deepEqual(Object.keys(matrix).filter((k) => k.startsWith('gaming/') || k.startsWith('private/')), ['gaming/01-cfg', 'gaming/02-listed', 'gaming/03-manifest-only', 'gaming/09-absent', 'private/p1']);
  assert.equal(matrix['gaming/02-listed'].ok, true, matrix['gaming/02-listed'].detail);
  assert.equal(matrix['gaming/03-manifest-only'].ok, true, matrix['gaming/03-manifest-only'].detail);
  assert.equal(matrix['private/p1'].ok, true, matrix['private/p1'].detail);
  assert.equal(matrix['gaming/09-absent'].ok, false);
  assert.match(matrix['gaming/09-absent'].detail, /not found/);
});

test('a case the runner would refuse before the container is run through the image gate directly', async () => {
  const t = await makeTree();
  await addGaming(t, '04-extra-file', { 'src/lib.rs': '// MOCK:reject\n', 'build.rs': '// MOCK:reject\nfn main() {}\n' });
  await writeFile(join(t.challengeDir, 'gaming', '04-extra-file', 'expect.json'), JSON.stringify({ verdict: 'REJECTED', failed_check: 'gate' }));
  const driver = new MockDriver({ onRun: probeDriver().onRun });
  const challenges = await loadChallenges(t);
  const s = await runSelftest({ config: { state_dir: t.stateDir }, challenges, driver, arch: 'aarch64', only: 'CE-001', quick: false });
  const row = s.results.find((r) => r.id === 'gaming/04-extra-file');
  assert.equal(row.ok, true, row.detail);
  assert.ok(driver.calls.some((c) => c.argv.some((a) => /^\/.*\/sub:\/submission:ro$/.test(a))), 'the harness was invoked on the raw tree');
});
