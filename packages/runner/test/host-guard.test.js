import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { HostGuard, parseMemAvailable, parsePsiSomeAvg10, GIB } from '../src/host-guard.js';
import { loadRunnerConfig } from '../src/config.js';
import { tmp } from './helpers.js';

const meminfo = (kb) => `MemTotal:       125362504 kB\nMemFree:         1000000 kB\nMemAvailable:   ${kb} kB\nSwapTotal:      16777212 kB\nSwapFree:              0 kB\n`;
const psi = (avg10) => `some avg10=${avg10} avg60=1.20 avg300=0.80 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n`;

async function guardWith(memKb, avg10, opts = {}) {
  const d = await tmp();
  await writeFile(join(d, 'meminfo'), meminfo(memKb));
  if (avg10 !== null) await writeFile(join(d, 'psi'), psi(avg10));
  return new HostGuard({ meminfoPath: join(d, 'meminfo'), psiPath: join(d, 'psi'), random: () => 0, ...opts });
}

test('parses MemAvailable (kB) and memory PSI some avg10', () => {
  assert.equal(parseMemAvailable(meminfo(47185920)), 47185920 * 1024);
  assert.equal(parsePsiSomeAvg10(psi('3.45')), 3.45);
  assert.throws(() => parseMemAvailable('MemTotal: 1 kB\n'));
  assert.throws(() => parsePsiSomeAvg10('full avg10=1.00 avg60=0 avg300=0 total=0\n'));
});

test('ok at 45 GiB available and low pressure (spark-1507 today)', async () => {
  const g = await guardWith(45 * 1024 * 1024, '0.00');
  const r = await g.check();
  assert.equal(r.ok, true);
  assert.equal(r.mem_available_bytes, 45 * GIB);
  assert.equal(g.backoffMs(), 0);
});

test('backs off below 24 GiB MemAvailable', async () => {
  const r = await (await guardWith(23 * 1024 * 1024, '0.00')).check();
  assert.equal(r.ok, false);
  assert.match(r.reason, /MemAvailable 23\.0 GiB < 24\.0 GiB/);
});

test('backs off when memory PSI some avg10 >= 10', async () => {
  assert.equal((await (await guardWith(40 * 1024 * 1024, '9.99')).check()).ok, true);
  const r = await (await guardWith(40 * 1024 * 1024, '10.00')).check();
  assert.equal(r.ok, false);
  assert.match(r.reason, /PSI/);
});

test('fails closed when /proc files are missing or unparsable', async () => {
  const r = await (await guardWith(40 * 1024 * 1024, null)).check();
  assert.equal(r.ok, false);
  assert.match(r.reason, /PSI unreadable/);
  const g = new HostGuard({ meminfoPath: '/nonexistent/meminfo' });
  assert.match((await g.check()).reason, /meminfo unreadable/);
});

test('backoff grows exponentially to the cap and resets after a healthy check', async () => {
  const g = await guardWith(1024, '0.00', { backoffBaseMs: 1000, backoffMaxMs: 8000 });
  const seen = [];
  for (let i = 0; i < 6; i++) {
    await g.check();
    seen.push(g.backoffMs());
  }
  assert.deepEqual(seen, [1000, 2000, 4000, 8000, 8000, 8000]);
  g.minMemAvailableBytes = 0;
  await g.check();
  assert.equal(g.backoffMs(), 0);
});

test('thresholds and /proc paths are configurable through the environment', async () => {
  const cfg = await loadRunnerConfig({
    env: { PROOFYARD_MIN_MEM_AVAILABLE_GIB: '2', PROOFYARD_MAX_PSI_SOME_AVG10: '50', PROOFYARD_MEMINFO_PATH: '/x/meminfo', PROOFYARD_PSI_PATH: '/x/psi', PROOFYARD_RUNNER_ID: 'test/ci' },
    file: undefined,
  });
  assert.equal(cfg.guard.min_mem_available_bytes, 2 * GIB);
  assert.equal(cfg.guard.max_psi_some_avg10, 50);
  assert.equal(cfg.guard.meminfo_path, '/x/meminfo');
  assert.equal(cfg.guard.psi_path, '/x/psi');
  const defaults = await loadRunnerConfig({ env: { PROOFYARD_RUNNER_ID: 'spark-1507/ce' }, file: undefined });
  assert.equal(defaults.guard.min_mem_available_bytes, 24 * GIB);
  assert.equal(defaults.guard.max_psi_some_avg10, 10);
});
