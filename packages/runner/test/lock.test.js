import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, lstat, mkdir, readFile, symlink, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULTS, loadRunnerConfig } from '../src/config.js';
import { acquireLock, ensurePrivateDir, lockPath } from '../src/lock.js';
import { tmp } from './helpers.js';

test('the default lock lives in the private state_dir under $HOME, never /tmp', async () => {
  const cfg = await loadRunnerConfig({ env: {} });
  assert.equal(DEFAULTS.state_dir, '~/.local/state/proofyard-runner');
  assert.equal(cfg.state_dir, join(homedir(), '.local/state/proofyard-runner'));
  assert.equal(lockPath(cfg), join(cfg.state_dir, 'runner.lock'));
  assert.ok(!lockPath(cfg).startsWith(`${tmpdir()}/`) && !lockPath(cfg).startsWith('/tmp/'), lockPath(cfg));
});

test('acquireLock creates the state_dir 0700 and the lock 0600', async () => {
  const stateDir = join(await tmp(), 'state', 'nested');
  const lock = await acquireLock(lockPath({ state_dir: stateDir }));
  try {
    assert.equal((await lstat(stateDir)).mode & 0o777, 0o700);
    assert.equal((await lstat(join(stateDir, 'runner.lock'))).mode & 0o777, 0o600);
    assert.equal((await readFile(join(stateDir, 'runner.lock'), 'utf8')).trim(), String(process.pid));
    await assert.rejects(acquireLock(lockPath({ state_dir: stateDir })), /another runner holds/);
  } finally {
    await lock.release();
  }
});

test('acquireLock tightens a group- or world-accessible state_dir it owns to 0700', async () => {
  const stateDir = join(await tmp(), 'loose');
  await mkdir(stateDir);
  await chmod(stateDir, 0o1777);
  const lock = await acquireLock(lockPath({ state_dir: stateDir }));
  await lock.release();
  assert.equal((await lstat(stateDir)).mode & 0o7777, 0o700);
});

test('acquireLock refuses a shared directory it does not own, such as /tmp', async () => {
  if (process.getuid() === 0) return;
  await assert.rejects(acquireLock('/tmp/runner.lock'), /owned by uid 0, not this runner/);
  await assert.rejects(ensurePrivateDir('/tmp'), /private state_dir/);
});

test('acquireLock refuses a state_dir that is a symlink', async () => {
  const d = await tmp();
  await mkdir(join(d, 'real'), { mode: 0o700 });
  await symlink(join(d, 'real'), join(d, 'link'));
  await assert.rejects(acquireLock(join(d, 'link', 'runner.lock')), /must be a directory, not a symlink/);
});

test('a stale lock from a dead pid is reclaimed; a lock path that is a symlink is not followed', async () => {
  const d = await tmp();
  const stateDir = join(d, 'state');
  await mkdir(stateDir, { mode: 0o700 });
  await writeFile(join(stateDir, 'runner.lock'), '999999999\n');
  const lock = await acquireLock(lockPath({ state_dir: stateDir }));
  await lock.release();

  await writeFile(join(d, 'target'), 'keep\n');
  await symlink(join(d, 'target'), join(stateDir, 'runner.lock'));
  const again = await acquireLock(lockPath({ state_dir: stateDir }));
  await again.release();
  assert.equal(await readFile(join(d, 'target'), 'utf8'), 'keep\n', 'the symlink target was never written');
});
