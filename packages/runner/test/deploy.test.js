import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFile, writeFile, mkdir, chmod, symlink, stat, readlink, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { REPO_ROOT } from '../src/config.js';
import { tmp } from './helpers.js';

const DEPLOY = join(REPO_ROOT, 'deploy', 'runner');
const PUSH = join(DEPLOY, 'push.sh');
const BOOTSTRAP = join(DEPLOY, 'bootstrap-ubuntu-arm64.sh');

function directives(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const m = /^([A-Za-z]+)=(.*)$/.exec(line.trim());
    if (m) (out[m[1]] ??= []).push(m[2]);
  }
  return out;
}

test('the user unit carries the dedicated 4-vCPU/8GB limits and runs the runner from the current release', async () => {
  const d = directives(await readFile(join(DEPLOY, 'proofyard-runner.service'), 'utf8'));
  assert.deepEqual(d.MemoryMax, ['7G']);
  assert.deepEqual(d.CPUQuota, ['400%']);
  assert.deepEqual(d.AllowedCPUs, ['0-3']);
  assert.deepEqual(d.IOWeight, ['20']);
  assert.deepEqual(d.Nice, ['10']);
  assert.deepEqual(d.MemorySwapMax, ['0']);
  assert.deepEqual(d.KillMode, ['mixed']);
  assert.deepEqual(d.Restart, ['on-failure']);
  assert.deepEqual(d.WantedBy, ['default.target']);
  assert.match(d.ExecStart[0], /^%h\/\.local\/opt\/node\/bin\/node %h\/\.local\/opt\/proofyard-runner\/current\/packages\/runner\/bin\/proofyard-runner\.js run$/);
  assert.ok(Number(d.TimeoutStopSec[0]) > 45, 'systemd waits longer than the runner forced-exit timer');
  assert.equal(d.NoNewPrivileges, undefined, 'rootless podman needs setuid newuidmap');
  assert.equal(d.User, undefined, 'a user unit never sets User=');
  assert.ok(!Object.keys(d).some((k) => /^(DeviceAllow|EnvironmentFile|LoadCredential|SetCredential)$/.test(k)), 'no devices or secrets via the unit');
});

test('runner.json.example uses portable 4-vCPU/8GB defaults and derives runner_id from hostname', async () => {
  const ex = JSON.parse(await readFile(join(DEPLOY, 'runner.json.example'), 'utf8'));
  assert.equal(ex.runner_id, undefined, 'runner_id should default to <hostname>/<user>');
  assert.equal(ex.cpuset_cpus, '0-3');
  assert.equal(ex.guard.min_mem_available_gib, 4);
  assert.equal(ex.guard.max_psi_some_avg10, 10);
});

test('bootstrap-ubuntu-arm64.sh parses, is shellcheck-clean, and configures ufw, delegation, linger, and ssh keys', async () => {
  execFileSync('bash', ['-n', BOOTSTRAP]);
  const sc = spawnSync('shellcheck', ['-x', BOOTSTRAP], { encoding: 'utf8' });
  if (sc.error?.code !== 'ENOENT') assert.equal(sc.status, 0, sc.stdout);
  const help = spawnSync('bash', [BOOTSTRAP, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /usage:/);
  const text = await readFile(BOOTSTRAP, 'utf8');
  for (const pkg of ['podman', 'crun', 'uidmap', 'slirp4netns', 'fuse-overlayfs', 'passt', 'catatonit', 'ufw', 'curl', 'jq', 'git', 'ca-certificates']) {
    assert.match(text, new RegExp(`\\b${pkg}\\b`), `installs ${pkg}`);
  }
  assert.match(text, /ufw default deny incoming/);
  assert.match(text, /OpenSSH/);
  assert.match(text, /ufw --force enable/);
  assert.match(text, /Delegate=cpuset cpu io memory pids/);
  assert.match(text, /AllowedCPUs=\$\{ALLOWED_CPUS\}/);
  assert.match(text, /MemoryMax=\$\{MEMORY_MAX\}/);
  assert.match(text, /CPUQuota=\$\{CPU_QUOTA\}/);
  assert.match(text, /IOWeight=\$\{IO_WEIGHT\}/);
  assert.match(text, /loginctl enable-linger/);
  assert.match(text, /authorized_keys/);
  assert.ok(!/spark-1507/i.test(text), 'no host-specific references');
});

test('push.sh parses, is shellcheck-clean and never copies the private key off the target', async () => {
  execFileSync('bash', ['-n', PUSH]);
  const sc = spawnSync('shellcheck', ['-x', PUSH], { encoding: 'utf8' });
  if (sc.error?.code !== 'ENOENT') assert.equal(sc.status, 0, sc.stdout);
  const text = await readFile(PUSH, 'utf8');
  assert.ok(!/\b(scp|rsync|sftp)\b/.test(text), 'no file copy tools at all');
  const local = text.replace(/<<'REMOTE_SCRIPT'[\s\S]*?\nREMOTE_SCRIPT\n/, '');
  assert.ok(!/private\.pem/.test(local), 'the local half of push.sh never names private.pem');
  assert.match(text, /keygen "\$cfg"/);
  assert.match(text, /mode \$mode, expected 600/);
  assert.match(text, /enable-linger/);
  assert.match(text, /<"\$HMAC_SECRET_FILE"/, 'the HMAC secret travels on ssh stdin');
  assert.ok(!/HMAC_SECRET_FILE[^\n]*\bssh\b[^<\n]*\$\(cat/.test(text));
});

test('push.sh DRY_RUN touches nothing and shows the plan', () => {
  const r = spawnSync('bash', [PUSH, 'ce@runner-arm64'], { env: { ...process.env, DRY_RUN: '1', PATH: '/usr/bin:/bin' }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /target {7}ce@runner-arm64/);
  assert.match(r.stdout, /node {9}v22\./);
  assert.match(r.stdout, /--- remote script ---/);
  assert.equal(spawnSync('bash', [PUSH], { encoding: 'utf8' }).status, 2);
});

async function remoteScript() {
  const r = spawnSync('bash', [PUSH, 'ce@runner-arm64'], { env: { ...process.env, DRY_RUN: '1' }, encoding: 'utf8' });
  return r.stdout.split('--- remote script ---\n')[1];
}

async function fakeTarget() {
  const home = await tmp('pyr-home-');
  const bin = join(home, 'fakebin');
  await mkdir(bin);
  const log = join(home, 'systemctl.log');
  await writeFile(join(bin, 'systemctl'), `#!/bin/sh\necho "$*" >> ${log}\ncase "$*" in *is-active*) [ -f ${home}/active ] && exit 0; exit 3;; *restart*|*start*) touch ${home}/active;; *stop*) rm -f ${home}/active;; esac\nexit 0\n`);
  await writeFile(join(bin, 'loginctl'), '#!/bin/sh\n[ "$1" = show-user ] && echo yes\nexit 0\n');
  await writeFile(join(bin, 'journalctl'), '#!/bin/sh\nexit 0\n');
  await writeFile(join(bin, 'sleep'), '#!/bin/sh\nexit 0\n');
  for (const f of ['systemctl', 'loginctl', 'journalctl', 'sleep']) await chmod(join(bin, f), 0o755);
  const nodeDir = 'node-v22-test';
  await mkdir(join(home, '.local', 'opt', nodeDir, 'bin'), { recursive: true });
  await symlink(process.execPath, join(home, '.local', 'opt', nodeDir, 'bin', 'node'));
  await mkdir(join(home, '.cache', 'proofyard'), { recursive: true });
  return { home, bin, log, nodeDir };
}

function shipRelease(home, rel) {
  execFileSync('tar', ['-c', '-f', join(home, '.cache', 'proofyard', `release-${rel}.tar`), '--exclude=node_modules', '-C', REPO_ROOT, 'packages/runner', 'packages/receipts', 'challenges', 'deploy/runner']);
}

function runRemote(script, t, rel) {
  return spawnSync('bash', ['-s', '--', rel, t.nodeDir, '0'], {
    input: script,
    env: { HOME: t.home, USER: 'ce', PATH: `${t.bin}:/usr/bin:/bin`, XDG_RUNTIME_DIR: join(t.home, 'run') },
    encoding: 'utf8',
  });
}

test('remote half: generates the key on the target, refuses to go live without the HMAC secret, then activates', { timeout: 60_000 }, async () => {
  const script = await remoteScript();
  const t = await fakeTarget();
  const cfg = join(t.home, '.config', 'proofyard');

  shipRelease(t.home, '0123456789ab.000001');
  const first = runRemote(script, t, '0123456789ab.000001');
  assert.equal(first.status, 1);
  assert.match(first.stdout, /generated a new Ed25519 signing key/);
  assert.match(first.stderr, /check failed .* the live release is unchanged/);
  assert.equal((await stat(join(cfg, 'private.pem'))).mode & 0o777, 0o600);
  assert.equal((await stat(join(cfg, 'runner.json'))).mode & 0o777, 0o600);
  await assert.rejects(readlink(join(t.home, '.local', 'opt', 'proofyard-runner', 'current')), { code: 'ENOENT' });

  await writeFile(join(cfg, 'hmac.secret'), 'k'.repeat(48), { mode: 0o600 });
  const pem = await readFile(join(cfg, 'private.pem'), 'utf8');
  shipRelease(t.home, '0123456789ab.000002');
  const second = runRemote(script, t, '0123456789ab.000002');
  assert.equal(second.status, 0, second.stderr);
  assert.doesNotMatch(second.stdout, /generated a new/);
  assert.equal(await readFile(join(cfg, 'private.pem'), 'utf8'), pem, 'an existing key is never replaced');
  const pemBody = pem.split('\n').filter((l) => l && !l.startsWith('-----')).join('');
  assert.ok(!second.stdout.includes(pemBody) && !second.stderr.includes(pemBody), 'private key material is never printed');
  assert.match(second.stdout, /public key {2}[0-9a-f]{64}/);
  const base = join(t.home, '.local', 'opt', 'proofyard-runner');
  assert.equal(await readlink(join(base, 'current')), 'releases/0123456789ab.000002');
  assert.equal(await readlink(join(base, 'releases', '0123456789ab.000002', 'node_modules', '@proofyard', 'receipts')), '../../packages/receipts');
  assert.ok((await readdir(join(t.home, '.config', 'systemd', 'user'))).includes('proofyard-runner.service'));
  const calls = await readFile(t.log, 'utf8');
  assert.match(calls, /--user daemon-reload/);
  assert.match(calls, /--user enable proofyard-runner\.service/);
  assert.match(calls, /--user restart proofyard-runner\.service/);
  const harness = join(base, 'current', 'challenges', 'CE-001-ringbuf-repair');
  assert.equal((await stat(harness)).mode & 0o005, 0o005, 'challenge trees are world-readable for the container subuid');

  await chmod(join(cfg, 'private.pem'), 0o644);
  shipRelease(t.home, '0123456789ab.000003');
  const loose = runRemote(script, t, '0123456789ab.000003');
  assert.equal(loose.status, 1);
  assert.match(loose.stderr, /mode 644, expected 600/);
  assert.equal(await readlink(join(base, 'current')), 'releases/0123456789ab.000002');
});
