#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { join } from 'node:path';
import { loadRunnerConfig, loadChallenges } from '../src/config.js';
import { loadSigningKey, loadHmacSecret } from '../src/keys.js';
import { ApiClient } from '../src/client.js';
import { PodmanDriver } from '../src/sandbox.js';
import { HostGuard } from '../src/host-guard.js';
import { ReceiptChain, JobFileStore } from '../src/chain.js';
import { acquireLock, lockPath } from '../src/lock.js';
import { Runner, RUNNER_VERSION } from '../src/runner.js';
import { runSelftest } from '../src/selftest.js';
import { harnessSha256 } from '../src/harness-hash.js';
import { createLogger } from '../src/log.js';

const USAGE = `proofyard-runner ${RUNNER_VERSION}

usage:
  proofyard-runner run                         claim, verify and sign jobs until SIGINT/SIGTERM
  proofyard-runner selftest [--quick] [--challenge CE-001] [--json]
  proofyard-runner check                       validate config, secrets and challenge pins (no network)
  proofyard-runner pubkey                      print the signing public key hex and key id
  proofyard-runner harness-hash <dir>          print harness_sha256 of a harness/ tree

configuration: PROOFYARD_CONFIG=<runner.json> plus PROOFYARD_* overrides (see README.md)`;

async function loadAll() {
  const config = await loadRunnerConfig();
  const challenges = await loadChallenges({ challengesDir: config.challenges_dir, imagesFile: config.images_file, refsDir: config.refs_dir });
  return { config, challenges };
}

function describe(challenges) {
  return [...challenges.values()].map((c) => ({
    id: c.id,
    version: c.version,
    image: c.digest ? `${c.image}@${c.digest}` : c.image,
    harness_sha256: c.harness_sha256 ?? null,
    timeout_s: c.timeout_s,
    has_native_step: c.has_native_step,
    status: c.pending ? `pending: ${c.pending_reason}` : 'ready',
  }));
}

async function cmdRun() {
  const log = createLogger({ level: process.env.PROOFYARD_LOG_LEVEL ?? 'info' });
  const { config, challenges } = await loadAll();
  const key = await loadSigningKey(config.signing_key_file);
  const secret = await loadHmacSecret(config.hmac_secret_file);
  const lock = await acquireLock(lockPath(config));
  const chain = new ReceiptChain(join(config.state_dir, 'receipts.jsonl'));
  await chain.assertHeadValid(key.publicKeyHex);
  const runner = new Runner({
    config,
    challenges,
    client: new ApiClient({ baseUrl: config.api_base, secret, runnerId: config.runner_id, allowHttp: config.allow_http }),
    driver: new PodmanDriver({ podman: config.podman }),
    guard: new HostGuard({
      meminfoPath: config.guard.meminfo_path,
      psiPath: config.guard.psi_path,
      minMemAvailableBytes: config.guard.min_mem_available_bytes,
      maxPsiSomeAvg10: config.guard.max_psi_some_avg10,
    }),
    chain,
    outbox: new JobFileStore(join(config.state_dir, 'outbox')),
    deadLetter: new JobFileStore(join(config.state_dir, 'dead-letter')),
    key,
    log,
  });
  for (const c of describe(challenges)) log.info('challenge', c);
  let signals = 0;
  const onSignal = (sig) => {
    if (++signals > 1) process.exit(130);
    runner.stop(sig);
    setTimeout(() => process.exit(1), 45_000).unref();
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);
  try {
    await runner.run();
  } finally {
    await lock.release();
  }
  log.info('runner stopped', runner.stats);
}

async function cmdSelftest(argv) {
  const { values } = parseArgs({ args: argv, options: { quick: { type: 'boolean' }, challenge: { type: 'string' }, json: { type: 'boolean' } } });
  const { config, challenges } = await loadAll();
  const lock = await acquireLock(lockPath(config));
  try {
    const print = values.json ? () => {} : (r) => process.stdout.write(`${r.ok ? 'ok  ' : 'FAIL'}  ${r.group.padEnd(34)} ${r.id.padEnd(20)} ${r.detail}\n`);
    const summary = await runSelftest({ config, challenges, driver: new PodmanDriver({ podman: config.podman }), quick: values.quick, only: values.challenge, onResult: print });
    if (values.json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    else process.stdout.write(`\nselftest ${summary.ok ? 'PASSED' : 'FAILED'} (${summary.results.filter((r) => r.ok).length}/${summary.results.length})\n`);
    process.exitCode = summary.ok ? 0 : 1;
  } finally {
    await lock.release();
  }
}

async function cmdCheck() {
  const { config, challenges } = await loadAll();
  const problems = [];
  let key = null;
  try {
    key = await loadSigningKey(config.signing_key_file);
  } catch (e) {
    problems.push(e.message);
  }
  try {
    await loadHmacSecret(config.hmac_secret_file);
  } catch (e) {
    problems.push(e.message);
  }
  const out = {
    runner_id: config.runner_id,
    api_base: config.api_base,
    cpuset_cpus: config.cpuset_cpus,
    key_id: key?.keyId ?? null,
    public_key_hex: key?.publicKeyHex ?? null,
    challenges: describe(challenges),
    problems,
  };
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  process.exitCode = problems.length ? 1 : 0;
}

async function cmdPubkey() {
  const config = await loadRunnerConfig();
  const key = await loadSigningKey(config.signing_key_file);
  process.stdout.write(`public key  ${key.publicKeyHex}\nkey id      ${key.keyId}\n`);
}

async function main(argv) {
  const [cmd = 'run', ...rest] = argv;
  if (cmd === 'run') return cmdRun();
  if (cmd === 'selftest') return cmdSelftest(rest);
  if (cmd === 'check') return cmdCheck();
  if (cmd === 'pubkey') return cmdPubkey();
  if (cmd === 'harness-hash') {
    if (rest.length !== 1) throw new Error('harness-hash takes exactly one directory');
    process.stdout.write(`${await harnessSha256(rest[0])}\n`);
    return;
  }
  if (cmd === '-h' || cmd === '--help' || cmd === 'help') {
    process.stdout.write(`${USAGE}\n`);
    return;
  }
  process.stderr.write(`unknown command ${cmd}\n${USAGE}\n`);
  process.exitCode = 2;
}

main(process.argv.slice(2)).catch((e) => {
  process.stderr.write(`proofyard-runner: ${e.message}\n`);
  process.exitCode = 1;
});
