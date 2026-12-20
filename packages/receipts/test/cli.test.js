import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReceipt } from '../src/index.js';
import { sampleCore, sampleRun, keys, otherKeys, flipHexDigit } from './helpers.js';

const BIN = fileURLToPath(new URL('../bin/proofyard-receipt.js', import.meta.url));
let dir;
let receiptPath;
let pubPath;
let receipt;

function cli(args, input) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', input });
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'proofyard-receipt-'));
  receipt = buildReceipt({ core: sampleCore(), run: sampleRun() }, keys().privateKeyPem);
  receiptPath = join(dir, 'receipt.json');
  pubPath = join(dir, 'runner.pub');
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
  writeFileSync(pubPath, keys().publicKeyPem);
});

after(() => rmSync(dir, { recursive: true, force: true }));

test('verify <file> --pubkey <pem file>: exit 0', () => {
  const r = cli(['verify', receiptPath, '--pubkey', pubPath]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^OK CE-001 PASS/);
  assert.match(r.stdout, /signature\s+valid/);
  assert.ok(r.stdout.includes(receipt.core_hash) && r.stdout.includes(receipt.receipt_hash));
});

test('verify accepts inline JSON, stdin and a hex public key', () => {
  assert.equal(cli(['verify', JSON.stringify(receipt), '--pubkey', keys().publicKeyHex]).status, 0);
  assert.equal(cli(['verify', '-', '--pubkey', pubPath], JSON.stringify(receipt)).status, 0);
  const hexFile = join(dir, 'pub.hex');
  writeFileSync(hexFile, keys().publicKeyHex + '\n');
  assert.equal(cli(['verify', receiptPath, '--pubkey', hexFile]).status, 0);
});

test('verify --json emits one machine-readable document', () => {
  const r = cli(['verify', receiptPath, '--pubkey', pubPath, '--json']);
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout), { ok: true, signature_checked: true, errors: [] });
});

test('without --pubkey the hashes are checked but the exit code is 3, never 0', () => {
  const r = cli(['verify', receiptPath]);
  assert.equal(r.status, 3);
  assert.match(r.stdout, /NOT CHECKED/);
  const j = cli(['verify', receiptPath, '--json']);
  assert.deepEqual(JSON.parse(j.stdout), { ok: true, signature_checked: false, errors: [] });
});

test('tampered receipt: exit 1 and a named error', () => {
  const bad = structuredClone(receipt);
  bad.core.metric.unsafe_blocks = 0;
  const p = join(dir, 'bad.json');
  writeFileSync(p, JSON.stringify(bad));
  const r = cli(['verify', p, '--pubkey', pubPath]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^INVALID/);
  assert.match(r.stdout, /CORE_HASH_MISMATCH/);
  assert.equal(cli(['verify', p]).status, 1, 'tamper is detected even without a key');
});

test('bad signature and wrong key: exit 1', () => {
  const bad = { ...receipt, sig: flipHexDigit(receipt.sig, 0) };
  assert.equal(cli(['verify', JSON.stringify(bad), '--pubkey', pubPath]).status, 1);
  const other = join(dir, 'other.pub');
  writeFileSync(other, otherKeys().publicKeyPem);
  const r = cli(['verify', receiptPath, '--pubkey', other]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /SIG_INVALID/);
});

test('malformed schema: exit 1 with SCHEMA error and a JSON pointer path', () => {
  const r = cli(['verify', JSON.stringify({ ...receipt, schema: 'nope' }), '--pubkey', pubPath]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /SCHEMA \/schema/);
});

test('input errors: exit 2', () => {
  assert.equal(cli(['verify', join(dir, 'missing.json'), '--pubkey', pubPath]).status, 2);
  assert.equal(cli(['verify', '{not json', '--pubkey', pubPath]).status, 2);
  assert.equal(cli(['verify', receiptPath, '--pubkey', join(dir, 'missing.pub')]).status, 2);
  const garbage = join(dir, 'garbage.pub');
  writeFileSync(garbage, 'garbage');
  assert.equal(cli(['verify', receiptPath, '--pubkey', garbage]).status, 1, 'a key that cannot be parsed is a verification failure');
  assert.equal(cli(['verify']).status, 2);
  assert.equal(cli(['verify', receiptPath, '--bogus']).status, 2);
  assert.equal(cli(['frobnicate']).status, 2);
  assert.equal(cli([]).status, 2);
});

test('help prints usage and exits 0', () => {
  const r = cli(['help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /proofyard-receipt verify/);
});

test('keygen writes a usable key pair with a 0600 private key, and refuses to overwrite', () => {
  const kdir = join(dir, 'keys');
  const r = cli(['keygen', kdir]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(statSync(join(kdir, 'private.pem')).mode & 0o777, 0o600);
  const hex = readFileSync(join(kdir, 'public.hex'), 'utf8').trim();
  assert.match(hex, /^[0-9a-f]{64}$/);
  assert.ok(!r.stdout.includes('PRIVATE'));
  const signed = buildReceipt({ core: sampleCore(), run: sampleRun() }, readFileSync(join(kdir, 'private.pem'), 'utf8'));
  assert.equal(cli(['verify', JSON.stringify(signed), '--pubkey', join(kdir, 'public.pem')]).status, 0);
  assert.equal(cli(['verify', JSON.stringify(signed), '--pubkey', join(kdir, 'public.hex')]).status, 0);
  assert.equal(cli(['keygen', kdir]).status, 2);
  assert.equal(cli(['keygen', kdir, '--force']).status, 0);
});
