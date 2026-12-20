#!/usr/bin/env node
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { verifyReceipt, verifyReceiptHashes, generateKeyPair } from '../src/index.js';

const USAGE = `Usage:
  proofyard-receipt verify <file-or-json|-> [--pubkey <path|hex>] [--json]
  proofyard-receipt keygen <dir> [--force]

verify exit codes:
  0  schema, core_hash, receipt_hash and signature all verified
  1  receipt is invalid or has been tampered with
  2  usage or input error
  3  hashes verified but the signature was NOT checked (no --pubkey)

--pubkey accepts a file holding an SPKI PEM or 64 hex characters, or the 64 hex characters directly.
keygen writes private.pem (mode 0600), public.pem and public.hex into <dir>.
`;

function fail(message, code = 2) {
  process.stderr.write(`proofyard-receipt: ${message}\n`);
  process.exit(code);
}

function readReceiptInput(arg) {
  let text;
  if (arg === '-') text = readFileSync(0, 'utf8');
  else if (arg.trimStart().startsWith('{')) text = arg;
  else if (existsSync(arg)) text = readFileSync(arg, 'utf8');
  else fail(`no such file: ${arg}`);
  try {
    return JSON.parse(text);
  } catch (e) {
    return fail(`input is not valid JSON: ${e.message}`);
  }
}

function readPubkey(arg) {
  if (existsSync(arg)) return readFileSync(arg, 'utf8');
  if (/^[0-9a-fA-F]{64}$/.test(arg.trim())) return arg.trim();
  return fail(`no such public key file: ${arg}`);
}

function cmdVerify(args) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { pubkey: { type: 'string' }, json: { type: 'boolean' } },
  });
  if (positionals.length !== 1) fail('verify takes exactly one receipt argument\n' + USAGE);
  const receipt = readReceiptInput(positionals[0]);
  const signed = values.pubkey !== undefined;
  const result = signed ? verifyReceipt(receipt, readPubkey(values.pubkey)) : verifyReceiptHashes(receipt);
  const exit = !result.ok ? 1 : signed ? 0 : 3;
  if (values.json) {
    process.stdout.write(JSON.stringify({ ok: result.ok, signature_checked: signed && result.ok, errors: result.errors }) + '\n');
  } else if (!result.ok) {
    process.stdout.write('INVALID\n');
    for (const e of result.errors) process.stdout.write(`  ${e.code}${e.path ? ` ${e.path}` : ''}: ${e.message}\n`);
  } else {
    process.stdout.write(`OK ${receipt.core.challenge_id} ${receipt.core.verdict}\n`);
    process.stdout.write(`  core_hash     ${receipt.core_hash}\n  receipt_hash  ${receipt.receipt_hash}\n`);
    process.stdout.write(signed ? '  signature     valid\n' : '  signature     NOT CHECKED (pass --pubkey)\n');
  }
  process.exit(exit);
}

function cmdKeygen(args) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { force: { type: 'boolean' } } });
  if (positionals.length !== 1) fail('keygen takes exactly one directory argument\n' + USAGE);
  const dir = positionals[0];
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const priv = join(dir, 'private.pem');
  if (existsSync(priv) && !values.force) fail(`${priv} already exists (use --force to overwrite)`);
  const kp = generateKeyPair();
  writeFileSync(priv, kp.privateKeyPem, { mode: 0o600 });
  writeFileSync(join(dir, 'public.pem'), kp.publicKeyPem);
  writeFileSync(join(dir, 'public.hex'), kp.publicKeyHex + '\n');
  process.stdout.write(`public key  ${kp.publicKeyHex}\nkey id      ${kp.keyId}\nwrote       ${dir}/{private.pem,public.pem,public.hex}\n`);
}

const [cmd, ...rest] = process.argv.slice(2);
try {
  if (cmd === 'verify') cmdVerify(rest);
  else if (cmd === 'keygen') cmdKeygen(rest);
  else if (cmd === 'help' || cmd === '--help' || cmd === '-h') process.stdout.write(USAGE);
  else fail(USAGE);
} catch (e) {
  fail(e.message);
}
