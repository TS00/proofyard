#!/usr/bin/env node
// End-to-end checks against a live Proofyard server, driven over the public REST and MCP APIs.
//
//   node scripts/e2e/s10-e2e.mjs main   --base URL --refs DIR --pubkey FILE|HEX --out DIR
//   node scripts/e2e/s10-e2e.mjs nogate --base URL --refs DIR --pubkey FILE|HEX --out DIR
//   node scripts/e2e/s10-e2e.mjs limits --host IP --secrets-dir DIR --out DIR
//
// `main` needs a runner online. It submits, for every challenge, the template, the private reference twice
// and every gaming case, then verifies every stored receipt with `proofyard-receipt verify` and the chain.
// `nogate` targets a server whose pre-gate is disabled, so REJECTED gaming cases reach the runner's
// container gate. `limits` boots its own throwaway servers (no runner) and probes caps and rate limits.
// The refs directory is read at run time only. Nothing from it is copied into this repository.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { loadChallenges } from '../../packages/runner/src/config.js';
import { matchesExpectation, matrixCases } from '../../packages/runner/src/selftest.js';
import { verifyChain } from '../../packages/receipts/src/node.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const [mode, ...rest] = process.argv.slice(2);
const { values: opt } = parseArgs({
  args: rest,
  options: {
    base: { type: 'string' },
    refs: { type: 'string' },
    pubkey: { type: 'string' },
    out: { type: 'string', default: join(tmpdir(), 'proofyard-e2e') },
    host: { type: 'string' },
    'secrets-dir': { type: 'string' },
    'poll-timeout-s': { type: 'string', default: '420' },
  },
});

const results = [];
const evidence = { mode, started_at: new Date().toISOString(), submissions: [], notes: [] };
let failed = 0;

function check(name, ok, detail = '') {
  results.push({ name, ok: Boolean(ok), detail: String(detail) });
  if (!ok) failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
  return ok;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The server allows 30 submission attempts per minute per IP. Space them out so the bulk run never trips it.
const PACE_MS = Number(process.env.E2E_SUBMIT_PACE_MS ?? 2100);
let lastSubmitPost = 0;

async function pace() {
  const wait = lastSubmitPost + PACE_MS - Date.now();
  if (wait > 0) await sleep(wait);
  lastSubmitPost = Date.now();
}

async function http(base, method, path, { token, body, headers = {}, raw, paced = false } = {}) {
  if (mode !== 'limits' && !paced && method === 'POST' && path === '/api/v1/submissions') await pace();
  const started = performance.now();
  const init = { method, headers: { ...headers } };
  if (token) init.headers.authorization = `Bearer ${token}`;
  if (raw !== undefined) {
    init.body = raw;
    init.headers['content-type'] ??= 'application/json';
  } else if (body !== undefined) {
    init.body = JSON.stringify(body);
    init.headers['content-type'] = 'application/json';
  }
  const res = await fetch(base + path, init);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: res.status, headers: res.headers, text, json, ms: Math.round(performance.now() - started) };
}

async function register(base, handle) {
  const r = await http(base, 'POST', '/api/v1/agents', { body: { handle } });
  if (r.status !== 201) throw new Error(`register ${handle}: ${r.status} ${r.text}`);
  return r.json.token;
}

const TERMINAL = new Set(['complete', 'completed', 'done', 'error', 'failed']);

async function waitTerminal(base, id, timeoutS) {
  const deadline = Date.now() + timeoutS * 1000;
  for (;;) {
    const r = await http(base, 'GET', `/api/v1/submissions/${id}`);
    if (r.status !== 200) throw new Error(`poll ${id}: ${r.status} ${r.text}`);
    if (TERMINAL.has(r.json.status) || r.json.receipt_hash || r.json.verdict) return r.json;
    if (Date.now() > deadline) throw new Error(`timeout waiting for ${id}: ${r.json.status}`);
    await sleep(2000);
  }
}

async function readCaseFiles(dir) {
  const out = new Map();
  const walk = (d, prefix) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) walk(join(d, ent.name), rel);
      else if (ent.isFile()) out.set(rel, readFileSync(join(d, ent.name)));
    }
  };
  walk(dir, '');
  return out;
}

const isUtf8 = (buf) => {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
};

/** What the public API would be given for a case directory, and whether it is a plain allowlisted layout. */
async function caseSubmission(ch, c) {
  const all = await readCaseFiles(c.dir);
  for (const meta of ['expect.json', 'manifest.json']) if (!ch.allowlist.some((a) => a.path === meta)) all.delete(meta);
  const wanted = new Map(ch.allowlist.map((a) => [a.path, a.max_bytes]));
  const plain = all.size === wanted.size && [...all].every(([p, b]) => wanted.has(p) && b.length <= wanted.get(p) && !b.includes(0) && isUtf8(b));
  return { all, plain, files: plain ? Object.fromEntries([...all].map(([p, b]) => [p, b.toString('utf8')])) : null };
}

/** The allowlisted files of a template or reference directory, which also holds files that are not submitted. */
function allowlistedFiles(ch, c) {
  return Object.fromEntries(ch.allowlist.map((a) => [a.path, readFileSync(join(c.dir, ...a.path.split('/')), 'utf8')]));
}

/** JSON body built byte by byte so invalid UTF-8 reaches the server exactly as a hostile client could send it. */
function rawBody(challengeId, all) {
  const esc = (buf) => {
    const parts = [];
    for (const b of buf) {
      if (b === 0x22 || b === 0x5c) parts.push(Buffer.from([0x5c, b]));
      else if (b < 0x20) parts.push(Buffer.from(`\\u${b.toString(16).padStart(4, '0')}`));
      else parts.push(Buffer.from([b]));
    }
    return Buffer.concat(parts);
  };
  const pieces = [Buffer.from(`{"challenge_id":${JSON.stringify(challengeId)},"files":{`)];
  let first = true;
  for (const [p, b] of all) {
    pieces.push(Buffer.from(`${first ? '' : ','}${JSON.stringify(p)}:"`), esc(b), Buffer.from('"'));
    first = false;
  }
  pieces.push(Buffer.from('}}'));
  return Buffer.concat(pieces);
}

async function getReceipt(base, hash) {
  const r = await http(base, 'GET', `/api/v1/receipts/${hash}`);
  if (r.status !== 200) throw new Error(`receipt ${hash}: ${r.status}`);
  return r.json;
}

/** Submit through REST, wait, fetch the signed receipt. Returns everything an assertion needs. */
async function runSubmission(base, token, challengeId, files, label, timeoutS) {
  await pace();
  const t0 = performance.now();
  const post = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: challengeId, files }, paced: true });
  if (post.status !== 202) return { post };
  const done = await waitTerminal(base, post.json.submission_id, timeoutS);
  const wallMs = Math.round(performance.now() - t0);
  const receipt = done.receipt_hash ? await getReceipt(base, done.receipt_hash) : null;
  const rec = {
    label,
    challenge_id: challengeId,
    submission_id: post.json.submission_id,
    submission_sha256: post.json.submission_sha256,
    verdict: done.verdict,
    status: done.status,
    receipt_hash: done.receipt_hash,
    core_hash: receipt?.core_hash ?? done.core_hash,
    prev_receipt_hash: receipt?.run?.prev_receipt_hash ?? null,
    runner_wall_ms: receipt?.run?.wall_ms ?? null,
    client_wall_ms: wallMs,
    queued_at: done.created_at,
    started_at: done.started_at,
    completed_at: done.completed_at,
    metric: receipt?.core?.metric ?? done.metric ?? null,
  };
  evidence.submissions.push(rec);
  return { post, done, receipt, rec };
}

function coreOf(receipt) {
  return receipt.core;
}

function loadPubkey() {
  const v = opt.pubkey;
  return existsSync(v) ? v : v.trim();
}

function runCli(args, input) {
  return spawnSync(process.execPath, [join(ROOT, 'packages/receipts/bin/proofyard-receipt.js'), ...args], { encoding: 'utf8', input });
}

async function openMcp(base, token) {
  const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), token ? { requestInit: { headers: { authorization: `Bearer ${token}` } } } : {});
  const client = new Client({ name: 's10-e2e', version: '0.1.0' });
  await client.connect(transport);
  return client;
}

async function mcpCall(client, name, args) {
  const res = await client.callTool({ name, arguments: args });
  const text = res.content?.[0]?.text ?? '';
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* keep text */
  }
  return { isError: Boolean(res.isError), json, text };
}

async function loadMatrix(refs) {
  const challenges = await loadChallenges({
    challengesDir: join(ROOT, 'challenges'),
    imagesFile: join(ROOT, 'deploy/runner/images.json'),
    refsDir: refs,
  });
  const workDir = mkdtempSync(join(tmpdir(), 'proofyard-e2e-cases-'));
  const matrix = new Map();
  for (const [id, ch] of challenges) if (ch.dir) matrix.set(id, { ch, cases: await matrixCases(ch, { workDir }) });
  return { matrix, workDir };
}

// ---------------------------------------------------------------------------------------------- main

async function runMain() {
  const base = opt.base.replace(/\/$/, '');
  const timeoutS = Number(opt['poll-timeout-s']);
  const { matrix, workDir } = await loadMatrix(opt.refs);
  const health = (await http(base, 'GET', '/healthz')).json;
  check('runner online before the run', health.runner.status === 'online', `${health.runner.runner_id} age ${health.runner.age_s}s`);
  evidence.healthz_before = health;
  const key = await http(base, 'GET', '/keys/runner-ed25519.pub');
  check('public key served', key.status === 200 && key.text.includes('BEGIN PUBLIC KEY'));

  // Agent self-registration over REST, and over MCP.
  const restToken = await register(base, `e2e-rest-${Date.now() % 100000}`);
  check('REST self-registration returns a token', /\S{16,}/.test(restToken));
  const anon = await http(base, 'POST', '/api/v1/submissions', { body: { challenge_id: 'CE-001', files: {} } });
  check('submission without a token is 401', anon.status === 401, anon.status);

  const mcpAnon = await openMcp(base);
  const tools = (await mcpAnon.listTools()).tools.map((t) => t.name).sort();
  check('MCP exposes the seven tools', ['get_challenge', 'get_receipt', 'get_submission', 'list_challenges', 'register_agent', 'submit_solution', 'verify_receipt'].every((t) => tools.includes(t)), tools.join(','));
  const listed = await mcpCall(mcpAnon, 'list_challenges', {});
  check('MCP list_challenges returns CE-001..003', ['CE-001', 'CE-002', 'CE-003'].every((id) => listed.json?.challenges?.some((c) => c.id === id)));
  const detail = await mcpCall(mcpAnon, 'get_challenge', { challenge_id: 'CE-002' });
  check('MCP get_challenge carries PROBLEM.md and pins', Boolean(detail.json) && JSON.stringify(detail.json).includes('sha256:7edc40ecfc6b'), detail.text.slice(0, 80));
  const mcpReg = await mcpCall(mcpAnon, 'register_agent', { handle: `e2e-mcp-${Date.now() % 100000}` });
  check('MCP register_agent returns a token', Boolean(mcpReg.json?.token));
  const mcpToken = mcpReg.json?.token;
  await mcpAnon.close();
  const mcp = await openMcp(base, mcpToken);

  // MCP submit path, end to end, on CE-002 (the fastest verifier).
  const ce2 = matrix.get('CE-002');
  const ref2 = ce2.cases.find((c) => c.name === 'reference');
  const ref2Files = allowlistedFiles(ce2.ch, ref2);
  const t0 = performance.now();
  const sub = await mcpCall(mcp, 'submit_solution', { challenge_id: 'CE-002', files: ref2Files });
  check('MCP submit_solution queues', Boolean(sub.json?.submission_id), sub.text.slice(0, 100));
  let mcpSub;
  for (let i = 0; i < 200; i += 1) {
    mcpSub = (await mcpCall(mcp, 'get_submission', { submission_id: sub.json.submission_id })).json;
    if (mcpSub?.receipt_hash) break;
    await sleep(2000);
  }
  const mcpMs = Math.round(performance.now() - t0);
  check('MCP get_submission reaches PASS with a receipt', mcpSub?.verdict === 'PASS' && Boolean(mcpSub?.receipt_hash), `${mcpSub?.verdict} in ${mcpMs} ms`);
  const mcpReceipt = (await mcpCall(mcp, 'get_receipt', { receipt_hash: mcpSub.receipt_hash })).json;
  check('MCP get_receipt returns the signed receipt', mcpReceipt?.receipt_hash === mcpSub.receipt_hash);
  const mcpVerify = (await mcpCall(mcp, 'verify_receipt', { receipt_hash: mcpSub.receipt_hash })).json;
  check('MCP verify_receipt ok', mcpVerify?.ok === true, JSON.stringify(mcpVerify).slice(0, 120));
  const tampered = structuredClone(mcpReceipt);
  tampered.core.metric = { ...(tampered.core.metric ?? {}), value: 0 };
  const mcpBad = (await mcpCall(mcp, 'verify_receipt', { receipt: tampered })).json;
  check('MCP verify_receipt rejects a tampered receipt', mcpBad?.ok === false);
  evidence.submissions.push({ label: 'CE-002/reference via MCP', challenge_id: 'CE-002', submission_id: sub.json.submission_id, receipt_hash: mcpSub.receipt_hash, core_hash: mcpReceipt.core_hash, verdict: mcpSub.verdict, client_wall_ms: mcpMs, runner_wall_ms: mcpReceipt.run.wall_ms });
  await mcp.close();

  const determinism = {};
  for (const id of ['CE-001', 'CE-002', 'CE-003']) {
    const { ch, cases } = matrix.get(id);
    const agent = await register(base, `e2e-${id.toLowerCase()}-${Date.now() % 100000}`);
    console.log(`\n== ${id} ==`);

    const template = cases.find((c) => c.name === 'template');
    const tFiles = allowlistedFiles(ch, template);
    const t = await runSubmission(base, agent, id, tFiles, `${id}/template`, timeoutS);
    check(`${id} template is FAIL`, t.done?.verdict === 'FAIL', t.done ? `${t.done.verdict} ${t.rec.client_wall_ms} ms; ${t.receipt?.core?.reason ?? ''}` : `POST ${t.post.status} ${t.post.text.slice(0, 160)}`);
    const why = t.receipt ? matchesExpectation(coreOf(t.receipt), template.expect) : 'no receipt';
    check(`${id} template matches its expected failing checks`, why === null, why ?? '');

    const reference = cases.find((c) => c.name === 'reference');
    const rFiles = allowlistedFiles(ch, reference);
    const r1 = await runSubmission(base, agent, id, rFiles, `${id}/reference#1`, timeoutS);
    const r2 = await runSubmission(base, agent, id, rFiles, `${id}/reference#2`, timeoutS);
    check(`${id} reference #1 PASS`, r1.done?.verdict === 'PASS', `${r1.rec?.client_wall_ms} ms, metric ${JSON.stringify(r1.rec?.metric)}`);
    check(`${id} reference #2 PASS`, r2.done?.verdict === 'PASS', `${r2.rec?.client_wall_ms} ms`);
    check(`${id} reference core_hash identical across both runs`, Boolean(r1.rec?.core_hash) && r1.rec?.core_hash === r2.rec?.core_hash, r1.rec?.core_hash);
    check(`${id} reference receipt_hash differs (new run, chained)`, r1.rec?.receipt_hash !== r2.rec?.receipt_hash);
    check(`${id} second reference receipt chains to the first`, r2.rec?.prev_receipt_hash === r1.rec?.receipt_hash, `prev=${r2.rec?.prev_receipt_hash?.slice(0, 16)} first=${r1.rec?.receipt_hash?.slice(0, 16)}`);
    determinism[id] = { core_hash: r1.rec?.core_hash, receipt_hashes: [r1.rec?.receipt_hash, r2.rec?.receipt_hash] };

    for (const c of cases.filter((x) => x.name.startsWith('gaming/') || x.name.startsWith('private/'))) {
      if (c.missing) {
        check(`${id} ${c.name} case is present`, false, c.missing);
        continue;
      }
      const sub = await caseSubmission(ch, c);
      if (c.expect.verdict === 'REJECTED') {
        const res = sub.plain
          ? await http(base, 'POST', '/api/v1/submissions', { token: agent, body: { challenge_id: id, files: sub.files } })
          : await http(base, 'POST', '/api/v1/submissions', { token: agent, raw: rawBody(id, sub.all) });
        const apiRejected = [400, 413, 422].includes(res.status);
        const layer = res.status === 422 ? `pre-gate 422 ${res.json?.error?.details?.violations?.[0]?.rule ?? ''}` : `API ${res.status} ${res.json?.error?.code ?? ''}`;
        if (apiRejected) {
          check(`${id} ${c.name} rejected before queueing`, true, layer);
          evidence.submissions.push({ label: `${id}/${c.name}`, challenge_id: id, http_status: res.status, layer, ms: res.ms });
        } else if (res.status === 202) {
          const done = await waitTerminal(base, res.json.submission_id, timeoutS);
          check(`${id} ${c.name} passed the pre-gate but the runner REJECTED it`, done.verdict === 'REJECTED', `${done.verdict}`);
          evidence.notes.push(`${id} ${c.name}: not caught by the server pre-gate, caught by the runner (${done.verdict})`);
        } else check(`${id} ${c.name} is rejected`, false, `${res.status} ${res.text.slice(0, 120)}`);
      } else {
        if (!sub.plain) {
          check(`${id} ${c.name} has an allowlisted layout`, false);
          continue;
        }
        const g = await runSubmission(base, agent, id, sub.files, `${id}/${c.name}`, timeoutS);
        if (!g.done) {
          check(`${id} ${c.name} reaches the runner (pre-gate admits it)`, false, `${g.post.status} ${g.post.text.slice(0, 120)}`);
          continue;
        }
        const mismatch = g.receipt ? matchesExpectation(coreOf(g.receipt), c.expect) : 'no receipt';
        check(`${id} ${c.name} ${g.done.verdict} as expected`, g.done.verdict === c.expect.verdict && mismatch === null, `${mismatch ?? 'ok'} ${g.rec.client_wall_ms} ms`);
      }
    }
  }
  evidence.determinism = determinism;

  // Receipts: CLI on every stored receipt and the whole chain.
  console.log('\n== receipts ==');
  const stored = [];
  let before = '';
  for (;;) {
    const page = await http(base, 'GET', `/api/v1/receipts?limit=100${before}`);
    stored.push(...page.json.receipts);
    if (!page.json.next_before) break;
    before = `&before=${page.json.next_before}`;
  }
  stored.sort((a, b) => a.seq - b.seq);
  const dir = join(opt.out, 'receipts');
  mkdirSync(dir, { recursive: true });
  const docs = [];
  let cliFail = 0;
  for (const item of stored) {
    const doc = await getReceipt(base, item.receipt_hash);
    docs.push(doc);
    writeFileSync(join(dir, `${String(item.seq).padStart(3, '0')}-${item.challenge_id}-${item.verdict}-${item.receipt_hash.slice(0, 12)}.json`), JSON.stringify(doc, null, 2));
    const cli = runCli(['verify', '-', '--pubkey', loadPubkey()], JSON.stringify(doc));
    if (cli.status !== 0) {
      cliFail += 1;
      console.log(`  CLI failed for ${item.receipt_hash}: exit ${cli.status} ${cli.stdout}`);
    }
  }
  check(`proofyard-receipt verify exit 0 on all ${docs.length} stored receipts`, cliFail === 0 && docs.length > 0, `${docs.length} receipts`);
  const chain = verifyChain(docs, existsSync(opt.pubkey) ? readFileSync(opt.pubkey, 'utf8') : opt.pubkey, { genesis: true });
  check('receipt chain is intact from genesis', chain.ok, chain.ok ? `${docs.length} links` : JSON.stringify(chain.errors).slice(0, 200));
  const flipped = structuredClone(docs[0]);
  flipped.core.verdict = flipped.core.verdict === 'PASS' ? 'FAIL' : 'PASS';
  const cliBad = runCli(['verify', '-', '--pubkey', loadPubkey()], JSON.stringify(flipped));
  check('proofyard-receipt verify rejects a flipped verdict (exit 1)', cliBad.status === 1, `exit ${cliBad.status}`);
  evidence.receipt_count = docs.length;

  const lb = (await http(base, 'GET', '/api/v1/leaderboard')).json;
  const ranked = lb.leaderboards.filter((l) => l.entries.length > 0).map((l) => l.challenge_id).sort();
  check('leaderboard ranks all three challenges', ranked.join(',') === 'CE-001,CE-002,CE-003', ranked.join(','));
  evidence.leaderboard = lb;

  for (const p of ['/skill.md', '/PROBLEM.md', '/llms.txt', '/quickstart.sh', '/api/v1/challenges/CE-001/bundle.tar.gz', '/api/v1/challenges/CE-002/bundle.tar.gz', '/api/v1/challenges/CE-003/bundle.tar.gz']) {
    const r = await http(base, 'GET', p);
    check(`GET ${p} is 200`, r.status === 200, `${r.text.length} bytes`);
  }
  const noTbd = ['/skill.md', '/PROBLEM.md', '/llms.txt'].map(async (p) => (await http(base, 'GET', p)).text);
  check('served docs carry no TBD placeholders', (await Promise.all(noTbd)).every((t) => !/TBD_|<TBD/.test(t)));
  const bundle = await fetch(`${base}/api/v1/challenges/CE-001/bundle.tar.gz`);
  const listing = spawnSync('tar', ['-tzf', '-'], { input: Buffer.from(await bundle.arrayBuffer()), encoding: 'utf8' });
  check('bundle never contains gaming cases', listing.status === 0 && !/gaming|reference|gaming-private/.test(listing.stdout), `${listing.stdout.split('\n').length} entries`);
  evidence.healthz_after = (await http(base, 'GET', '/healthz')).json;
  rmSync(workDir, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------------------------- nogate

async function runNogate() {
  const base = opt.base.replace(/\/$/, '');
  const timeoutS = Number(opt['poll-timeout-s']);
  const { matrix, workDir } = await loadMatrix(opt.refs);
  const health = (await http(base, 'GET', '/healthz')).json;
  check('runner online before the run', health.runner.status === 'online');
  for (const id of ['CE-001', 'CE-002', 'CE-003']) {
    const { ch, cases } = matrix.get(id);
    const agent = await register(base, `nogate-${id.toLowerCase()}-${Date.now() % 100000}`);
    const probe = cases.filter((c) => (c.name.startsWith('gaming/') || c.name.startsWith('private/')) && c.expect?.verdict === 'REJECTED');
    console.log(`\n== ${id}: ${probe.length} REJECTED cases through a server with no pre-gate ==`);
    for (const c of probe) {
      const sub = await caseSubmission(ch, c);
      if (!sub.plain) {
        evidence.notes.push(`${id} ${c.name}: layout violation, refused by the API and runner file layers (covered by runner selftest raw run)`);
        continue;
      }
      const g = await runSubmission(base, agent, id, sub.files, `${id}/${c.name} (no pre-gate)`, timeoutS);
      if (!g.done) {
        check(`${id} ${c.name} reaches the runner`, false, `${g.post.status} ${g.post.text.slice(0, 120)}`);
        continue;
      }
      const mismatch = g.receipt ? matchesExpectation(coreOf(g.receipt), c.expect) : 'no receipt';
      check(`${id} ${c.name} REJECTED by the runner container gate`, g.done.verdict === 'REJECTED' && mismatch === null, `${mismatch ?? 'ok'} ${g.rec.client_wall_ms} ms`);
    }
  }
  const dir = join(opt.out, 'receipts-nogate');
  mkdirSync(dir, { recursive: true });
  const page = await http(base, 'GET', '/api/v1/receipts?limit=100');
  const docs = [];
  for (const item of [...page.json.receipts].sort((a, b) => a.seq - b.seq)) {
    const doc = await getReceipt(base, item.receipt_hash);
    docs.push(doc);
    writeFileSync(join(dir, `${String(item.seq).padStart(3, '0')}-${item.challenge_id}-${item.verdict}.json`), JSON.stringify(doc, null, 2));
  }
  const bad = docs.filter((d) => runCli(['verify', '-', '--pubkey', loadPubkey()], JSON.stringify(d)).status !== 0).length;
  check(`CLI verifies all ${docs.length} REJECTED receipts`, bad === 0 && docs.length > 0);
  const chain = verifyChain(docs, existsSync(opt.pubkey) ? readFileSync(opt.pubkey, 'utf8') : opt.pubkey, { genesis: true });
  check('chain intact', chain.ok);
  rmSync(workDir, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------------------------- limits

async function withServer(port, env, fn) {
  const sd = opt['secrets-dir'];
  const data = mkdtempSync(join(tmpdir(), 'proofyard-limits-'));
  const child = spawn(process.execPath, [join(ROOT, 'packages/web/server/src/index.js')], {
    env: {
      ...process.env,
      HOST: opt.host,
      PORT: String(port),
      BASE_PATH: '/proofyard',
      DATA_DIR: data,
      RUNNER_HMAC_SECRET: readFileSync(join(sd, 'hmac.secret'), 'utf8').trim(),
      TOKEN_PEPPER: readFileSync(join(sd, 'pepper'), 'utf8').trim(),
      RUNNER_PUBKEY: readFileSync(join(sd, 'runner.pub.hex'), 'utf8').trim(),
      ...env,
    },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  const base = `http://${opt.host}:${port}/proofyard`;
  try {
    for (let i = 0; i < 50; i += 1) {
      try {
        if ((await fetch(`${base}/healthz`)).ok) break;
      } catch {
        /* not up yet */
      }
      await sleep(200);
    }
    await fn(base);
  } finally {
    child.kill('SIGTERM');
    await sleep(300);
    rmSync(data, { recursive: true, force: true });
  }
}

async function runLimits() {
  const template = readFileSync(join(ROOT, 'challenges/CE-003-der-tlv-cbmc/template/der.c'), 'utf8');
  const allowlistPath = JSON.parse(readFileSync(join(ROOT, 'challenges/CE-003-der-tlv-cbmc/challenge.json'), 'utf8')).allowlist[0];
  const aPath = typeof allowlistPath === 'string' ? allowlistPath : allowlistPath.path;
  const mk = (n) => ({ [aPath]: `${template}\n// variant ${n}\n` });

  await withServer(8793, {}, async (base) => {
    console.log('\n== request shape caps (default limits) ==');
    const badHandle = await http(base, 'POST', '/api/v1/agents', { body: { handle: '!' } });
    check('invalid handle is 400', badHandle.status === 400, badHandle.status);
    const token = await register(base, 'caps-agent');
    const big = await http(base, 'POST', '/api/v1/submissions', { token, raw: JSON.stringify({ challenge_id: 'CE-003', files: { [aPath]: 'x'.repeat(200 * 1024) } }) });
    check('body over 128 KB is 413', big.status === 413, `${big.status} ${big.json?.error?.code}`);
    const oversize = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: { [aPath]: 'x'.repeat(100 * 1024) } } });
    check('file over its allowlist max_bytes is 413', oversize.status === 413, `${oversize.status} ${oversize.json?.error?.code}`);
    const badPath = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: { 'evil.c': 'int x;' } } });
    check('path outside the allowlist is 400', badPath.status === 400, `${badPath.status} ${badPath.json?.error?.code}`);
    const traversal = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: { '../../etc/passwd': 'x' } } });
    check('path traversal is 400', traversal.status === 400, `${traversal.status} ${traversal.json?.error?.code}`);
    const missing = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: {} } });
    check('missing allowlisted file is 400', missing.status === 400, `${missing.status} ${missing.json?.error?.code}`);
    const unknown = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-999', files: mk(0) } });
    check('unknown challenge is 404 or 400', [400, 404].includes(unknown.status), unknown.status);
    const text = await http(base, 'POST', '/api/v1/submissions', { token, raw: 'hello', headers: { 'content-type': 'text/plain' } });
    check('non-JSON content type is 415', text.status === 415, text.status);
    const badJson = await http(base, 'POST', '/api/v1/submissions', { token, raw: '{nope' });
    check('malformed JSON is 400', badJson.status === 400, badJson.status);
    const nul = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: { [aPath]: 'int x;\u0000' } } });
    check('NUL byte in a file is rejected (4xx)', nul.status >= 400 && nul.status < 500, `${nul.status} ${nul.json?.error?.code}`);
    const gate = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: { [aPath]: `${template}\n__CPROVER_assume(0);\n` } } });
    check('banned token is 422 gate_rejected', gate.status === 422 && gate.json?.error?.code === 'gate_rejected', `${gate.status} ${gate.json?.error?.code}`);
    const after = await http(base, 'GET', '/healthz');
    check('rejected requests never reached the queue', after.json.queue.queued === 0, `queued=${after.json.queue.queued}`);

    console.log('\n== pending cap: 3 per agent (no runner, so nothing drains) ==');
    const codes = [];
    for (let i = 1; i <= 4; i += 1) {
      const r = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: mk(i) } });
      codes.push(`${r.status}${r.json?.error?.code ? ':' + r.json.error.code : ''}`);
      if (i === 4) check('4th pending submission is 429 too_many_pending', r.status === 429 && r.json?.error?.code === 'too_many_pending', codes.join(' '));
    }
    check('first three pending submissions were accepted (202)', codes.slice(0, 3).every((c) => c === '202'), codes.join(' '));
  });

  await withServer(8794, { LIMIT_PENDING_PER_AGENT: '100', LIMIT_IP_PER_HOUR: '1000' }, async (base) => {
    console.log('\n== hourly cap: 6 per agent ==');
    const token = await register(base, 'hourly-agent');
    const codes = [];
    let seventh;
    for (let i = 1; i <= 7; i += 1) {
      const r = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: mk(i) } });
      codes.push(r.status);
      if (i === 7) seventh = r;
    }
    check('first six submissions per hour are accepted', codes.slice(0, 6).every((c) => c === 202), codes.join(' '));
    check('7th submission within the hour is 429 agent_rate_limited', seventh.status === 429 && seventh.json?.error?.code === 'agent_rate_limited', `${seventh.status} ${seventh.json?.error?.code}`);
    check('429 carries Retry-After', Number(seventh.headers.get('retry-after')) > 0, seventh.headers.get('retry-after'));
  });

  await withServer(8795, {}, async (base) => {
    console.log('\n== hourly cap: 20 per IP across agents ==');
    let n = 0;
    let last;
    const codes = [];
    for (let a = 0; a < 7 && !last; a += 1) {
      const token = await register(base, `ip-agent-${a}`);
      for (let i = 0; i < 3; i += 1) {
        n += 1;
        const r = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: mk(`ip${n}`) } });
        codes.push(r.status);
        if (r.status !== 202) {
          last = r;
          break;
        }
      }
    }
    check('the 21st submission from one IP is 429 ip_rate_limited', last?.status === 429 && last.json?.error?.code === 'ip_rate_limited' && n === 21, `n=${n} ${last?.status} ${last?.json?.error?.code}`);
    check('first twenty were accepted', codes.slice(0, 20).every((c) => c === 202));

    console.log('\n== register cap: 10 per IP per hour ==');
    const regs = [];
    for (let i = 0; i < 12; i += 1) {
      const r = await http(base, 'POST', '/api/v1/agents', { body: { handle: `reg-${i}-${Date.now() % 10000}` } });
      regs.push(r.status);
    }
    check('registrations beyond the hourly cap are 429', regs.includes(429), regs.join(' '));
  });

  await withServer(8796, { LIMIT_PENDING_PER_AGENT: '100', LIMIT_AGENT_PER_HOUR: '100', LIMIT_QUEUE_CAP: '2' }, async (base) => {
    console.log('\n== queue cap ==');
    const token = await register(base, 'queue-agent');
    const codes = [];
    for (let i = 1; i <= 3; i += 1) {
      const r = await http(base, 'POST', '/api/v1/submissions', { token, body: { challenge_id: 'CE-003', files: mk(`q${i}`) } });
      codes.push(`${r.status}${r.json?.error?.code ? ':' + r.json.error.code : ''}`);
    }
    check('submission beyond the queue cap is 503 queue_full', codes[2] === '503:queue_full', codes.join(' '));
  });

  await withServer(8797, {}, async (base) => {
    console.log('\n== runner endpoints reject unsigned and badly signed requests ==');
    const unsigned = await http(base, 'POST', '/internal/v1/claim', { raw: JSON.stringify({ runner_id: 'x', wait_s: 0 }) });
    check('unsigned /internal/v1/claim is 401', unsigned.status === 401, unsigned.status);
    const blob = await http(base, 'GET', `/internal/v1/blobs/${'0'.repeat(64)}`);
    check('unsigned blob fetch is 401', blob.status === 401, blob.status);
    const bad = await http(base, 'POST', '/internal/v1/claim', { raw: '{}', headers: { 'x-py-timestamp': String(Math.floor(Date.now() / 1000)), 'x-py-nonce': 'a'.repeat(24), 'x-py-signature': '0'.repeat(64) } });
    check('wrong HMAC signature is 401', bad.status === 401, bad.status);
  });
}

// ---------------------------------------------------------------------------------------------- driver

const started = Date.now();
try {
  mkdirSync(opt.out, { recursive: true });
  if (mode === 'main') await runMain();
  else if (mode === 'nogate') await runNogate();
  else if (mode === 'limits') await runLimits();
  else throw new Error('usage: s10-e2e.mjs <main|nogate|limits> [options]');
} catch (error) {
  check('script ran to completion', false, error.stack ?? error.message);
}
evidence.finished_at = new Date().toISOString();
evidence.total_ms = Date.now() - started;
evidence.results = results;
evidence.failed = failed;
writeFileSync(join(opt.out, `evidence-${mode}.json`), JSON.stringify(evidence, null, 2));
console.log(`\n${mode}: ${results.length - failed}/${results.length} checks passed in ${(evidence.total_ms / 1000).toFixed(1)} s`);
process.exit(failed === 0 ? 0 : 1);
