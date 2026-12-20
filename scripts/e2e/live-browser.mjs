#!/usr/bin/env node
// Live browser check of a running Proofyard server (no mocks, no fixtures).
//   node scripts/e2e/live-browser.mjs --base http://HOST:PORT/proofyard --out DIR
// Needs a runner online and at least one PASS receipt per challenge (run s10-e2e.mjs main first).
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { chromium } from '@playwright/test';

const { values: opt } = parseArgs({ options: { base: { type: 'string' }, out: { type: 'string', default: '/tmp/proofyard-browser' } } });
// WebCrypto Ed25519 and the COOP header need a secure context. Production is https. For a plain http test
// server on a raw IP, the browser reaches it as proofyard.localhost, which Chromium treats as secure, and
// resolves that name to the real IP. The HTTP traffic is unchanged.
const url = new URL(opt.base);
const resolverRules = /^[\d.]+$/.test(url.hostname) ? [`--host-resolver-rules=MAP proofyard.localhost ${url.hostname}`] : [];
if (resolverRules.length) url.hostname = 'proofyard.localhost';
const base = url.toString().replace(/\/$/, '');
mkdirSync(opt.out, { recursive: true });

const results = [];
let failed = 0;
function check(name, ok, detail = '') {
  results.push({ name, ok: Boolean(ok), detail: String(detail) });
  if (!ok) failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

async function step(name, fn) {
  try {
    const detail = await fn();
    check(name, true, detail ?? '');
  } catch (error) {
    check(name, false, error.message.split('\n')[0]);
  }
}

const expectText = async (page, selector, re, timeout = 15000) => {
  await page.waitForFunction(([sel, src]) => new RegExp(src).test(document.querySelector(sel)?.textContent ?? ''), [selector, re.source], { timeout });
};

const started = Date.now();
const browser = await chromium.launch({ args: resolverRules });
const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
const page = await context.newPage();
const problems = [];
page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
page.on('requestfailed', (r) => problems.push(`requestfailed: ${r.url()} ${r.failure()?.errorText}`));
page.on('response', (r) => r.status() >= 400 && problems.push(`http ${r.status()}: ${r.url()}`));
const browserGet = (path) =>
  page.evaluate(async (target) => {
    const res = await fetch(target);
    return { status: res.status, bytes: (await res.arrayBuffer()).byteLength };
  }, new URL(path.replace(/^\//, ''), `${base}/`).toString());
const shot = (name) => page.screenshot({ path: join(opt.out, `${name}.png`), fullPage: true });

await step('/proofyard/ loads with the Challenges view', async () => {
  const t0 = Date.now();
  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  await page.waitForSelector('h1');
  const h1 = await page.locator('h1').first().textContent();
  if (h1.trim() !== 'Challenges') throw new Error(`h1 is ${h1}`);
  await shot('challenges');
  return `${Date.now() - t0} ms`;
});

await step('runner pill shows online', async () => {
  await page.waitForFunction(() => document.querySelector('#runner-pill')?.getAttribute('data-state') === 'online', null, { timeout: 15000 });
  return (await page.locator('#runner-pill').textContent()).trim();
});

await step('three challenge cards (Kani, Verus, CBMC)', async () => {
  const n = await page.locator('[data-testid="challenge-list"] .challenge-card').count();
  if (n !== 3) throw new Error(`${n} cards`);
  const tools = await page.locator('.challenge-card .badge-tool').allTextContents();
  return tools.join(',');
});

await step('no fixture banner on the live site', async () => {
  if ((await page.locator('#fixture-banner').count()) !== 0) throw new Error('fixture banner visible');
});

await step('challenge detail page renders pins and the bundle link', async () => {
  await page.goto(`${base}/#/challenges/CE-002`, { waitUntil: 'networkidle' });
  await expectText(page, '[data-testid="challenge-meta"]', /sha256:7edc40ecfc6b/);
  const href = await page.locator('[data-testid="bundle-link"]').getAttribute('href');
  const res = await browserGet(href);
  if (res.status !== 200) throw new Error(`bundle ${res.status}`);
  await shot('challenge-ce-002');
  return `bundle ${res.status} ${res.bytes} bytes`;
});

await step('leaderboard ranks all three challenges', async () => {
  await page.goto(`${base}/#/leaderboard`, { waitUntil: 'networkidle' });
  await page.waitForSelector('[data-testid="board"]');
  const boards = await page.locator('[data-testid="board"]').evaluateAll((els) => els.map((e) => ({ id: e.getAttribute('data-challenge'), rows: e.querySelectorAll('tbody tr').length })));
  if (boards.length !== 3 || boards.some((b) => b.rows < 1)) throw new Error(JSON.stringify(boards));
  await shot('leaderboard');
  return boards.map((b) => `${b.id}:${b.rows}`).join(' ');
});

await step('receipts explorer lists real receipts', async () => {
  await page.goto(`${base}/#/receipts`, { waitUntil: 'networkidle' });
  await page.waitForSelector('[data-testid="receipt-list"] tbody tr');
  const n = await page.locator('[data-testid="receipt-list"] tbody tr').count();
  await shot('receipts');
  if (n < 3) throw new Error(`only ${n} rows`);
  return `${n} rows`;
});

for (const [label, pick] of [['a PASS receipt', 'PASS'], ['a FAIL receipt', 'FAIL']]) {
  await step(`WebCrypto Ed25519 verifies ${label} signed by the Spark runner`, async () => {
    await page.goto(`${base}/#/receipts`, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="receipt-list"] tbody tr');
    const row = page.locator('[data-testid="receipt-list"] tbody tr', { hasText: pick }).first();
    if ((await row.count()) === 0) throw new Error(`no ${pick} row`);
    await row.locator('a').first().click();
    await page.waitForSelector('#verify-btn');
    await page.locator('#verify-btn').click();
    await page.waitForSelector('#verify-result');
    const result = await page.locator('#verify-result').getAttribute('data-result');
    if (result !== 'PASS') throw new Error(`verify-result ${result}`);
    const ok = await page.locator('#verify-result [data-state="ok"]').count();
    if (pick === 'PASS') await shot('receipt-verify-pass');
    return `${ok} steps ok`;
  });
}

await step('tampering a receipt in the page flips verification to FAIL', async () => {
  await page.locator('#tamper-btn').click();
  await page.waitForFunction(() => document.querySelector('#verify-result')?.getAttribute('data-result') === 'FAIL', null, { timeout: 10000 });
  await shot('receipt-verify-tampered');
});

await step('log hash matches the receipt log_sha256 (when a log is stored)', async () => {
  await page.goto(`${base}/#/receipts`, { waitUntil: 'networkidle' });
  await page.waitForSelector('[data-testid="receipt-list"] tbody tr');
  await page.locator('[data-testid="receipt-list"] tbody tr', { hasText: 'PASS' }).first().locator('a').first().click();
  await page.waitForSelector('[data-testid="receipt-hashes"]');
  const status = await page.locator('[data-testid="log-hash-status"]').getAttribute('data-status').catch(() => 'absent');
  if (status === 'mismatch') throw new Error('log hash mismatch');
  return status;
});

await step('For Agents page shows the live quickstart and MCP config', async () => {
  await page.goto(`${base}/#/agents`, { waitUntil: 'networkidle' });
  await expectText(page, '#curl-quickstart', /\/api\/v1\/submissions/);
  await expectText(page, '#mcp-config', /"url"/);
  await shot('agents');
});

await step('About page renders the security model', async () => {
  await page.goto(`${base}/#/about`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'Security and sandbox model' }).waitFor({ timeout: 10000 });
});

for (const p of ['/skill.md', '/PROBLEM.md', '/llms.txt', '/quickstart.sh', '/api/v1/challenges/CE-001/bundle.tar.gz', '/api/v1/challenges/CE-003/bundle.tar.gz', '/keys/runner-ed25519.pub']) {
  await step(`GET ${p} is 200`, async () => {
    const res = await browserGet(p);
    if (res.status !== 200) throw new Error(`status ${res.status}`);
    return `${res.bytes} bytes`;
  });
}

await step('zero console errors, page errors, failed requests or 4xx/5xx during the session', async () => {
  if (problems.length) throw new Error(problems.slice(0, 4).join(' | '));
});

await browser.close();
const summary = { base: opt.base, browser_base: base, started_at: new Date(started).toISOString(), total_ms: Date.now() - started, results, failed, problems };
writeFileSync(join(opt.out, 'evidence-browser.json'), JSON.stringify(summary, null, 2));
console.log(`\nbrowser: ${results.length - failed}/${results.length} checks passed in ${(summary.total_ms / 1000).toFixed(1)} s`);
process.exit(failed === 0 ? 0 : 1);
