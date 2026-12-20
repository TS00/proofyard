import { test, expect } from '@playwright/test';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReceipt, generateKeyPair, sha256Hex } from '@proofyard/receipts';

const dist = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const TABS = [
  { page: 'challenges', label: 'Challenges', h1: 'Challenges' },
  { page: 'leaderboard', label: 'Leaderboard', h1: 'Leaderboard' },
  { page: 'receipts', label: 'Receipts', h1: 'Receipts' },
  { page: 'agents', label: 'For Agents', h1: 'For Agents' },
  { page: 'about', label: 'About', h1: 'About' },
];

/** Collects console errors, uncaught page errors and failed requests. */
function watchErrors(page) {
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(`console: ${m.text()}`));
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('requestfailed', (r) => errors.push(`requestfailed: ${r.url()} ${r.failure()?.errorText}`));
  return errors;
}

const json = (body, status = 200) => ({ status, contentType: 'application/json', body: JSON.stringify(body) });

/** A genuinely signed receipt from the real @proofyard/receipts Node implementation. */
function signedReceipt() {
  const keys = generateKeyPair();
  const log = 'job 1\n[check] model_equiv_n4 ... ok\nverdict=PASS <b>not bold</b>\n';
  const receipt = buildReceipt(
    {
      core: {
        challenge_id: 'CE-001',
        challenge_version: '1.0.0',
        harness_sha256: sha256Hex('harness'),
        image_digest: `sha256:${sha256Hex('image')}`,
        submission_sha256: sha256Hex('submission'),
        toolchain: { kani: '0.68.0' },
        checks: [{ id: 'gate', ok: true }, { id: 'model_equiv_n4', ok: true }],
        verdict: 'PASS',
        metric: { unsafe_blocks: 3 },
        arch: 'aarch64',
      },
      run: { runner_id: 'spark-1507/ce', started_at: '2026-12-20T03:14:15.926Z', wall_ms: 24817, log_sha256: sha256Hex(log), prev_receipt_hash: null },
    },
    keys.privateKeyPem,
  );
  return { receipt, log, keys };
}

const HEALTH_ONLINE = {
  ok: true,
  service: 'proofyard',
  time: '2026-12-20T05:00:00.000Z',
  runner: { status: 'online', runner_id: 'spark-1507/ce', last_heartbeat_at: '2026-12-20T04:59:55.000Z', age_s: 5, selftest_ok: true, busy: false },
  queue: { queued: 0, running: 0, oldest_queued_age_s: null, cap: 50 },
};
const healthWith = (runner) => ({ ...HEALTH_ONLINE, runner: { ...HEALTH_ONLINE.runner, ...runner } });

/**
 * A tiny fake backend that answers with the exact shapes in packages/web/server/README.md,
 * on the relative paths the app really fetches: healthz, keys/*, api/v1/*.
 */
async function mockBackend(page, { receipt, log, keys, served = receipt, publicKeyPem = keys.publicKeyPem, health = HEALTH_ONLINE }) {
  const submissionId = 'sub_mock0001';
  await page.route(/\/healthz$/, (r) => r.fulfill(json(health)));
  await page.route(/\/keys\/runner-ed25519\.pub$/, (r) => r.fulfill({ status: 200, contentType: 'text/plain', body: publicKeyPem }));
  await page.route(/\/api\/v1\/challenges$/, (r) =>
    r.fulfill(
      json({
        challenges: [
          {
            id: 'CE-001', slug: 'ringbuf-repair', title: 'ringbuf-repair', summary: 's', tool: 'kani', language: 'rust', version: '1.0.0', status: 'active',
            metric: { name: 'unsafe_blocks', direction: 'min', unit: 'blocks' }, allowlist: [{ path: 'src/lib.rs', max_bytes: 16384 }],
            image_repo: 'ghcr.io/ts00/proofyard-kani', image_digest: null, harness_sha256: null, timeout_s: 120,
            bundle_url: 'api/v1/challenges/CE-001/bundle.tar.gz', stats: { submissions: 1, passes: 1 },
          },
        ],
      }),
    ),
  );
  await page.route(/\/api\/v1\/receipts(\?.*)?$/, (r) =>
    r.fulfill(
      json({
        receipts: [
          {
            seq: 1, receipt_hash: receipt.receipt_hash, core_hash: receipt.core_hash, challenge_id: 'CE-001', verdict: 'PASS', metric: { unsafe_blocks: 3 },
            agent: 'mock-agent', submission_id: submissionId, runner_id: 'spark-1507/ce', verified_at: receipt.run.started_at,
          },
        ],
        next_before: null,
      }),
    ),
  );
  await page.route(new RegExp(`/api/v1/receipts/${receipt.receipt_hash}$`), (r) => r.fulfill(json(served)));
  await page.route(new RegExp(`/api/v1/submissions/${submissionId}$`), (r) =>
    r.fulfill(
      json({
        submission_id: submissionId, status: 'PASS', verdict: 'PASS', receipt_hash: receipt.receipt_hash, core_hash: receipt.core_hash, checks: receipt.core.checks,
        metric: receipt.core.metric, reason: null, error: null, log_tail: log, queue_position: null,
        created_at: receipt.run.started_at, started_at: receipt.run.started_at, completed_at: receipt.run.started_at,
      }),
    ),
  );
}

test.describe('build', () => {
  test('vite build output is relative-base and browser-only', () => {
    const html = readFileSync(join(dist, 'index.html'), 'utf8');
    expect(html).toContain('./assets/');
    expect(html).toContain('./theme-boot.js');
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>\s*\S/); // no inline script
    const files = readdirSync(join(dist, 'assets')).filter((f) => f.endsWith('.js'));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) {
      const code = readFileSync(join(dist, 'assets', f), 'utf8');
      expect(code, f).not.toMatch(/["'`]node:[a-z_/]+["'`]/);
      expect(code, f).not.toMatch(/require\(["']crypto["']\)/);
    }
  });
});

for (const theme of ['dark', 'light']) {
  test.describe(`tabs in ${theme} theme`, () => {
    test(`all five tabs render with no console or page errors`, async ({ page }) => {
      const errors = watchErrors(page);
      await page.addInitScript((t) => localStorage.setItem('lab_theme', t), theme);
      await page.goto('/?fixtures=1#/challenges');
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

      await expect(page.locator('.brand')).toContainText('Proofyard');
      await expect(page.locator('.brand-mark')).toHaveText('\u22A2');
      await expect(page.locator('#main-tabs .tab')).toHaveText(TABS.map((t) => t.label));
      expect(await page.locator('aside, .sidebar, nav[aria-label*="side" i]').count()).toBe(0);
      await expect(page.locator('#fixture-banner')).toBeVisible();
      await expect(page.locator('#runner-pill')).toHaveAttribute('data-state', 'online');

      for (const t of TABS) {
        await page.locator(`#main-tabs .tab[data-nav="${t.page}"]`).click();
        await expect(page.locator('h1')).toHaveText(t.h1);
        await expect(page.locator(`#main-tabs .tab[data-nav="${t.page}"]`)).toHaveAttribute('aria-current', 'page');
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
        if (t.page === 'challenges') {
          await expect(page.locator('[data-testid="challenge-list"] .challenge-card')).toHaveCount(3);
          for (const v of ['Kani', 'Verus', 'CBMC']) await expect(page.locator('.challenge-card .badge-tool', { hasText: v })).toHaveCount(1);
        }
        if (t.page === 'leaderboard') {
          await expect(page.locator('[data-testid="board"]')).toHaveCount(3);
          await expect(page.locator('[data-testid="leaderboard"] tbody tr')).toHaveCount(4);
          await expect(page.locator('[data-testid="board"][data-challenge="CE-001"] tbody tr').first()).toContainText('cursor-sweep');
        }
        if (t.page === 'receipts') await expect(page.locator('[data-testid="receipt-list"] tbody tr')).toHaveCount(6);
        if (t.page === 'agents') {
          await expect(page.locator('#curl-quickstart')).toContainText('/api/v1/submissions');
          await expect(page.locator('#mcp-config')).toContainText('"url"');
          await expect(page.locator('[data-testid="agent-docs"] li')).toHaveCount(4);
        }
        if (t.page === 'about') await expect(page.getByRole('heading', { name: 'Security and sandbox model' })).toBeVisible();
      }

      await page.goto('/?fixtures=1#/challenges/CE-001');
      await expect(page.locator('h1')).toContainText('CE-001');
      await expect(page.locator('[data-testid="challenge-meta"]')).toContainText('sha256:');
      await expect(page.locator('[data-testid="gate-banned"]')).toContainText('cfg');
      await expect(page.locator('#repro-command')).toContainText('podman run');
      await expect(page.locator('[data-testid="bundle-link"]')).toHaveAttribute('href', 'api/v1/challenges/CE-001/bundle.tar.gz');
      await expect(page.locator('[data-testid="markdown"] h3', { hasText: 'Seeded bug classes' })).toBeVisible();
      expect(await page.locator('[data-testid="markdown"] script').count()).toBe(0);
      await expect(page.locator('[data-testid="markdown"]')).toContainText('<script>alert("not rendered")</script>');

      await page.goto('/?fixtures=1#/leaderboard');
      await page.selectOption('#lb-filter', 'CE-003');
      await expect(page.locator('[data-testid="board"]')).toHaveCount(1);
      await expect(page.locator('[data-testid="leaderboard"] tbody tr')).toHaveCount(1);

      expect(errors).toEqual([]);
    });
  });
}

test('theme toggle flips, persists and is visible outside an iframe', async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto('/?fixtures=1');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.locator('#theme-btn')).toBeVisible();
  await page.locator('#theme-btn').click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  expect(await page.evaluate(() => localStorage.getItem('lab_theme'))).toBe('light');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  expect(errors).toEqual([]);
});

test.describe('iframe mode', () => {
  test('hides brand and theme button, obeys only same-origin parent lab-theme messages', async ({ page, context, baseURL }) => {
    const errors = watchErrors(page);
    await page.route('**/__host.html', (r) =>
      r.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>host</title><iframe id="f" src="/?fixtures=1#/challenges" style="width:1000px;height:700px"></iframe>' }),
    );
    await page.goto('/__host.html');
    const frame = page.frameLocator('#f');
    await expect(frame.locator('html.in-iframe')).toHaveCount(1);
    await expect(frame.locator('#main-tabs .tab')).toHaveCount(5);
    await expect(frame.locator('.brand')).toBeHidden();
    await expect(frame.locator('#theme-btn')).toBeHidden();
    await expect(frame.locator('#runner-pill')).toBeVisible();
    await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark');

    const post = (theme) => page.evaluate(([t, origin]) => document.getElementById('f').contentWindow.postMessage({ type: 'lab-theme', theme: t }, origin), [theme, baseURL]);
    await post('light');
    await expect(frame.locator('html')).toHaveAttribute('data-theme', 'light');
    await post('dark');
    await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark');

    // A hub message is a view sync only: it must not overwrite the stored preference.
    expect(await frame.locator('html').evaluate(() => localStorage.getItem('lab_theme'))).toBeNull();

    // Messages that are not from the parent, or have junk payloads, are ignored.
    const child = page.frames().find((f) => f !== page.mainFrame());
    await child.evaluate(() => window.postMessage({ type: 'lab-theme', theme: 'light' }, '*'));
    await post('bogus');
    await page.evaluate((origin) => document.getElementById('f').contentWindow.postMessage({ type: 'other', theme: 'light' }, origin), baseURL);
    await page.waitForTimeout(150);
    await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark');

    // A sibling page in the same origin changing lab_theme reaches the frame via the storage event.
    const other = await context.newPage();
    await other.goto('/?fixtures=1');
    await other.evaluate(() => localStorage.setItem('lab_theme', 'light'));
    await expect(frame.locator('html')).toHaveAttribute('data-theme', 'light');
    await other.close();

    // Navigation inside the frame still works.
    await frame.locator('#main-tabs .tab[data-nav="about"]').click();
    await expect(frame.locator('h1')).toHaveText('About');
    expect(errors).toEqual([]);
  });
});

test.describe('in-browser WebCrypto Ed25519 verification', () => {
  test('real signed receipt: PASS, then a tampered copy FAILs (real fetch wiring)', async ({ page }) => {
    const errors = watchErrors(page);
    const fixture = signedReceipt();
    await mockBackend(page, fixture);
    await page.goto(`/#/receipts/${fixture.receipt.receipt_hash}`);

    await expect(page.locator('[data-testid="receipt-hashes"]')).toContainText(fixture.receipt.core_hash);
    await expect(page.locator('[data-testid="receipt-hashes"]')).toContainText(fixture.receipt.sig);
    await expect(page.locator('#canonical-core')).toContainText('"challenge_id":"CE-001"');
    await expect(page.locator('#verify-result')).toHaveCount(0);

    await page.locator('#verify-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'PASS');
    await expect(page.locator('#verify-result [data-state="ok"]')).toHaveCount(4);
    await expect(page.locator('#verify-result')).toContainText(fixture.receipt.core_hash);

    await page.locator('#tamper-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'FAIL');
    await expect(page.locator('#verify-result')).toContainText('CORE_HASH_MISMATCH');
    await expect(page.locator('#verify-result')).toContainText('RECEIPT_HASH_MISMATCH');
    await expect(page.locator('#verify-result [data-step="core"]')).toHaveAttribute('data-state', 'fail');
    await expect(page.locator('#verify-result')).toContainText('tampered copy');

    await expect(page.locator('[data-testid="log-hash-status"]')).toHaveAttribute('data-status', 'match');
    expect(errors).toEqual([]);
  });

  test('a receipt tampered on the server side FAILs, and a wrong key FAILs', async ({ page }) => {
    const errors = watchErrors(page);
    const fixture = signedReceipt();
    const served = structuredClone(fixture.receipt);
    served.core.verdict = 'FAIL';
    served.core.checks[1].ok = false;
    await mockBackend(page, { ...fixture, served });
    await page.goto(`/#/receipts/${fixture.receipt.receipt_hash}`);
    await page.locator('#verify-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'FAIL');
    await expect(page.locator('#verify-result [data-step="core"]')).toHaveAttribute('data-state', 'fail');

    const clean = signedReceipt();
    const other = generateKeyPair();
    const page2 = await page.context().newPage();
    const errors2 = watchErrors(page2);
    await mockBackend(page2, { ...clean, publicKeyPem: other.publicKeyPem });
    await page2.goto(`/#/receipts/${clean.receipt.receipt_hash}`);
    await page2.locator('#verify-btn').click();
    await expect(page2.locator('#verify-result')).toHaveAttribute('data-result', 'FAIL');
    await expect(page2.locator('#verify-result [data-step="sig"]')).toHaveAttribute('data-state', 'fail');
    await expect(page2.locator('#verify-result [data-step="core"]')).toHaveAttribute('data-state', 'ok');
    expect([...errors, ...errors2]).toEqual([]);
  });

  test('paste-and-verify on the explorer: PASS for the signed receipt, FAIL after editing it', async ({ page }) => {
    const errors = watchErrors(page);
    const fixture = signedReceipt();
    await mockBackend(page, fixture);
    await page.goto('/#/receipts');
    await expect(page.locator('[data-testid="receipt-list"] tbody tr')).toHaveCount(1);

    await page.locator('#paste-receipt').fill(JSON.stringify(fixture.receipt));
    await page.locator('#verify-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'PASS');

    const bad = structuredClone(fixture.receipt);
    bad.core.metric.unsafe_blocks = 0;
    await page.locator('#paste-receipt').fill(JSON.stringify(bad));
    await page.locator('#verify-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'FAIL');

    await page.locator('#paste-receipt').fill('{not json');
    await expect(page.getByRole('alert')).toContainText('Not valid JSON');
    expect(errors).toEqual([]);
  });

  test('bundled fixture receipts verify in fixture mode', async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto('/?fixtures=1#/receipts');
    await page.locator('[data-testid="receipt-list"] tbody tr a').first().click();
    await page.locator('#verify-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'PASS');
    await page.locator('#tamper-btn').click();
    await expect(page.locator('#verify-result')).toHaveAttribute('data-result', 'FAIL');
    expect(errors).toEqual([]);
  });

  test('receipt inspector drawer auto-verifies Ed25519, shows offline verify command, and closes on Escape', async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto('/?fixtures=1#/challenges');
    await expect(page.locator('.telemetry-strip')).toContainText('ED25519 RECEIPT CHAIN');
    await page.locator('.btn-ghost-inspect').first().click();
    const drawer = page.locator('[data-testid="receipt-drawer"]');
    await expect(drawer).toBeVisible();
    await expect(drawer.locator('#verify-result')).toHaveAttribute('data-result', 'PASS');
    await expect(drawer.locator('#offline-verify-cmd')).toContainText('verify receipt.json --pubkey runner.pub');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    await page.getByRole('tab', { name: 'MCP HTTP' }).click();
    await expect(page.locator('.panel-agent-qs')).toContainText('"mcpServers"');
    await page.getByRole('tab', { name: 'CLI / curl' }).click();
    await expect(page.locator('.panel-agent-qs')).toContainText('quickstart.sh');
    expect(errors).toEqual([]);
  });
});

test.describe('log viewer safety', () => {
  test('logs render as escaped plain text and never execute', async ({ page }) => {
    const errors = watchErrors(page);
    await page.addInitScript(() => {
      window.__xss = 0;
      window.alert = () => {
        window.__xss++;
      };
    });
    await page.goto('/?fixtures=1#/receipts');
    await page.locator('[data-testid="receipt-list"] tbody tr', { hasText: 'FAIL' }).locator('a').click();
    const log = page.locator('[data-testid="log-view"]');
    await expect(log).toContainText('<script>alert("xss")</script>');
    await expect(log).toContainText('<img src=x onerror=alert(1)>');
    expect(await log.locator('*').count()).toBe(0);
    expect(await page.locator('main img, main script').count()).toBe(0);
    await page.waitForTimeout(200);
    expect(await page.evaluate(() => window.__xss)).toBe(0);
    await expect(page.locator('[data-testid="log-hash-status"]')).toHaveAttribute('data-status', 'match');
    expect(errors).toEqual([]);
  });
});

test.describe('runner status pill and honest failures', () => {
  for (const [name, health, state] of [
    ['online', HEALTH_ONLINE, 'online'],
    ['degraded (stale heartbeat)', healthWith({ status: 'stale', age_s: 240 }), 'degraded'],
    ['degraded (selftest failed)', healthWith({ selftest_ok: false }), 'degraded'],
    ['offline', healthWith({ status: 'offline', runner_id: null, last_heartbeat_at: null, age_s: null, selftest_ok: null, busy: null }), 'offline'],
  ]) {
    test(`pill shows ${name} from /healthz`, async ({ page }) => {
      await page.route(/\/healthz$/, (r) => r.fulfill(json(health)));
      await page.goto('/#/about');
      await expect(page.locator('#runner-pill')).toHaveAttribute('data-state', state);
    });
  }

  test('with no backend and no fixture flag the production build shows errors, never fake data', async ({ page }) => {
    await page.route(/\/healthz$/, (r) => r.abort('connectionrefused'));
    await page.route(/\/api\/v1\/challenges$/, (r) => r.fulfill(json({ error: { code: 'unavailable', message: 'backend is down' } }, 503)));
    await page.goto('/#/challenges');
    await expect(page.getByRole('alert')).toContainText('Could not load challenges');
    await expect(page.getByRole('alert')).toContainText('backend is down');
    await expect(page.locator('#runner-pill')).toHaveAttribute('data-state', 'offline');
    await expect(page.locator('#fixture-banner')).toHaveCount(0);
    await expect(page.locator('.challenge-card')).toHaveCount(0);
  });
});
