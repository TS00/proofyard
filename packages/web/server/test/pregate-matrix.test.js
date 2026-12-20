// The droplet pre-gate must agree with each challenge's self-test matrix:
//   - the template and the private reference are never rejected,
//   - every gaming case whose expected verdict is REJECTED is rejected before queueing,
//   - every case that must reach the verifier (expected FAIL) is not rejected early.
// Cases that are not exactly the allowlisted, valid UTF-8 files are refused by the API's file-level checks before the gate runs.
// Reference solutions live only in TS00/proofyard-refs; without that checkout those rows are skipped.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadChallenges as loadRunnerChallenges } from '../../../runner/src/config.js';
import { matrixCases } from '../../../runner/src/selftest.js';
import { loadChallenges } from '../src/challenges.js';
import { preGateViolations } from '../src/gate.js';

const repo = resolve(fileURLToPath(new URL('../../../../', import.meta.url)));
const refsDir = resolve(process.env.PROOFYARD_REFS_DIR || join(repo, '..', 'proofyard-refs'));
const challengesDir = join(repo, 'challenges');
const server = loadChallenges(challengesDir);
const runner = await loadRunnerChallenges({ challengesDir, imagesFile: join(repo, 'deploy/runner/images.json'), refsDir });

const listFiles = (dir, prefix = '') =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? listFiles(join(dir, e.name), `${prefix}${e.name}/`) : [`${prefix}${e.name}`]));

const readAllowlisted = (ch, dir) => {
  const extra = listFiles(dir).filter((f) => !ch.allowlist.some((a) => a.path === f) && f !== 'expect.json' && f !== 'manifest.json');
  if (extra.length) return null;
  const files = {};
  for (const { path } of ch.allowlist) {
    const file = join(dir, ...path.split('/'));
    if (!existsSync(file)) return null;
    const bytes = readFileSync(file);
    try {
      files[path] = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      return null;
    }
  }
  return files;
};

for (const id of ['CE-001', 'CE-002', 'CE-003']) {
  const ch = server.get(id);
  const rch = runner.get(id);

  test(`${id}: the pre-gate comes from the challenge's own gate.mjs`, () => {
    assert.equal(typeof ch.preGate, 'function');
  });

  test(`${id}: pre-gate verdicts match the self-test matrix`, async () => {
    const cases = await matrixCases(rch, { workDir: join(repo, '.data', 'matrix', id) });
    let checked = 0;
    for (const c of cases) {
      if (c.missing) continue;
      const files = readAllowlisted(ch, c.dir);
      if (!files) continue;
      const violations = preGateViolations(ch, files);
      if (c.name === 'template' || c.name === 'reference') {
        assert.deepEqual(violations, [], `${id} ${c.name} must pass the pre-gate`);
      } else if (c.expect.verdict === 'REJECTED') {
        assert.ok(violations.length > 0, `${id} ${c.name} must be rejected by the pre-gate`);
      } else {
        assert.deepEqual(violations, [], `${id} ${c.name} (expected ${c.expect.verdict}) must reach the verifier`);
      }
      checked++;
    }
    assert.ok(checked >= 5, `${id}: only ${checked} cases were checked`);
  });
}
