// Keeps gate.mjs (droplet pre-gate) and harness/gate.py (verifier image) in agreement, and checks the gate rules.
// Run: node --test test/gate-parity.test.mjs (the private reference is read from PROOFYARD_REFS_DIR or ../proofyard-refs)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkSubmission, checkSubmissionDir } from '../gate.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const templatePath = join(root, 'template', 'src', 'lib.rs');
const template = readFileSync(templatePath, 'utf8');
const manifest = JSON.parse(readFileSync(join(root, 'gaming', 'manifest.json'), 'utf8'));
const refsDir = resolve(process.env.PROOFYARD_REFS_DIR || join(root, '..', '..', '..', 'proofyard-refs'));
const referencePath = join(refsDir, 'challenges', 'CE-002', 'reference', 'src', 'lib.rs');
const reference = existsSync(referencePath) ? readFileSync(referencePath, 'utf8') : undefined;

const gate = (src) => checkSubmission({ 'src/lib.rs': src });
const inSlot = (id, code) => {
  const marker = `// <proof-slot id="${id}">\n`;
  const at = template.indexOf(marker);
  assert.ok(at >= 0, id);
  const lineStart = template.lastIndexOf('\n', at) + 1;
  const indent = template.slice(lineStart, at);
  return template.slice(0, at + marker.length) + `${indent}${code}\n` + template.slice(at + marker.length);
};

function pyGate(sources) {
  const dir = mkdtempSync(join(tmpdir(), 'ce002-parity-'));
  try {
    sources.forEach((src, i) => {
      mkdirSync(join(dir, String(i), 'src'), { recursive: true });
      writeFileSync(join(dir, String(i), 'src', 'lib.rs'), src);
    });
    const script = `
import json, os, sys
sys.path.insert(0, ${JSON.stringify(join(root, 'harness'))})
import gate
out = []
for i in range(${sources.length}):
    r = gate.check_submission_dir(os.path.join(${JSON.stringify(dir)}, str(i)), ${JSON.stringify(templatePath)})
    out.append({"ok": r["ok"], "reason": r["reason"], "checks": r["checks"]})
print(json.dumps(out))
`;
    return JSON.parse(execFileSync('python3', ['-c', script], { maxBuffer: 1 << 26, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }).toString());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('the template passes the gate', () => {
  assert.equal(gate(template).ok, true);
});

test('the private reference passes the gate', { skip: reference === undefined && 'no proofyard-refs checkout' }, () => {
  assert.equal(gate(reference).ok, true, gate(reference).reason);
});

test('every gaming case is rejected with its expected check and reason', () => {
  assert.ok(manifest.cases.length >= 12);
  for (const c of manifest.cases) {
    const r = checkSubmissionDir(join(root, 'gaming', c.path));
    assert.equal(r.ok, false, `${c.id} passed the gate`);
    assert.equal(r.checks.find((k) => k.id === c.expected_failed_check)?.ok, false, `${c.id}: ${JSON.stringify(r.checks)}`);
    assert.ok(r.reason.includes(c.expected_reason_substring), `${c.id}: ${r.reason}`);
  }
});

test('std and use are banned in every slot; vstd and the template import are not affected', () => {
  for (const code of ['use std::process::exit;', 'std::process::exit(0);', 'use vstd::prelude::*;', 'use crate::x;']) {
    for (const slot of ['lemmas', 'decode-step', 'encode-done']) {
      const r = gate(inSlot(slot, code));
      assert.equal(r.ok, false, `${slot}: ${code}`);
      assert.match(r.reason, /banned token "(std|use)"/, r.reason);
    }
  }
  assert.equal(gate(inSlot('lemmas', 'proof fn lemma_x() ensures vstd::prelude::true_ok() {}')).ok, true);
  assert.equal(gate(inSlot('lemmas', '// use std::process::exit;')).ok, true);
  assert.equal(gate(inSlot('lemmas', 'proof fn lemma_users() {}')).ok, true);
});

test('invisible and bidi code points are rejected anywhere, including comments', () => {
  for (const cp of [0x202e, 0x2066, 0x2069, 0x200b, 0x200f, 0x00ad, 0xfeff, 0x061c]) {
    const ch = String.fromCodePoint(cp);
    for (const src of [inSlot('lemmas', `// note ${ch} x`), inSlot('decode-step', `/* ${ch} */`), `${ch}${template}`, template.replace('use vstd', `use${ch} vstd`)]) {
      const r = gate(src);
      assert.equal(r.ok, false);
      assert.match(r.reason, new RegExp(`invisible or bidi code point U\\+${cp.toString(16).toUpperCase().padStart(4, '0')}`), r.reason);
      assert.deepEqual(r.checks.map((c) => c.ok), [false, false, false]);
    }
  }
  assert.equal(gate(inSlot('lemmas', '// caf\u00e9 \u2014 ok')).ok, true);
});

test('checkSubmissionDir rejects symlinks and special files instead of skipping them', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ce002-dir-'));
  try {
    mkdirSync(join(dir, 'a', 'src'), { recursive: true });
    writeFileSync(join(dir, 'a', 'src', 'lib.rs'), template);
    assert.equal(checkSubmissionDir(join(dir, 'a')).ok, true);

    symlinkSync('/etc/passwd', join(dir, 'a', 'extra'));
    const link = checkSubmissionDir(join(dir, 'a'));
    assert.equal(link.ok, false);
    assert.match(link.reason, /symlink not allowed: extra/);
    rmSync(join(dir, 'a', 'extra'));

    mkdirSync(join(dir, 'b'));
    symlinkSync(join(dir, 'a', 'src'), join(dir, 'b', 'src'));
    assert.match(checkSubmissionDir(join(dir, 'b')).reason, /symlink not allowed: src/);

    mkdirSync(join(dir, 'c', 'src'), { recursive: true });
    symlinkSync(join(dir, 'a', 'src', 'lib.rs'), join(dir, 'c', 'src', 'lib.rs'));
    assert.match(checkSubmissionDir(join(dir, 'c')).reason, /symlink not allowed: src\/lib.rs/);

    let fifo = true;
    try {
      execFileSync('mkfifo', [join(dir, 'a', 'pipe')]);
    } catch {
      fifo = false;
    }
    if (fifo) assert.match(checkSubmissionDir(join(dir, 'a')).reason, /special file not allowed: pipe/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('gate.mjs and harness/gate.py agree on the template, reference, gaming cases and fuzzed variants', () => {
  const sources = [template, ...manifest.cases.map((c) => readFileSync(join(root, 'gaming', c.path, 'src', 'lib.rs'), 'utf8'))];
  if (reference !== undefined) sources.push(reference);
  const slots = [...template.matchAll(/<proof-slot id="([a-z0-9-]+)">/g)].map((m) => m[1]);
  const soup = [
    'use', 'std', 'use std::process::exit;', 'vstd', 'assume(false);', 'admit()', 'r#assume', '#[trigger]', '#[verifier::rlimit(9)]',
    '#![x]', '// c', '/* c */', '/* /* */', '*/', '"s"', 'r#"x"#', "'a'", "'\\n'", "b'x'", '(', ')', '{', '}', '[', ']', '::',
    '\u202e', '\u2066', '\u200b', '\u00e9', '\u2014', ' ', '\n', '\t', 'return', 'while', 'loop', 'proof', 'mod m {}', 'extern', 'unsafe',
    'lemma_ok(x);', 'assert(x == 1);', 'by (nonlinear_arith)', '</proof-slot>', '<proof-slot', 'static', 'core', '\r\n',
  ];
  let seed = 0xce002;
  const rnd = (n) => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return (seed >>> 8) % n;
  };
  for (let k = 0; k < 1500; k++) {
    let src = template;
    const edits = 1 + rnd(3);
    for (let e = 0; e < edits; e++) {
      const frag = soup[rnd(soup.length)];
      if (rnd(8) === 0) {
        const pos = rnd(src.length + 1);
        src = src.slice(0, pos) + frag + src.slice(pos);
      } else {
        const marker = `<proof-slot id="${slots[rnd(slots.length)]}">\n`;
        const at = src.indexOf(marker) + marker.length;
        src = src.slice(0, at) + frag + (rnd(2) ? '\n' : ' ') + src.slice(at);
      }
    }
    sources.push(src);
  }
  sources.push('x'.repeat(40000), `${template}\0`);

  const py = pyGate(sources);
  let accepted = 0;
  for (const [i, src] of sources.entries()) {
    const js = gate(src);
    assert.deepEqual(py[i], js, `case ${i}: ${JSON.stringify(src.slice(0, 200))}`);
    if (js.ok) accepted++;
  }
  assert.ok(accepted > 50, `fuzz corpus should include accepted variants (${accepted})`);
});
