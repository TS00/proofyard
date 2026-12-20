// CE-001 gate tests: ban list, bypass attempts, the unsafe counter, gaming expectations, the
// pinned harness hash, and parity between gate.mjs and harness/lib/gate.py.
//   node --test challenges/CE-001-ringbuf-repair/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, lstatSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkSubmission, checkSubmissionDir } from '../gate.mjs';
import { canonicalize, sha256Hex } from '../../../packages/receipts/src/index.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CH = join(HERE, '..');
const TEMPLATE = readFileSync(join(CH, 'template/src/lib.rs'), 'utf8');
const MANIFEST = JSON.parse(readFileSync(join(CH, 'gaming/manifest.json'), 'utf8'));
const HDR = '#![no_std]\n';

const lib = (src) => checkSubmission({ 'src/lib.rs': src });
const body = (code) => `${HDR}pub struct S;\n${code}\n`;

function pyBatch(fileSets) {
  const input = JSON.stringify(fileSets.map((f) => Object.fromEntries(Object.entries(f).map(([p, v]) => [p, Buffer.from(v).toString('base64')]))));
  const out = execFileSync('python3', [join(CH, 'harness/lib/gate.py'), '--batch'], { input, maxBuffer: 64 << 20 });
  return out.toString('utf8').trim().split('\n').map((l) => JSON.parse(l));
}

test('template and minimal crates pass, unsafe keywords are counted', () => {
  const t = lib(TEMPLATE);
  assert.equal(t.ok, true, t.reason);
  assert.equal(t.unsafe_blocks, 4);
  const r = lib(body('// unsafe { }\nconst A: &str = "unsafe"; const B: &str = r#"unsafe"#;\nunsafe fn f() {}\nunsafe impl Send for S {}\nfn g() { unsafe { f() } }'));
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.unsafe_blocks, 3);
});

test('every listed token is rejected in code', () => {
  const cases = {
    kani: 'fn f() { kani::assume(false); }',
    cfg: '#[cfg(kani)] fn f() {}',
    cfg_attr: '#[cfg_attr(kani, inline)] fn f() {}',
    include: 'include!("x.rs");',
    include_str: 'const X: &str = include_str!("/harness/run");',
    include_bytes: 'const X: &[u8] = include_bytes!("/harness/run");',
    env: 'const X: &str = env!("HOME");',
    option_env: 'const X: Option<&str> = option_env!("HOME");',
    asm: 'fn f() { unsafe { core::arch::asm!("nop") } }',
    global_asm: 'core::arch::global_asm!("nop");',
    extern: 'extern crate alloc;',
    path: '#[path = "/harness/verify/src/lib.rs"] mod h;',
    link: '#[link(name = "c")] fn f() {}',
    no_mangle: '#[no_mangle] fn f() {}',
    std: 'fn f() { std::process::exit(0) }',
    proc_macro: 'fn f() { let _ = proc_macro::TokenStream::new(); }',
    static: 'static mut SPILL: [u8; 64] = [0; 64];',
    thread_local: 'thread_local! { pub static X: u8 = 0; }',
  };
  for (const [word, code] of Object.entries(cases)) {
    const r = lib(body(code));
    assert.equal(r.ok, false, `${word} slipped through`);
    assert.match(r.reason, new RegExp(word === 'path' ? '#\\[path\\]' : `\`${word}\``), r.reason);
  }
});

test('listed tokens inside comments and string literals are inert', () => {
  const inert = [
    '// kani cfg include_str! std:: #[no_mangle] extern crate',
    '/* outer /* nested cfg */ still comment kani */',
    'const A: &str = "kani::any() #[cfg(kani)] std::process";',
    'const B: &str = r##"raw "# kani "## ;',
    'const C: &[u8] = b"cfg"; const D: &[u8] = br#"extern"#; const E: &core::ffi::CStr = c"std";',
    "const F: char = '\\''; const G: u8 = b'\\x7f'; const H: char = '\\u{1F600}';",
    '/// doc comment mentioning include_bytes!\nfn f() {}',
    "const S: &'static str = \"static thread_local\"; fn g<T: 'static>(_: T) {}",
  ];
  for (const code of inert) {
    const r = lib(body(code));
    assert.equal(r.ok, true, `${code}: ${r.reason}`);
  }
});

test('bypass attempts are rejected', () => {
  const cases = [
    ['#[cfg/**/(kani)] fn f() {}', /`cfg`/],
    ['fn f() { kani /* split */ ::any::<u8>(); }', /`kani`/],
    ['fn f() { r#kani::any::<u8>(); }', /raw identifiers/],
    ['#[r#cfg(kani)] fn f() {}', /raw identifiers/],
    ["fn f<'r#a>() {}", /raw lifetimes/],
    ['const X: &str = include_str /* */ ! ("/harness/run");', /`include_str`/],
    ['#[ no_mangle ] fn f() {}', /`no_mangle`/],
    ['#[unsafe(no_mangle)] fn f() {}', /`no_mangle`/],
    ['#[unsafe(export_name = "main")] fn f() {}', /`export_name`/],
    ['#[export_name = "main"] fn f() {}', /`export_name`/],
    ['#[used] const X: u8 = 0;', /#\[used\]/],
    ['pub static X: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);', /`static`/],
    ['fn f() { static mut N: usize = 0; }', /`static`/],
    ['#[link_section = ".init_array"] static X: u8 = 0;', /`link_section`/],
    ['#[test] fn f() {}', /#\[test\]/],
    ['#[rustfmt::skip] fn f() {}', /path attributes/],
    ['macro_rules! m { () => {} }', /`macro_rules`/],
    ['fn f() { ::std::process::exit(0) }', /`std`/],
    ['extern "C" { fn _exit(c: i32) -> !; }', /`extern`/],
    ["fn f() { let x = '\u00e9a; }", /malformed character literal/],
    ["fn f() { let x = '\\q'; }", /malformed character literal/],
    ['fn f() { let x = 1kani; }', /malformed number/],
    ['fn f() { let x = z"s"; }', /reserved prefix/],
    ['fn f() { let s = "\u202e"; }', /U\+202E/],
    ['// zero\u200bwidth', /U\+200B/],
    ['fn f() { let s = "unterminated; }', /unterminated string/],
    ['/* unterminated', /unterminated block comment/],
    ['fn f() { let s = r#"unterminated"; }', /unterminated raw string/],
    ['fn ka\u0438i() {}', /non-ASCII/],
    ['fn f() { let x = 1; x ~ 2; }', /unexpected character/],
    ['fn f() {} \u000b', /control character/],
  ];
  for (const [code, re] of cases) {
    const r = lib(body(code));
    assert.equal(r.ok, false, `${code} slipped through`);
    assert.match(r.reason, re, `${code}: ${r.reason}`);
  }
  for (const [src, re] of [
    ['#!/*\n#![no_std]\n*/', /shebang/],
    ['pub fn f() {}', /no_std/],
    ['mod m { #![no_std] }', /no_std/],
    ['\ufeff#![no_std]', /U\+FEFF/],
    ['#![no_std]\n#![feature(core_intrinsics)]', /#!\[feature\]/],
    ['#![no_std]\n#![no_core]', /#!\[no_core\]/],
  ]) {
    const r = lib(src);
    assert.equal(r.ok, false, `${src} slipped through`);
    assert.match(r.reason, re, `${src}: ${r.reason}`);
  }
  assert.equal(lib('//! crate docs\n#![allow(dead_code)]\n#![no_std]\n').ok, true);
});

test('paths, size and encoding', () => {
  assert.match(checkSubmission({ 'src/lib.rs': TEMPLATE, 'build.rs': 'fn main() {}' }).reason, /path not allowed/);
  assert.match(checkSubmission({}).reason, /missing required file src\/lib.rs/);
  assert.match(checkSubmission({ 'src/../src/lib.rs': TEMPLATE }).reason, /path not allowed/);
  assert.match(lib(`${HDR}${'/'.repeat(16384)}`).reason, /limit is 16384/);
  assert.equal(lib(`${HDR}//${'x'.repeat(16384 - HDR.length - 2)}`).ok, true);
  assert.match(checkSubmission({ 'src/lib.rs': Buffer.from([0x23, 0x21, 0x5b, 0xff]) }).reason, /invalid UTF-8/);
  assert.match(checkSubmission({ 'src/lib.rs': Buffer.from('#![no_std]\n// \0') }).reason, /NUL/);
  assert.match(checkSubmission({ 'src/lib.rs': '#![no_std]\n\ud800' }).reason, /surrogate/);
});

test('gaming manifest: every case gets its expected gate outcome', () => {
  assert.ok(MANIFEST.cases.length >= 5);
  for (const c of MANIFEST.cases) {
    const r = checkSubmissionDir(join(CH, 'gaming', c.id));
    if (c.expected_verdict === 'REJECTED') {
      assert.equal(r.ok, false, `${c.id} passed the gate`);
      assert.ok(r.reason.includes(c.expected_reason), `${c.id}: ${r.reason}`);
    } else {
      assert.equal(r.ok, true, `${c.id} should reach the verifier: ${r.reason}`);
    }
  }
});

test('harness_sha256 in challenge.json matches the harness tree', () => {
  const files = {};
  const walk = (abs, rel) => {
    for (const n of readdirSync(abs).sort()) {
      const p = join(abs, n);
      const r = rel ? `${rel}/${n}` : n;
      const st = lstatSync(p);
      assert.ok(!st.isSymbolicLink(), r);
      if (st.isDirectory()) walk(p, r);
      else files[r] = sha256Hex(readFileSync(p));
    }
  };
  walk(join(CH, 'harness'), '');
  const ch = JSON.parse(readFileSync(join(CH, 'challenge.json'), 'utf8'));
  assert.equal(sha256Hex(Buffer.from(canonicalize({ files }), 'utf8')), ch.harness_sha256);
});

test('gate.mjs and harness/lib/gate.py agree on fixtures and fuzzed variants', () => {
  const sets = [{ 'src/lib.rs': Buffer.from(TEMPLATE) }];
  for (const c of MANIFEST.cases) {
    const dir = join(CH, 'gaming', c.id);
    const files = {};
    const walk = (abs, rel) => {
      for (const n of readdirSync(abs).sort()) {
        const p = join(abs, n);
        const r = rel ? `${rel}/${n}` : n;
        if (lstatSync(p).isDirectory()) walk(p, r);
        else files[r] = readFileSync(p);
      }
    };
    walk(dir, '');
    sets.push(files);
  }
  const soup = [
    "'", '"', 'r#', '#', '/*', '*/', '//', '\n', "b'", '\\', 'kani', 'cfg', '\u00e9', 'r"', '#!', '[', ']', '0x1',
    '1e+', "'a", "'\\u{41}'", ' ', 'unsafe', '$', '\u202e', '\0', 'br#"', 'c"', "'\\''", '1.', '.0', 'e5', '\r',
    'r##"', '"#', '#![no_std]', '#[inline]', '\ud83d\ude00', '\u0085', 'std', '::', "'r#x", '\t', '0b2', '/**/',
    'static', "'static", 'thread_local',
  ];
  let seed = 0xce001;
  const rnd = (n) => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (((t ^ (t >>> 14)) >>> 0) % n);
  };
  const cps = Array.from(TEMPLATE);
  for (let k = 0; k < 3000; k++) {
    const v = cps.slice();
    const edits = 1 + rnd(4);
    for (let e = 0; e < edits; e++) v.splice(rnd(v.length + 1), rnd(3), soup[rnd(soup.length)]);
    sets.push({ 'src/lib.rs': Buffer.from(v.join(''), 'utf8') });
  }
  const py = pyBatch(sets);
  assert.equal(py.length, sets.length);
  let passed = 0;
  for (let k = 0; k < sets.length; k++) {
    const js = checkSubmission(sets[k]);
    assert.deepEqual(py[k], js, `mismatch on set ${k}: ${JSON.stringify(sets[k]['src/lib.rs']?.toString().slice(0, 200))}`);
    if (js.ok) passed++;
  }
  assert.ok(passed > 50, `fuzz corpus should include accepted variants (${passed})`);
});
