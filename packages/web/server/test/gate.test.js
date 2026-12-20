import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BUILTIN_CHALLENGES } from '../src/challenges.js';
import { compileGate, lex, runPreGate } from '../src/gate.js';

const gate = (id) => compileGate(BUILTIN_CHALLENGES[id].gate);
const rules = (id, src) => runPreGate(gate(id), 'f', src).violations.map((v) => v.rule);

test('lex strips comments and blanks strings but keeps line structure', () => {
  const src = 'a // cfg\n/* std:: \n nested /* x */ still */ b "std::" c\'"\' r#"kani"# d';
  const { kept, blank } = lex(src, 'rust');
  assert.ok(!/cfg|nested|still/.test(kept));
  assert.ok(kept.includes('"std::"'));
  assert.ok(!blank.includes('std::') && !blank.includes('kani'));
  assert.equal(kept.split('\n').length, src.split('\n').length);
});

test('CE-001 accepts clean no_std code and ignores banned words in comments and strings', () => {
  assert.deepEqual(rules('CE-001', '#![no_std]\n// uses std:: and cfg in prose\nconst S: &str = "kani cfg std::";\nstruct A;\n'), []);
  assert.deepEqual(rules('CE-001', '/* nested /* cfg */ kani */ fn config() {} fn kani_like() {}'), []);
});

test('CE-001 rejects every banned token', () => {
  const cases = {
    kani: '#[kani::proof] fn f() {}',
    cfg: '#[cfg(test)] mod t {}',
    cfg_attr: '#[cfg_attr(a, b)] struct S;',
    'include!': 'include!("x.rs");',
    'include_str!': 'const A: &str = include_str!("x");',
    'include_bytes!': 'const A: &[u8] = include_bytes!("x");',
    'env!': 'const A: &str = env!("HOME");',
    'option_env!': 'const A: Option<&str> = option_env!("HOME");',
    'asm!': 'unsafe { asm!("nop") }',
    'global_asm!': 'global_asm!("nop");',
    'extern crate': 'extern   crate std;',
    '#[path': '#[path = "x.rs"] mod x;',
    '#[link': '#[link(name = "c")] extern "C" {}',
    no_mangle: '#[no_mangle] pub fn f() {}',
    'std::': 'fn f() { let _ = std::mem::size_of::<u8>(); }',
    proc_macro: 'extern crate proc_macro;',
  };
  for (const [rule, src] of Object.entries(cases)) {
    assert.ok(rules('CE-001', src).includes(rule), `${rule} should be rejected`);
  }
  assert.ok(rules('CE-001', '#[unsafe(no_mangle)] fn f() {}').includes('no_mangle'));
  assert.ok(rules('CE-001', '#! [ cfg(x) ]').includes('cfg'));
});

test('CE-001 pre-gate evasion by hiding a token behind a string that looks like a comment still fails', () => {
  assert.ok(rules('CE-001', 'let a = "//"; include!("x.rs");').includes('include!'));
});

test('CE-002 bans proof escape hatches', () => {
  for (const word of ['assume', 'admit', 'external_body', 'external', 'assume_specification', 'axiom', 'unsafe']) {
    assert.ok(rules('CE-002', `proof { ${word}(false); }`).includes(word), word);
  }
  assert.deepEqual(rules('CE-002', 'proof { assert(x); } // we do not assume anything\n'), []);
});

test('CE-003 bans directives and builtins, and restricts includes', () => {
  const ok = '#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include "der.h"\nint x;\n';
  assert.deepEqual(rules('CE-003', ok), []);
  const cases = {
    __CPROVER: '__CPROVER_assume(0);',
    '#define': '#define X 1',
    '#if*': '#ifdef A\n#endif',
    '#pragma': '#pragma once',
    _Pragma: '_Pragma("once")',
    asm: 'void f(void) { asm("nop"); }',
    __asm__: 'void f(void) { __asm__("nop"); }',
    __attribute__: 'void f(void) __attribute__((noreturn));',
  };
  for (const [rule, src] of Object.entries(cases)) assert.ok(rules('CE-003', src).includes(rule), rule);
  assert.ok(rules('CE-003', '#include <stdlib.h>\n').includes('#include'));
  assert.ok(rules('CE-003', '#include "evil.h"\n').includes('#include'));
  assert.ok(rules('CE-003', '  #  define X 1\n').includes('#define'));
  assert.ok(rules('CE-003', '#de\\\nfine X 1\n').includes('#define'));
  assert.deepEqual(rules('CE-003', '/* #define X */\n// asm\nint x = 0;'), []);
});

test('violations carry 1-based line numbers', () => {
  const { violations } = runPreGate(gate('CE-003'), 'der.c', 'int a;\nint b;\n#define X 1\n');
  assert.equal(violations[0].line, 3);
});
