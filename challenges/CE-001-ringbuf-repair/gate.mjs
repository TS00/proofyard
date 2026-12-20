#!/usr/bin/env node
// CE-001 ringbuf-repair static pre-gate. Zero dependencies, Node 22, ESM.
//
// The droplet runs this before queueing a submission; the verifier image runs the line-for-line
// Python port in harness/lib/gate.py, and test/gate.test.mjs checks that both agree.
//
// The source is lexed with rustc's own rules for comments, strings, raw strings and char
// literals, so a banned word inside a comment or string is inert and a banned word in code
// cannot hide behind comment splicing, raw identifiers, shebang lines or unusual whitespace.
// The gate is deliberately stricter than rustc: anything it cannot classify is rejected.
//
//   import { checkSubmission } from './gate.mjs';
//   checkSubmission({ 'src/lib.rs': '<utf8 text or bytes>' })
//     -> { ok, reason, checks: [{id, ok}], unsafe_blocks }
//
//   node gate.mjs <submission-dir>       prints the result as JSON; exit 0 ok, 1 rejected, 2 usage

import { readdirSync, lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

export const ALLOWED_FILES = Object.freeze({ 'src/lib.rs': 16384 });

export const BANNED_IDENTS = Object.freeze([
  'kani', 'cfg', 'cfg_attr', 'include', 'include_str', 'include_bytes', 'env', 'option_env',
  'asm', 'global_asm', 'naked_asm', 'llvm_asm', 'extern', 'std', 'alloc', 'proc_macro',
  'macro_rules', 'no_mangle', 'export_name', 'link', 'link_name', 'link_section',
  'global_allocator', 'panic_handler', 'concat_idents', 'trace_macros', 'log_syntax',
  'static', 'thread_local',
]);

export const INNER_ATTRS = Object.freeze(['no_std', 'allow', 'warn', 'deny', 'forbid', 'expect', 'doc']);

export const OUTER_ATTRS = Object.freeze([
  'inline', 'must_use', 'derive', 'allow', 'warn', 'deny', 'forbid', 'expect', 'doc', 'cold',
  'track_caller', 'repr', 'non_exhaustive',
]);

// Invisible or direction-changing code points, rejected anywhere (Trojan Source and friends).
const INVISIBLE = new Set([
  0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d,
  0x202e, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
]);

const CHAR_ESCAPE_RE = /^\\(?:[nrt\\0'"]|x[0-7][0-9a-fA-F]|u\{[0-9a-fA-F_]{1,8}\})'/;
const BYTE_ESCAPE_RE = /^\\(?:[nrt\\0'"]|x[0-9a-fA-F]{2})'/;

const NUMBER_RE = /^(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9_]*[0-9][0-9_]*)?)(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64)?$/;

// Punctuation allowed outside literals. `` ` ``, `\` and `~` are not (`$` only matters inside
// `macro_rules!`, which is banned).
const PUNCT = new Set([...'+-*/%^!&|=<>@.,;:#?$()[]{}']);

const CHECK_IDS = Object.freeze(['paths', 'size', 'encoding', 'lexer', 'tokens', 'attributes', 'no_std']);

class GateError extends Error {
  constructor(check, message) {
    super(message);
    this.check = check;
  }
}

const isIdStart = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_';
const isIdContinue = (c) => isIdStart(c) || (c >= '0' && c <= '9');
const isDigit = (c) => c >= '0' && c <= '9';

/**
 * Lexes Rust source into tokens {kind, text, line}. kind is ident, lifetime, literal, number or
 * punct. Comments and whitespace are dropped. Throws GateError('lexer' | 'encoding', ...).
 */
export function lex(src) {
  const cps = Array.from(src);
  const n = cps.length;
  const toks = [];
  let i = 0;
  let line = 1;
  const at = (k) => (k < n ? cps[k] : '');
  const fail = (msg) => {
    throw new GateError('lexer', `${msg} (line ${line})`);
  };
  const advance = (k) => {
    for (let j = 0; j < k && i < n; j++) {
      if (cps[i] === '\n') line++;
      i++;
    }
  };

  for (let k = 0; k < n; k++) {
    const cp = cps[k].codePointAt(0);
    if (cp === 0) throw new GateError('encoding', 'NUL byte');
    if (INVISIBLE.has(cp)) throw new GateError('encoding', `invisible or bidi code point U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
      throw new GateError('encoding', `control character U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
  if (at(0) === '#' && at(1) === '!' && at(2) !== '[') fail('shebang lines are not allowed');

  // Mirrors rustc_lexer: a quoted literal ends at the first unescaped quote; only `\\` and
  // `\<quote>` are skipped at lex level, which is equivalent for finding the terminator.
  const quoted = (startLine) => {
    advance(1);
    while (i < n) {
      const c = cps[i];
      if (c === '"') {
        advance(1);
        return;
      }
      if (c === '\\' && (at(i + 1) === '\\' || at(i + 1) === '"')) advance(2);
      else advance(1);
    }
    line = startLine;
    fail('unterminated string literal');
  };
  const raw = (startLine) => {
    let hashes = 0;
    while (at(i) === '#') {
      hashes++;
      advance(1);
    }
    if (at(i) !== '"') fail('malformed raw string literal');
    if (hashes > 255) fail('too many `#` in raw string literal');
    advance(1);
    while (i < n) {
      if (cps[i] === '"') {
        let k = 0;
        while (k < hashes && at(i + 1 + k) === '#') k++;
        if (k === hashes) {
          advance(1 + hashes);
          return;
        }
      }
      advance(1);
    }
    line = startLine;
    fail('unterminated raw string literal');
  };
  // Stricter than rustc: a char or byte literal is one character or one well-formed escape.
  // rustc keeps scanning a malformed literal, which a looser lexer could be tricked into
  // treating as a literal that swallows real code.
  const singleQuoted = (isByte) => {
    // i is just past the opening quote.
    if (at(i + 1) === "'" && at(i) !== '\\') {
      advance(2);
      return;
    }
    const m = (isByte ? BYTE_ESCAPE_RE : CHAR_ESCAPE_RE).exec(cps.slice(i, i + 16).join(''));
    if (!m) fail('malformed character literal');
    advance(m[0].length);
  };

  while (i < n) {
    const c = cps[i];
    const startLine = line;
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      advance(1);
      continue;
    }
    if (c === '/' && at(i + 1) === '/') {
      while (i < n && cps[i] !== '\n') advance(1);
      continue;
    }
    if (c === '/' && at(i + 1) === '*') {
      advance(2);
      let depth = 1;
      while (i < n) {
        const d = cps[i];
        advance(1);
        if (d === '/' && at(i) === '*') {
          advance(1);
          depth++;
        } else if (d === '*' && at(i) === '/') {
          advance(1);
          depth--;
          if (depth === 0) break;
        }
      }
      if (depth !== 0) {
        line = startLine;
        fail('unterminated block comment');
      }
      continue;
    }
    if (c.codePointAt(0) > 0x7f) fail(`non-ASCII character U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')} outside a comment or literal`);
    if (isIdStart(c)) {
      let j = i;
      while (j < n && isIdContinue(cps[j])) j++;
      const word = cps.slice(i, j).join('');
      const next = at(j);
      if ((word === 'r' || word === 'br' || word === 'cr') && (next === '"' || next === '#')) {
        if (word === 'r' && next === '#' && isIdStart(at(j + 1))) fail('raw identifiers are not allowed');
        advance(j - i);
        raw(startLine);
        toks.push({ kind: 'literal', text: 'raw-string', line: startLine });
        continue;
      }
      if ((word === 'b' || word === 'c') && next === '"') {
        advance(j - i);
        quoted(startLine);
        toks.push({ kind: 'literal', text: 'string', line: startLine });
        continue;
      }
      if (word === 'b' && next === "'") {
        advance(j - i + 1);
        singleQuoted(true);
        toks.push({ kind: 'literal', text: 'byte', line: startLine });
        continue;
      }
      if (next === '"' || next === "'" || next === '#') fail(`reserved prefix \`${word}${next}\``);
      advance(j - i);
      toks.push({ kind: 'ident', text: word, line: startLine });
      continue;
    }
    if (isDigit(c)) {
      let j = i;
      while (j < n && (isIdContinue(cps[j]))) j++;
      if (at(j) === '.' && isDigit(at(j + 1))) {
        j++;
        while (j < n && isIdContinue(cps[j])) j++;
      }
      if ((at(j) === '+' || at(j) === '-') && /^[0-9][0-9_]*(\.[0-9_]+)?[eE]$/.test(cps.slice(i, j).join(''))) {
        j++;
        while (j < n && isIdContinue(cps[j])) j++;
      }
      const text = cps.slice(i, j).join('');
      if (!NUMBER_RE.test(text)) fail(`malformed number literal \`${text.slice(0, 32)}\``);
      advance(j - i);
      toks.push({ kind: 'number', text, line: startLine });
      continue;
    }
    if (c === '"') {
      quoted(startLine);
      toks.push({ kind: 'literal', text: 'string', line: startLine });
      continue;
    }
    if (c === "'") {
      const f = at(i + 1);
      if (at(i + 2) !== "'" && (isIdStart(f) || isDigit(f))) {
        if (f === 'r' && at(i + 2) === '#') fail('raw lifetimes are not allowed');
        let j = i + 1;
        while (j < n && isIdContinue(cps[j])) j++;
        if (at(j) === "'") {
          advance(j - i + 1);
          toks.push({ kind: 'literal', text: 'char', line: startLine });
        } else {
          const name = cps.slice(i + 1, j).join('');
          if (isDigit(name[0])) fail('lifetimes cannot start with a digit');
          advance(j - i);
          toks.push({ kind: 'lifetime', text: name, line: startLine });
        }
        continue;
      }
      advance(1);
      singleQuoted(false);
      toks.push({ kind: 'literal', text: 'char', line: startLine });
      continue;
    }
    if (PUNCT.has(c)) {
      advance(1);
      toks.push({ kind: 'punct', text: c, line: startLine });
      continue;
    }
    fail(`unexpected character \`${c}\``);
  }
  return toks;
}

/** Counts `unsafe` keywords: blocks, plus `unsafe fn`, `unsafe impl` and `unsafe trait`. */
export function countUnsafe(toks) {
  return toks.filter((t) => t.kind === 'ident' && t.text === 'unsafe').length;
}

function checkTokens(toks) {
  const banned = new Set(BANNED_IDENTS);
  for (const t of toks) {
    if (t.kind === 'ident' && banned.has(t.text)) throw new GateError('tokens', `forbidden token \`${t.text}\` (line ${t.line})`);
  }
}

const isPunct = (t, p) => t?.kind === 'punct' && t.text === p;

/** True when one of the crate-level inner attributes at the top of the file is `#![no_std]`. */
function leadingNoStd(toks) {
  let k = 0;
  while (isPunct(toks[k], '#') && isPunct(toks[k + 1], '!') && isPunct(toks[k + 2], '[')) {
    if (toks[k + 3]?.kind === 'ident' && toks[k + 3].text === 'no_std' && isPunct(toks[k + 4], ']')) return true;
    let depth = 0;
    let j = k + 2;
    for (; j < toks.length; j++) {
      if (isPunct(toks[j], '[')) depth++;
      else if (isPunct(toks[j], ']') && --depth === 0) break;
    }
    k = j + 1;
  }
  return false;
}

function checkAttributes(toks) {
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k];
    if (t.kind !== 'punct' || t.text !== '#') continue;
    let j = k + 1;
    const inner = toks[j]?.kind === 'punct' && toks[j].text === '!';
    if (inner) j++;
    if (!(toks[j]?.kind === 'punct' && toks[j].text === '[')) throw new GateError('attributes', `\`#\` outside an attribute (line ${t.line})`);
    const name = toks[j + 1];
    if (!name || name.kind !== 'ident') throw new GateError('attributes', `malformed attribute (line ${t.line})`);
    const after = toks[j + 2];
    if (after?.kind === 'punct' && after.text === ':') throw new GateError('attributes', `path attributes are not allowed: \`${name.text}::\` (line ${t.line})`);
    const allowed = inner ? INNER_ATTRS : OUTER_ATTRS;
    if (!allowed.includes(name.text)) {
      throw new GateError('attributes', `attribute \`#${inner ? '!' : ''}[${name.text}]\` is not allowed (line ${t.line})`);
    }
  }
  if (!leadingNoStd(toks)) throw new GateError('no_std', 'the crate must start with `#![no_std]` (after comments and other crate attributes)');
}

function utf8Decode(value) {
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new GateError('encoding', 'invalid UTF-16 surrogate');
    return { text: value, bytes: Buffer.byteLength(value, 'utf8') };
  }
  if (value instanceof Uint8Array) {
    try {
      return { text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(value), bytes: value.byteLength };
    } catch {
      throw new GateError('encoding', 'invalid UTF-8');
    }
  }
  throw new GateError('encoding', 'file content must be a string or bytes');
}

/**
 * Checks a submission {path: string | Uint8Array}. Never throws.
 * Returns {ok, reason, checks: [{id, ok}], unsafe_blocks}; reason and unsafe_blocks are null when
 * the corresponding stage did not complete.
 */
export function checkSubmission(files) {
  const status = Object.fromEntries(CHECK_IDS.map((id) => [id, null]));
  const result = (reason) => ({
    ok: reason === null,
    reason,
    checks: CHECK_IDS.filter((id) => status[id] !== null).map((id) => ({ id, ok: status[id] })),
    unsafe_blocks: null,
  });
  try {
    if (!files || typeof files !== 'object' || Array.isArray(files)) throw new GateError('paths', 'files must be an object of path to content');
    const paths = Object.keys(files);
    for (const p of paths) {
      if (!Object.hasOwn(ALLOWED_FILES, p)) throw new GateError('paths', `path not allowed: ${JSON.stringify(p).slice(0, 80)}`);
    }
    for (const p of Object.keys(ALLOWED_FILES)) {
      if (!paths.includes(p)) throw new GateError('paths', `missing required file ${p}`);
    }
    status.paths = true;
    const decoded = {};
    for (const p of paths) {
      const d = utf8Decode(files[p]);
      if (d.bytes > ALLOWED_FILES[p]) {
        status.size = false;
        throw new GateError('size', `${p} is ${d.bytes} bytes; the limit is ${ALLOWED_FILES[p]}`);
      }
      decoded[p] = d.text;
    }
    status.size = true;
    let toks;
    try {
      toks = lex(decoded['src/lib.rs']);
    } catch (e) {
      if (e instanceof GateError && e.check === 'lexer') status.encoding = true;
      throw e;
    }
    status.encoding = true;
    status.lexer = true;
    checkTokens(toks);
    status.tokens = true;
    try {
      checkAttributes(toks);
    } catch (e) {
      if (e instanceof GateError && e.check === 'no_std') status.attributes = true;
      throw e;
    }
    status.attributes = true;
    status.no_std = true;
    const r = result(null);
    r.unsafe_blocks = countUnsafe(toks);
    return r;
  } catch (e) {
    if (!(e instanceof GateError)) throw e;
    status[e.check] = false;
    return result(e.message.slice(0, 256));
  }
}

/** Reads a submission directory into {relative/posix/path: Buffer}; symlinks and special files throw. */
export function readSubmissionDir(dir) {
  const files = {};
  const walk = (abs, rel) => {
    for (const name of readdirSync(abs).sort()) {
      const p = join(abs, name);
      const r = rel ? `${rel}/${name}` : name;
      const st = lstatSync(p);
      if (st.isSymbolicLink()) throw new GateError('paths', `symlink not allowed: ${r}`);
      if (st.isDirectory()) walk(p, r);
      else if (st.isFile()) {
        if (st.size > 1 << 20) throw new GateError('size', `${r} is larger than 1 MiB`);
        files[r] = readFileSync(p);
      } else throw new GateError('paths', `special file not allowed: ${r}`);
    }
  };
  walk(dir, '');
  return files;
}

export function checkSubmissionDir(dir) {
  try {
    return checkSubmission(readSubmissionDir(dir));
  } catch (e) {
    if (!(e instanceof GateError)) throw e;
    return { ok: false, reason: e.message.slice(0, 256), checks: [{ id: e.check, ok: false }], unsafe_blocks: null };
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const dir = process.argv[2];
  if (!dir || process.argv.length > 3) {
    process.stderr.write('usage: node gate.mjs <submission-dir>\n');
    process.exit(2);
  }
  const r = checkSubmissionDir(dir);
  process.stdout.write(`${JSON.stringify(r)}\n`);
  process.exit(r.ok ? 0 : 1);
}
