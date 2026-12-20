#!/usr/bin/env node
// Zero-dependency ESM pre-gate for Proofyard CE-002 (varint-verus).
// Enforces allowlist, byte-exact slot-diff, balanced delimiters/comments/strings,
// banned identifier tokens, invariant-slot breakout protection, and strict attribute allowlist.

import { lstatSync, readFileSync, statSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_TEMPLATE_PATH = join(__dirname, 'template', 'src', 'lib.rs');

export const ALLOWED_PATH = 'src/lib.rs';
export const MAX_BYTES = 32768;

const SLOT_OPEN_RE = /^[ \t]*\/\/ <proof-slot id="([a-z0-9-]+)">$/;
const SLOT_CLOSE_RE = /^[ \t]*\/\/ <\/proof-slot>$/;

const INVARIANT_SLOTS = new Set(['decode-invariant', 'encode-invariant']);

export const BANNED_IDENTIFIERS = new Set([
  'assume',
  'assume_',
  'admit',
  'external_body',
  'external',
  'external_fn_specification',
  'external_type_specification',
  'external_trait_specification',
  'external_trait_extension',
  'assume_specification',
  'axiom',
  'unsafe',
  'exec',
  'broadcast',
  'global',
  'include',
  'include_str',
  'include_bytes',
  'env',
  'option_env',
  'asm',
  'global_asm',
  'cfg',
  'cfg_attr',
  'macro_rules',
  'extern',
  'mod',
  'verus_builtin',
  'inline_air_stmt',
  'rlimit',
  'std',
  'use',
]);

// Invisible or direction-changing code points, rejected anywhere in the file (Trojan Source). Same set as CE-001.
const INVISIBLE = new Set([
  0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d,
  0x202e, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
]);

function firstInvisible(text) {
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (INVISIBLE.has(cp)) return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
  }
  return null;
}

export const BANNED_IN_INVARIANT_SLOTS = new Set([
  'while',
  'loop',
  'for',
  'return',
  'break',
  'continue',
  'fn',
  'proof',
  'spec',
  'requires',
  'ensures',
  'decreases',
  'recommends',
  'invariant',
  'invariant_except_break',
  'struct',
  'enum',
  'trait',
  'impl',
  'use',
  'pub',
]);

const OPEN_TO_CLOSE = { '(': ')', '[': ']', '{': '}' };
const CLOSE_DELIMS = new Set([')', ']', '}']);

function splitLinesPreserve(text) {
  const lines = [];
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      lines.push(text.slice(start, i + 1));
      start = i + 1;
    }
  }
  if (start < text.length) {
    lines.push(text.slice(start));
  }
  return lines;
}

/**
 * Parse a source file into alternating outside segments and proof slots.
 * Returns { ok: true, outside: string[], slots: Array<{ id: string, body: string }> }
 * or { ok: false, reason: string }.
 */
export function parseSlots(source) {
  const lines = splitLinesPreserve(source);
  const outside = [];
  const slots = [];
  const seenIds = new Set();

  let curOutside = '';
  let curSlotId = null;
  let curSlotBody = '';

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const lineNoNl = rawLine.endsWith('\n') ? rawLine.slice(0, -1) : rawLine;
    const openMatch = SLOT_OPEN_RE.exec(lineNoNl);
    const closeMatch = SLOT_CLOSE_RE.exec(lineNoNl);

    if (openMatch) {
      if (curSlotId !== null) {
        return { ok: false, reason: `nested proof-slot "${openMatch[1]}" inside "${curSlotId}" at line ${idx + 1}` };
      }
      const id = openMatch[1];
      if (seenIds.has(id)) {
        return { ok: false, reason: `duplicate proof-slot id "${id}" at line ${idx + 1}` };
      }
      seenIds.add(id);
      curOutside += rawLine;
      outside.push(curOutside);
      curOutside = '';
      curSlotId = id;
      curSlotBody = '';
      continue;
    }

    if (closeMatch) {
      if (curSlotId === null) {
        return { ok: false, reason: `unmatched closing proof-slot marker at line ${idx + 1}` };
      }
      slots.push({ id: curSlotId, body: curSlotBody });
      curSlotId = null;
      curSlotBody = '';
      curOutside = rawLine;
      continue;
    }

    if (lineNoNl.includes('<proof-slot') || lineNoNl.includes('</proof-slot>')) {
      return { ok: false, reason: `malformed proof-slot marker at line ${idx + 1}` };
    }

    if (curSlotId !== null) {
      curSlotBody += rawLine;
    } else {
      curOutside += rawLine;
    }
  }

  if (curSlotId !== null) {
    return { ok: false, reason: `unclosed proof-slot "${curSlotId}"` };
  }

  outside.push(curOutside);
  return { ok: true, outside, slots };
}

function isIdentStart(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentCont(ch) {
  const c = ch.charCodeAt(0);
  return isIdentStart(ch) || (c >= 48 && c <= 57);
}

function isDigit(ch) {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

/**
 * Lex a single proof slot body. Enforces:
 * - balanced nested block comments (no stray `*\/`, no unclosed `/*`)
 * - closed string/raw-string/char literals
 * - balanced (), [], {} delimiters
 * - ASCII-only code tokens
 */
export function lexSlot(body, slotId) {
  const tokens = [];
  const delimStack = [];
  const n = body.length;
  let i = 0;

  while (i < n) {
    const ch = body[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      i += 1;
      continue;
    }

    // Line comment
    if (ch === '/' && i + 1 < n && body[i + 1] === '/') {
      i += 2;
      while (i < n && body[i] !== '\n') i += 1;
      continue;
    }

    // Nested block comment
    if (ch === '/' && i + 1 < n && body[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (body[i] === '/' && i + 1 < n && body[i + 1] === '*') {
          depth += 1;
          i += 2;
        } else if (body[i] === '*' && i + 1 < n && body[i + 1] === '/') {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      if (depth !== 0) {
        return { ok: false, reason: `unclosed block comment in slot "${slotId}"` };
      }
      continue;
    }

    // Stray block comment closer
    if (ch === '*' && i + 1 < n && body[i + 1] === '/') {
      return { ok: false, reason: `unmatched block comment close "*/" in slot "${slotId}"` };
    }

    // Raw string / raw byte string / raw C string / raw identifier
    if (
      (ch === 'r' && i + 1 < n && (body[i + 1] === '"' || body[i + 1] === '#')) ||
      ((ch === 'b' || ch === 'c') && i + 2 < n && body[i + 1] === 'r' && (body[i + 2] === '"' || body[i + 2] === '#'))
    ) {
      const prefixLen = ch === 'r' ? 1 : 2;
      let j = i + prefixLen;
      let hashes = 0;
      while (j < n && body[j] === '#') {
        hashes += 1;
        j += 1;
      }
      if (j < n && body[j] === '"') {
        j += 1;
        let closed = false;
        while (j < n) {
          if (body[j] === '"') {
            let k = 0;
            while (k < hashes && j + 1 + k < n && body[j + 1 + k] === '#') {
              k += 1;
            }
            if (k === hashes) {
              j += 1 + hashes;
              closed = true;
              break;
            }
          }
          j += 1;
        }
        if (!closed) {
          return { ok: false, reason: `unclosed raw string literal in slot "${slotId}"` };
        }
        tokens.push({ type: 'string', value: body.slice(i, j) });
        i = j;
        continue;
      }
      if (ch === 'r' && hashes === 1 && j < n && isIdentStart(body[j])) {
        const start = j;
        j += 1;
        while (j < n && isIdentCont(body[j])) j += 1;
        tokens.push({ type: 'raw_ident', value: body.slice(start, j) });
        i = j;
        continue;
      }
    }

    // Byte / C string literal or byte char literal
    if ((ch === 'b' || ch === 'c') && i + 1 < n && body[i + 1] === '"') {
      let j = i + 2;
      let closed = false;
      while (j < n) {
        if (body[j] === '\\') {
          j += 2;
          continue;
        }
        if (body[j] === '"') {
          j += 1;
          closed = true;
          break;
        }
        j += 1;
      }
      if (!closed) {
        return { ok: false, reason: `unclosed string literal in slot "${slotId}"` };
      }
      tokens.push({ type: 'string', value: body.slice(i, j) });
      i = j;
      continue;
    }

    if (ch === 'b' && i + 1 < n && body[i + 1] === "'") {
      let j = i + 2;
      if (j < n && body[j] === '\\') {
        j += 1;
        while (j < n && body[j] !== "'" && body[j] !== '\n') j += 1;
      } else if (j < n) {
        j += 1;
      }
      if (j >= n || body[j] !== "'") {
        return { ok: false, reason: `unclosed byte char literal in slot "${slotId}"` };
      }
      tokens.push({ type: 'char', value: body.slice(i, j + 1) });
      i = j + 1;
      continue;
    }

    // Regular string literal
    if (ch === '"') {
      let j = i + 1;
      let closed = false;
      while (j < n) {
        if (body[j] === '\\') {
          j += 2;
          continue;
        }
        if (body[j] === '"') {
          j += 1;
          closed = true;
          break;
        }
        j += 1;
      }
      if (!closed) {
        return { ok: false, reason: `unclosed string literal in slot "${slotId}"` };
      }
      tokens.push({ type: 'string', value: body.slice(i, j) });
      i = j;
      continue;
    }

    // Char literal or lifetime
    if (ch === "'") {
      if (i + 1 < n && body[i + 1] === '\\') {
        let j = i + 2;
        while (j < n && body[j] !== "'" && body[j] !== '\n') j += 1;
        if (j >= n || body[j] !== "'") {
          return { ok: false, reason: `unclosed char literal in slot "${slotId}"` };
        }
        tokens.push({ type: 'char', value: body.slice(i, j + 1) });
        i = j + 1;
        continue;
      }
      if (i + 2 < n && body[i + 1] !== '\n' && body[i + 2] === "'") {
        tokens.push({ type: 'char', value: body.slice(i, i + 3) });
        i += 3;
        continue;
      }
      if (i + 1 < n && isIdentStart(body[i + 1])) {
        let j = i + 2;
        while (j < n && isIdentCont(body[j])) j += 1;
        tokens.push({ type: 'lifetime', value: body.slice(i, j) });
        i = j;
        continue;
      }
      return { ok: false, reason: `unclosed char literal in slot "${slotId}"` };
    }

    // Identifiers
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentCont(body[j])) j += 1;
      tokens.push({ type: 'ident', value: body.slice(i, j) });
      i = j;
      continue;
    }

    // Numbers
    if (isDigit(ch)) {
      let j = i + 1;
      while (j < n && isIdentCont(body[j])) j += 1;
      tokens.push({ type: 'number', value: body.slice(i, j) });
      i = j;
      continue;
    }

    // Delimiters
    if (Object.hasOwn(OPEN_TO_CLOSE, ch)) {
      delimStack.push(OPEN_TO_CLOSE[ch]);
      tokens.push({ type: 'punct', value: ch });
      i += 1;
      continue;
    }

    if (CLOSE_DELIMS.has(ch)) {
      if (delimStack.length === 0 || delimStack[delimStack.length - 1] !== ch) {
        return { ok: false, reason: `unbalanced delimiter "${ch}" in slot "${slotId}"` };
      }
      delimStack.pop();
      tokens.push({ type: 'punct', value: ch });
      i += 1;
      continue;
    }

    // Double colon
    if (ch === ':' && i + 1 < n && body[i + 1] === ':') {
      tokens.push({ type: 'punct', value: '::' });
      i += 2;
      continue;
    }

    // Reject non-ASCII code tokens
    if (ch.charCodeAt(0) > 127) {
      return { ok: false, reason: `non-ASCII character in code token in slot "${slotId}"` };
    }

    tokens.push({ type: 'punct', value: ch });
    i += 1;
  }

  if (delimStack.length > 0) {
    return { ok: false, reason: `unclosed delimiter (expected "${delimStack[delimStack.length - 1]}") in slot "${slotId}"` };
  }

  return { ok: true, tokens };
}

function checkAllowedAttribute(inner) {
  // Allow only #[trigger] and #[verifier::trigger]
  if (inner.length === 1 && inner[0].type === 'ident' && inner[0].value === 'trigger') {
    return true;
  }
  if (
    inner.length === 3 &&
    inner[0].type === 'ident' &&
    inner[0].value === 'verifier' &&
    inner[1].type === 'punct' &&
    inner[1].value === '::' &&
    inner[2].type === 'ident' &&
    inner[2].value === 'trigger'
  ) {
    return true;
  }
  return false;
}

function checkSlotTokens(tokens, slotId) {
  const isInv = INVARIANT_SLOTS.has(slotId);

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];

    if (tok.type === 'raw_ident') {
      return { ok: false, reason: `raw identifier "r#${tok.value}" is forbidden in slot "${slotId}"` };
    }

    if (tok.type === 'ident') {
      if (BANNED_IDENTIFIERS.has(tok.value)) {
        return { ok: false, reason: `banned token "${tok.value}" in slot "${slotId}"` };
      }
      if (isInv && BANNED_IN_INVARIANT_SLOTS.has(tok.value)) {
        return { ok: false, reason: `disallowed keyword "${tok.value}" in invariant slot "${slotId}"` };
      }
    }

    if (tok.type === 'punct' && tok.value === '#') {
      if (i + 1 < tokens.length && tokens[i + 1].type === 'punct' && tokens[i + 1].value === '!') {
        return { ok: false, reason: `inner attribute "#![...]" is forbidden in slot "${slotId}"` };
      }
      if (i + 1 < tokens.length && tokens[i + 1].type === 'punct' && tokens[i + 1].value === '[') {
        let depth = 1;
        let j = i + 2;
        while (j < tokens.length && depth > 0) {
          if (tokens[j].type === 'punct' && tokens[j].value === '[') depth += 1;
          else if (tokens[j].type === 'punct' && tokens[j].value === ']') depth -= 1;
          if (depth > 0) j += 1;
        }
        const inner = tokens.slice(i + 2, j);
        if (!checkAllowedAttribute(inner)) {
          const preview = inner.map((t) => t.value).join('');
          return { ok: false, reason: `disallowed attribute "#[${preview}]" in slot "${slotId}"` };
        }
        i = j;
        continue;
      }
      return { ok: false, reason: `disallowed "#" token in slot "${slotId}"` };
    }
  }

  return { ok: true, reason: null };
}

let cachedTemplateText = null;
function loadTemplate(templateSource) {
  if (typeof templateSource === 'string') return templateSource;
  if (cachedTemplateText === null) {
    cachedTemplateText = readFileSync(DEFAULT_TEMPLATE_PATH, 'utf8');
  }
  return cachedTemplateText;
}

/**
 * Validate a submission map `{ "src/lib.rs": "<utf8>" }`.
 * Returns `{ ok: boolean, reason: string | null, checks: Array<{ id: string, ok: boolean }> }`.
 */
export function checkSubmission(files, options = {}) {
  const checks = [
    { id: 'gate_allowlist', ok: false },
    { id: 'gate_slot_diff', ok: false },
    { id: 'gate_banlist', ok: false },
  ];

  // 1. Allowlist & size check
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    return { ok: false, reason: 'submission files must be an object', checks };
  }
  const entries = files instanceof Map ? Array.from(files.entries()) : Object.entries(files);
  const paths = entries.map(([p]) => p);
  if (paths.length !== 1 || paths[0] !== ALLOWED_PATH) {
    return {
      ok: false,
      reason: `submission must contain only "${ALLOWED_PATH}" (got: ${paths.join(', ') || 'none'})`,
      checks,
    };
  }
  const source = entries[0][1];
  if (typeof source !== 'string') {
    return { ok: false, reason: `"${ALLOWED_PATH}" content must be a UTF-8 string`, checks };
  }
  if (source.includes('\0')) {
    return { ok: false, reason: `"${ALLOWED_PATH}" contains a null byte`, checks };
  }
  const byteLen = Buffer.byteLength(source, 'utf8');
  if (byteLen > MAX_BYTES) {
    return { ok: false, reason: `"${ALLOWED_PATH}" exceeds ${MAX_BYTES} bytes (${byteLen} bytes)`, checks };
  }
  const invisible = firstInvisible(source);
  if (invisible) {
    return { ok: false, reason: `"${ALLOWED_PATH}" contains invisible or bidi code point ${invisible}`, checks };
  }
  checks[0].ok = true;

  // 2. Slot-diff & delimiter/comment balance check
  const templateText = loadTemplate(options.templateSource);
  const tplParsed = parseSlots(templateText);
  if (!tplParsed.ok) {
    return { ok: false, reason: `internal template parse error: ${tplParsed.reason}`, checks };
  }
  const subParsed = parseSlots(source);
  if (!subParsed.ok) {
    return { ok: false, reason: subParsed.reason, checks };
  }

  if (subParsed.slots.length !== tplParsed.slots.length) {
    return {
      ok: false,
      reason: `expected ${tplParsed.slots.length} proof slots, found ${subParsed.slots.length}`,
      checks,
    };
  }
  for (let i = 0; i < tplParsed.slots.length; i += 1) {
    if (subParsed.slots[i].id !== tplParsed.slots[i].id) {
      return {
        ok: false,
        reason: `slot ${i} id mismatch: expected "${tplParsed.slots[i].id}", got "${subParsed.slots[i].id}"`,
        checks,
      };
    }
  }
  for (let i = 0; i < tplParsed.outside.length; i += 1) {
    if (subParsed.outside[i] !== tplParsed.outside[i]) {
      return {
        ok: false,
        reason: `code outside proof slots was modified (segment ${i})`,
        checks,
      };
    }
  }

  const slotTokenStreams = [];
  for (const slot of subParsed.slots) {
    const lexed = lexSlot(slot.body, slot.id);
    if (!lexed.ok) {
      return { ok: false, reason: lexed.reason, checks };
    }
    slotTokenStreams.push({ id: slot.id, tokens: lexed.tokens });
  }
  checks[1].ok = true;

  // 3. Ban-list & attribute allowlist check
  for (const { id, tokens } of slotTokenStreams) {
    const res = checkSlotTokens(tokens, id);
    if (!res.ok) {
      return { ok: false, reason: res.reason, checks };
    }
  }
  checks[2].ok = true;

  return { ok: true, reason: null, checks };
}

/** Reads a submission directory into {relative/posix/path: utf8}; symlinks and special files throw. */
export function collectFilesFromDir(dir, prefix = '') {
  const out = {};
  for (const name of readdirSync(dir).sort()) {
    const rel = prefix ? `${prefix}/${name}` : name;
    const full = join(dir, name);
    const st = lstatSync(full);
    if (st.isSymbolicLink()) throw new Error(`symlink not allowed: ${rel}`);
    if (st.isDirectory()) {
      Object.assign(out, collectFilesFromDir(full, rel));
    } else if (st.isFile()) {
      out[rel] = readFileSync(full, 'utf8');
    } else {
      throw new Error(`special file not allowed: ${rel}`);
    }
  }
  return out;
}

/** Checks a submission directory; a symlink or special file anywhere in it is a rejection. */
export function checkSubmissionDir(dir, options = {}) {
  let files;
  try {
    files = collectFilesFromDir(dir);
  } catch (e) {
    return {
      ok: false,
      reason: e.message,
      checks: [
        { id: 'gate_allowlist', ok: false },
        { id: 'gate_slot_diff', ok: false },
        { id: 'gate_banlist', ok: false },
      ],
    };
  }
  return checkSubmission(files, options);
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const target = process.argv[2];
  if (!target) {
    console.error('Usage: node gate.mjs <submission-dir-or-lib.rs>');
    process.exit(2);
  }
  const abs = resolve(target);
  const st = statSync(abs);
  const result = st.isDirectory() ? checkSubmissionDir(abs) : checkSubmission({ [ALLOWED_PATH]: readFileSync(abs, 'utf8') });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.ok ? 0 : 1);
}
