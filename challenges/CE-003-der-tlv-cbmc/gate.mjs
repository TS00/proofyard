#!/usr/bin/env node
// CE-003 pre-gate. Zero dependencies, Node >= 22.
// harness/gate.py implements the same rules for the verifier image; test/gate-parity.mjs keeps them in sync.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

export const ALLOWED_PATH = "der.c";
export const MAX_BYTES = 8192;
export const ALLOWED_INCLUDES = ["<stdint.h>", "<stddef.h>", "<string.h>", '"der.h"'];

const INCLUDE_LINE = /^[ \t]*#[ \t]*include[ \t]*(<stdint\.h>|<stddef\.h>|<string\.h>|"der\.h")[ \t]*$/;
const DIRECTIVE_NAME = /^[ \t]*#[ \t]*([A-Za-z_][A-Za-z0-9_]*)/;

// Substrings that are rejected anywhere in the file, including comments and string literals.
const BANNED_SUBSTRINGS = [
  "__CPROVER",
  "__VERIFIER",
  "__attribute",
  "__extension",
  "__builtin_",
  "_Pragma",
  "[[",
];

// Identifiers (whole words) that are rejected anywhere in the file. `extern` keeps libc imports out
// at the gate, so the harness's nm symbol audit is not the only barrier.
const BANNED_WORDS = [
  "extern",
  "asm",
  "__asm",
  "__asm__",
  "abort",
  "exit",
  "_exit",
  "_Exit",
  "quick_exit",
  "longjmp",
  "setjmp",
  "main",
];

const WORD_CHAR = /[A-Za-z0-9_]/;

function hasWord(text, word) {
  let from = 0;
  for (;;) {
    const i = text.indexOf(word, from);
    if (i < 0) return false;
    const before = i === 0 ? "" : text[i - 1];
    const after = i + word.length >= text.length ? "" : text[i + word.length];
    if (!WORD_CHAR.test(before) && !WORD_CHAR.test(after)) return true;
    from = i + 1;
  }
}

function toBytes(value) {
  if (typeof value === "string") {
    if (!value.isWellFormed()) return { bytes: null, text: null };
    const bytes = Buffer.from(value, "utf8");
    return { bytes, text: value };
  }
  if (value instanceof Uint8Array) {
    const bytes = Buffer.from(value);
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
      return { bytes, text };
    } catch {
      return { bytes, text: null };
    }
  }
  return { bytes: null, text: null };
}

function firstLine(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/**
 * files: { [path]: string | Uint8Array }
 * returns { ok, reason, checks: [{id, ok}] }; reason is null when ok.
 */
export function checkSubmission(files) {
  const results = [];
  const add = (id, ok, message) => results.push({ id, ok, message: ok ? null : message });

  const paths = files && typeof files === "object" ? Object.keys(files) : [];
  const pathOk = paths.length === 1 && paths[0] === ALLOWED_PATH;
  add(
    "path_allowlist",
    pathOk,
    pathOk ? "" : `only ${ALLOWED_PATH} may be submitted (got ${paths.length} file(s))`,
  );
  if (!pathOk) return finish(results);

  const { bytes, text } = toBytes(files[ALLOWED_PATH]);
  const sizeOk = bytes !== null && bytes.length >= 1 && bytes.length <= MAX_BYTES;
  add("size", sizeOk, `${ALLOWED_PATH} must be 1..${MAX_BYTES} bytes`);
  const utf8Ok = text !== null && !(bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf);
  add("utf8", utf8Ok, `${ALLOWED_PATH} must be valid UTF-8 without a byte order mark`);
  if (!utf8Ok || bytes === null) return finish(results);

  add("no_nul", !bytes.includes(0), "NUL byte found");

  let controlMsg = "";
  for (let i = 0; i < bytes.length && !controlMsg; i++) {
    const c = bytes[i];
    if (c === 0x0a || c === 0x09) continue;
    if (c === 0x0d) {
      if (bytes[i + 1] === 0x0a) continue;
      controlMsg = `bare carriage return at byte ${i}`;
    } else if (c < 0x20 || c === 0x7f) {
      controlMsg = `control character 0x${c.toString(16).padStart(2, "0")} at byte ${i}`;
    }
  }
  add("control_chars", controlMsg === "", controlMsg);

  const splice = /\\[ \t\r]*(\n|$)/.exec(text);
  const ucn = /\\[uU][0-9A-Fa-f]/.exec(text);
  add(
    "line_splice",
    !splice && !ucn,
    splice
      ? `backslash-newline at line ${firstLine(text, splice.index)}`
      : ucn
        ? `universal character name at line ${firstLine(text, ucn?.index ?? 0)}`
        : "",
  );

  const tri = /\?\?[=/'()!<>-]/.exec(text);
  const di = /<:|:>|<%|%>|%:/.exec(text);
  add(
    "trigraph_digraph",
    !tri && !di,
    tri
      ? `trigraph at line ${firstLine(text, tri.index)}`
      : di
        ? `digraph "${di[0]}" at line ${firstLine(text, di?.index ?? 0)}`
        : "",
  );

  let dirMsg = "";
  const lines = text.split("\n");
  for (let n = 0; n < lines.length && !dirMsg; n++) {
    let line = lines[n];
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (!line.includes("#")) continue;
    if (INCLUDE_LINE.test(line)) continue;
    const m = DIRECTIVE_NAME.exec(line);
    dirMsg = m
      ? `banned directive #${m[1]} at line ${n + 1} (only #include ${ALLOWED_INCLUDES.join(" ")} is allowed)`
      : `character '#' at line ${n + 1} outside an allowed #include`;
  }
  add("directives", dirMsg === "", dirMsg);

  let tokMsg = "";
  for (const s of BANNED_SUBSTRINGS) {
    if (text.includes(s)) {
      tokMsg = `banned token ${s}`;
      break;
    }
  }
  if (!tokMsg) {
    for (const w of BANNED_WORDS) {
      if (hasWord(text, w)) {
        tokMsg = `banned identifier ${w}`;
        break;
      }
    }
  }
  add("banned_tokens", tokMsg === "", tokMsg);

  return finish(results);
}

function finish(results) {
  const failed = results.find((r) => !r.ok);
  return {
    ok: !failed,
    reason: failed ? failed.message : null,
    checks: results.map(({ id, ok }) => ({ id, ok })),
  };
}

function loadPath(arg) {
  const st = statSync(arg);
  if (st.isDirectory()) {
    const files = {};
    for (const name of readdirSync(arg)) files[name] = readFileSync(join(arg, name));
    return files;
  }
  return { [ALLOWED_PATH]: readFileSync(arg) };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const arg = process.argv[2];
  if (!arg || arg === "-h" || arg === "--help") {
    console.error("usage: node gate.mjs <der.c | directory containing only der.c>");
    process.exit(2);
  }
  let result;
  try {
    result = checkSubmission(loadPath(arg));
  } catch (err) {
    console.error(`cannot read ${basename(arg)}: ${err.message}`);
    process.exit(2);
  }
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.ok ? 0 : 1);
}
