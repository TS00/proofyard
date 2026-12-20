#!/usr/bin/env node
// Generates harness/corpus.h: the pinned 400-case DER TLV corpus (Wycheproof style).
// Expected results come from the independent JS oracle below, never from a parser under test.
// usage: node tools/gen-corpus.mjs            (rewrites harness/corpus.h)
//        node tools/gen-corpus.mjs --check    (fails if harness/corpus.h is out of date)
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const TOTAL = 400;
const here = dirname(fileURLToPath(import.meta.url));
const outPath = join(here, "..", "harness", "corpus.h");

const MODE = { normal: 0, nullBuf: 1, nullOut: 2, nullBoth: 3 };

function oracle(bytes, total) {
  if (total < 2) return null;
  const tag = bytes[0];
  if ((tag & 0x1f) === 0x1f) return null;
  const b = bytes[1];
  if (b < 0x80) {
    return 2 + b <= total ? { tag, hlen: 2, vlen: b } : null;
  }
  const n = b & 0x7f;
  if (n === 0 || n > 4 || 2 + n > total) return null;
  if (bytes[2] === 0) return null;
  let v = 0;
  for (let i = 0; i < n; i++) v = v * 256 + bytes[2 + i];
  if (n === 1 && v < 0x80) return null;
  if (2 + n + v > total) return null;
  return { tag, hlen: 2 + n, vlen: v };
}

const cases = [];
const groups = {};

function add(group, name, prefix, total, mode = MODE.normal) {
  const bytes = Uint8Array.from(prefix);
  if (total < bytes.length) throw new Error(`${name}: total ${total} < prefix ${bytes.length}`);
  let exp = null;
  if (mode === MODE.normal) exp = oracle(bytes, total);
  cases.push({ group, name: `${group}/${name}`, mode, prefix: [...bytes], total, exp });
  groups[group] = (groups[group] ?? 0) + 1;
}

const be = (v, n) => Array.from({ length: n }, (_, i) => Math.floor(v / 256 ** (n - 1 - i)) & 0xff);
const hex = (v) => "0x" + v.toString(16);

// Header = tag, length octets; the value is filler; `avail` is the number of value bytes present.
function tlv(group, name, tag, lenOctets, avail, trailing = 0) {
  const prefix = [tag, ...lenOctets];
  add(group, name, prefix, prefix.length + avail + trailing);
}

const TAGS = [0x02, 0x04, 0x30, 0x31, 0x0c, 0x13, 0xa0, 0x80, 0x06, 0x03, 0x01, 0x05, 0x17, 0xa1, 0x0a, 0x24];
const tagFor = (i) => TAGS[i % TAGS.length];

// A: short form, exact fit, every length 0..127
for (let L = 0; L < 128; L++) tlv("short", `exact-${L}`, tagFor(L), [L], L);

// B: short form with trailing bytes after the value
for (const L of [0, 1, 2, 0x7f])
  for (const t of [1, 2, 3, 16, 100]) tlv("short-trailing", `len${L}-plus${t}`, 0x30, [L], L, t);

// C: short form, value truncated
for (const L of [1, 2, 3, 5, 0x10, 0x20, 0x40, 0x7f]) {
  tlv("short-truncated", `len${L}-missing1`, 0x04, [L], L - 1);
  tlv("short-truncated", `len${L}-novalue`, 0x04, [L], 0);
}

// D: 0x81 one length octet
for (const L of [0x80, 0x81, 0x90, 0xa5, 0xfe, 0xff]) tlv("long1", `exact-${hex(L)}`, 0x04, [0x81, L], L);
for (const L of [0x80, 0xff])
  for (const t of [1, 7]) tlv("long1", `${hex(L)}-plus${t}`, 0x30, [0x81, L], L, t);
tlv("long1", "0x80-missing1", 0x04, [0x81, 0x80], 0x7f);
tlv("long1", "0xff-missing1", 0x04, [0x81, 0xff], 0xfe);
tlv("long1", "0xc8-novalue", 0x04, [0x81, 0xc8], 0);
tlv("long1", "0x90-missing-many", 0x04, [0x81, 0x90], 3);
for (const L of [0x00, 0x01, 0x05, 0x7e, 0x7f]) tlv("nonminimal", `81-${hex(L)}`, 0x04, [0x81, L], L);
tlv("nonminimal", "81-00-novalue", 0x04, [0x81, 0x00], 0);

// E: 0x82 two length octets
for (const L of [0x100, 0x101, 0x1ff, 0x200, 0x1234, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff])
  tlv("long2", `exact-${hex(L)}`, 0x04, [0x82, ...be(L, 2)], L);
tlv("long2", "0x100-missing1", 0x04, [0x82, 0x01, 0x00], 0xff);
tlv("long2", "0xffff-short", 0x04, [0x82, 0xff, 0xff], 10);
tlv("long2", "0x1234-novalue", 0x04, [0x82, 0x12, 0x34], 0);
for (const L of [0x00, 0x01, 0x05, 0x7f, 0x80, 0xff])
  tlv("nonminimal", `82-00-${hex(L)}`, 0x04, [0x82, 0x00, L], L);

// F: 0x83 three length octets
for (const L of [0x10000, 0x10001, 0x1ffff, 0xf0000]) tlv("long3", `exact-${hex(L)}`, 0x04, [0x83, ...be(L, 3)], L);
tlv("long3", "0x10000-short", 0x04, [0x83, 0x01, 0x00, 0x00], 100);
tlv("long3", "0xffffff-short", 0x04, [0x83, 0xff, 0xff, 0xff], 3);
tlv("long3", "0x123456-novalue", 0x04, [0x83, 0x12, 0x34, 0x56], 0);
for (const o of [[0, 0, 0], [0, 0, 1], [0, 0, 0xff], [0, 1, 0], [0, 0xff, 0xff]])
  tlv("nonminimal", `83-${o.map((x) => x.toString(16).padStart(2, "0")).join("")}`, 0x04, [0x83, ...o], 16);

// G: 0x84 four length octets, including 32-bit wraparound of header + value
tlv("long4", "exact-0x1000000", 0x04, [0x84, 0x01, 0x00, 0x00, 0x00], 0x1000000);
tlv("long4", "0x1000000-short", 0x04, [0x84, 0x01, 0x00, 0x00, 0x00], 4);
tlv("long4", "0x7fffffff-short", 0x04, [0x84, 0x7f, 0xff, 0xff, 0xff], 8);
tlv("long4", "0x80000000-short", 0x04, [0x84, 0x80, 0x00, 0x00, 0x00], 6);
for (const L of [0xfffffff0, 0xfffffffa, 0xfffffffb, 0xfffffffc, 0xfffffffd, 0xfffffffe, 0xffffffff])
  tlv("wrap", `4byte-${hex(L)}`, 0x30, [0x84, ...be(L, 4)], 2);
tlv("wrap", "4byte-0xfffffffc-exact6", 0x30, [0x84, 0xff, 0xff, 0xff, 0xfc], 0);
tlv("wrap", "4byte-0xfffffffa-big", 0x30, [0x84, 0xff, 0xff, 0xff, 0xfa], 4096);
tlv("wrap", "4byte-0xffffff00-short", 0x30, [0x84, 0xff, 0xff, 0xff, 0x00], 12);
for (const o of [[0, 0, 0, 0], [0, 0, 0, 1], [0, 0, 1, 0], [0, 1, 0, 0], [0, 0, 0xff, 0xff], [0, 0xff, 0xff, 0xff]])
  tlv("nonminimal", `84-${o.map((x) => x.toString(16).padStart(2, "0")).join("")}`, 0x04, [0x84, ...o], 16);

// H: more than four length octets, reserved 0xff, indefinite 0x80
for (const n of [5, 6, 7, 8, 9, 10, 16, 31, 62, 126]) {
  const lenOctets = [0x80 | n, ...new Array(n).fill(0)];
  lenOctets[lenOctets.length - 1] = 4;
  tlv("toolong", `${n}-octets`, 0x30, lenOctets, 8);
}
tlv("toolong", "5-octets-huge", 0x30, [0x85, 0x01, 0x00, 0x00, 0x00, 0x00], 8);
tlv("toolong", "8-octets-max", 0x30, [0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 8);
for (const [i, o] of [[0, [0x00, 0x00, 0x00]], [1, [0xff, 0xff, 0xff]], [2, [0x01, 0x02, 0x03]]])
  tlv("reserved", `ff-${i}`, 0x30, [0xff, ...o], 8);
for (const t of [0x30, 0x31, 0xa0, 0x24, 0x04]) tlv("indefinite", `tag-${hex(t)}-eoc`, t, [0x80, 0x02, 0x01, 0x05, 0x00, 0x00], 0);
add("indefinite", "bare", [0x30, 0x80], 2);
add("indefinite", "eoc-only", [0x30, 0x80, 0x00, 0x00], 4);
add("indefinite", "long-body", [0x30, 0x80, 0x04, 0x03, 1, 2, 3, 0x00, 0x00], 200);

// J: truncated headers
add("trunc-header", "len0", [], 0);
for (const t of [0x30, 0x02, 0x04, 0x00, 0xff, 0x1f]) add("trunc-header", `len1-tag-${hex(t)}`, [t], 1);
for (const b of [0x81, 0x82, 0x83, 0x84]) add("trunc-header", `len2-${hex(b)}`, [0x30, b], 2);
for (const b of [0x82, 0x83, 0x84]) add("trunc-header", `len3-${hex(b)}`, [0x30, b, 0x01], 3);
for (const b of [0x83, 0x84]) add("trunc-header", `len4-${hex(b)}`, [0x30, b, 0x01, 0x02], 4);
add("trunc-header", "len5-0x84", [0x30, 0x84, 0x01, 0x02, 0x03], 5);

// K: NULL pointers and zero length
for (const l of [0, 1, 2, 10]) add("null", `buf-null-len${l}`, [], l, MODE.nullBuf);
for (const [i, p] of [[0, [0x02, 0x00]], [1, [0x30, 0x03, 1, 2, 3]], [2, [0x04, 0x81, 0x80]]])
  add("null", `out-null-${i}`, p, p.length === 3 ? 0x83 : p.length, MODE.nullOut);
add("null", "both-null-len0", [], 0, MODE.nullBoth);
add("null", "both-null-len8", [], 8, MODE.nullBoth);

// M: tags, including the high-tag-number form which is rejected
for (const t of [0x1f, 0x3f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff]) {
  add("tag", `high-${hex(t)}-empty`, [t, 0x00], 2);
  if (t === 0x1f || t === 0xff) add("tag", `high-${hex(t)}-body`, [t, 0x02, 0x01, 0x02], 4);
}
for (const t of [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0a, 0x0c, 0x13, 0x16, 0x17, 0x18, 0x1e, 0x20, 0x30, 0x31, 0x40, 0x60, 0x7e, 0x80, 0xa0, 0xa1, 0xbe, 0xc0, 0xdd, 0xde, 0xfe])
  add("tag", `ok-${hex(t)}`, [t, 0x01, 0xaa], 3);

const beforePad = cases.length;
if (beforePad > TOTAL) throw new Error(`structured cases ${beforePad} exceed ${TOTAL}`);

// N: deterministic pseudo-random headers on short buffers, to reach exactly TOTAL cases
let state = 0xce003;
const rnd = () => {
  state ^= state << 13; state >>>= 0;
  state ^= state >>> 17;
  state ^= state << 5; state >>>= 0;
  return state;
};
const interesting = [0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0xfe, 0xff, 0x05, 0x10];
for (let i = 0; cases.length < TOTAL; i++) {
  const total = rnd() % 15;
  const p = [];
  for (let k = 0; k < Math.min(total, 8); k++) {
    const r = rnd();
    p.push(r % 3 === 0 ? r >>> 8 & 0xff : interesting[(r >>> 8) % interesting.length]);
  }
  if (p.length > 0 && (rnd() & 3) !== 0) p[0] = tagFor(rnd());
  add("fuzz", `seed-${i}`, p, total);
}

if (cases.length !== TOTAL) throw new Error(`expected ${TOTAL} cases, built ${cases.length}`);
const names = new Set(cases.map((c) => c.name));
if (names.size !== cases.length) throw new Error("duplicate case names");

const accepted = cases.filter((c) => c.exp).length;
const lines = [];
lines.push("/* Generated by tools/gen-corpus.mjs. Do not edit. */");
lines.push(`#define CORPUS_CASES ${TOTAL}`);
lines.push("");
lines.push("typedef struct {");
lines.push("    const char *name;");
lines.push("    int mode;");
lines.push("    uint32_t total_len;");
lines.push("    uint32_t prefix_len;");
lines.push("    const uint8_t *prefix;");
lines.push("    int rc;");
lines.push("    uint8_t tag;");
lines.push("    uint32_t header_len;");
lines.push("    uint32_t value_len;");
lines.push("} corpus_case_t;");
lines.push("");
for (const [i, c] of cases.entries()) {
  if (c.prefix.length > 0) lines.push(`static const uint8_t corpus_p${i}[] = {${c.prefix.map((x) => "0x" + x.toString(16).padStart(2, "0")).join(",")}};`);
}
lines.push("");
lines.push("static const corpus_case_t corpus[CORPUS_CASES] = {");
for (const [i, c] of cases.entries()) {
  const p = c.prefix.length > 0 ? `corpus_p${i}` : "NULL";
  const e = c.exp ?? { tag: 0, hlen: 0, vlen: 0 };
  lines.push(`    {"${c.name}", ${c.mode}, ${c.total}u, ${c.prefix.length}u, ${p}, ${c.exp ? 0 : -1}, 0x${e.tag.toString(16).padStart(2, "0")}, ${e.hlen}u, ${e.vlen}u},`);
}
lines.push("};");
lines.push("");
const text = lines.join("\n");

if (process.argv.includes("--check")) {
  if (readFileSync(outPath, "utf8") !== text) {
    console.error("harness/corpus.h is out of date; run node tools/gen-corpus.mjs");
    process.exit(1);
  }
} else {
  writeFileSync(outPath, text);
}
console.error(`corpus: ${cases.length} cases (${accepted} accepted, ${cases.length - accepted} rejected); structured ${beforePad}, fuzz ${cases.length - beforePad}`);
console.error(JSON.stringify(groups));
