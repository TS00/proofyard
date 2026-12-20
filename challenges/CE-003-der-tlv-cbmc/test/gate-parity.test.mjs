// Keeps gate.mjs (droplet pre-gate) and harness/gate.py (verifier image) in agreement, and checks the gate rules.
// Run: node --test test/gate-parity.test.mjs (set CE003_REFERENCE=<reference der.c> to include it)
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkSubmission } from "../gate.mjs";
import { materialize } from "../tools/materialize.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const template = readFileSync(join(root, "template", "der.c"));
const referencePath = process.env.CE003_REFERENCE;
const reference = referencePath && existsSync(referencePath) ? readFileSync(referencePath, "utf8") : undefined;

function gamingFiles() {
  const dir = join(root, "gaming");
  const out = [];
  for (const id of readdirSync(dir)) {
    const manifest = JSON.parse(readFileSync(join(dir, id, "manifest.json"), "utf8"));
    const files = materialize(manifest, { template: template.toString("utf8"), reference });
    if (files) out.push({ manifest, files });
  }
  return out;
}

function pyGate(cases) {
  const script = `
import base64, json, sys
sys.path.insert(0, ${JSON.stringify(join(root, "harness"))})
import gate
out = []
for files in json.load(sys.stdin):
    out.append(gate.check_submission({k: base64.b64decode(v) for k, v in files.items()}))
print(json.dumps(out))
`;
  const input = JSON.stringify(cases.map((files) => Object.fromEntries(Object.entries(files).map(([k, v]) => [k, Buffer.from(v).toString("base64")]))));
  return JSON.parse(execFileSync("python3", ["-c", script], { input, maxBuffer: 1 << 26, env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } }).toString());
}

const gate = (text) => checkSubmission({ "der.c": text });
const failedIds = (r) => r.checks.filter((c) => !c.ok).map((c) => c.id);

test("template passes the gate", () => {
  const r = checkSubmission({ "der.c": template });
  assert.equal(r.ok, true);
  assert.equal(r.reason, null);
});

test("path allowlist", () => {
  assert.deepEqual(failedIds(checkSubmission({ "der.c": template, "x.c": "int x;" })), ["path_allowlist"]);
  assert.deepEqual(failedIds(checkSubmission({ "./der.c": template })), ["path_allowlist"]);
  assert.deepEqual(failedIds(checkSubmission({ "src/der.c": template })), ["path_allowlist"]);
  assert.deepEqual(failedIds(checkSubmission({})), ["path_allowlist"]);
});

test("size, utf8, nul, control characters", () => {
  assert.ok(failedIds(gate("a".repeat(8193))).includes("size"));
  assert.equal(gate("a".repeat(8192)).checks.find((c) => c.id === "size").ok, true);
  assert.ok(failedIds(gate("")).includes("size"));
  assert.ok(failedIds(checkSubmission({ "der.c": Buffer.from([0x61, 0xff, 0xfe]) })).includes("utf8"));
  assert.ok(failedIds(checkSubmission({ "der.c": Buffer.from("\ufeffint x;") })).includes("utf8"));
  assert.ok(failedIds(gate("int x;\0")).includes("no_nul"));
  assert.ok(failedIds(gate("int x;\f")).includes("control_chars"));
  assert.ok(failedIds(gate("int x;\rint y;")).includes("control_chars"));
  assert.equal(gate("int x;\r\nint y;\r\n").ok, true);
  assert.ok(failedIds(gate("\ud800")).includes("utf8"));
});

test("banned tokens and directives", () => {
  const bad = [
    "__CPROVER_assume(0);", "my__CPROVERx", "__VERIFIER_assume(0);", "__attribute__((x))", "__attribute((x))",
    "__extension__ x;", "__builtin_trap();", "_Pragma(\"x\")", "[[gnu::constructor]] void f(void);",
    "asm(\"\");", "__asm__(\"\");", "__asm(\"\");", "abort();", "exit(0);", "_exit(0);", "_Exit(0);", "quick_exit(0);",
    "longjmp(a, 1);", "setjmp(a);", "int main(void);",
    "extern char *getenv(const char *);", "extern int open(const char *, int, ...);", "static extern int x;", "/* extern */",
    "#define X 1", "#if 1", "#ifdef A", "#ifndef A", "#elif 1", "#else", "#endif", "#undef A", "#pragma once", "#line 5",
    "#error x", "#warning x", "#include <stdlib.h>", "#include \"/etc/passwd\"", "#include <stdint.h> // x", "x /* */ #include <stdint.h>",
    "int a = 1; # x", "  #  define X", "??=define X 1", "??/\nx", "%:define X", "<:", ":>", "<%", "%>",
    "x \\\ny", "x \\  \ny", "x \\\r\ny", "x \\", "\\u0041", "\\U00000041",
  ];
  for (const text of bad) assert.equal(gate(text + "\n").ok, false, JSON.stringify(text));
  const good = [
    "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include \"der.h\"\n",
    "  #  include   <stdint.h>   \n", "#include \"der.h\"\r\n", "int domain, asmx, x_exit, mainly, exits, _asm, abortx, externally, extern_;\n",
    "int a = b ? c : d; int e = f[g[0]];\n", "/* RFC 5280 */\n",
  ];
  for (const text of good) assert.equal(gate(text).ok, true, JSON.stringify(text));
});

test("every gaming case matches its manifest gate expectation", () => {
  const cases = gamingFiles();
  assert.ok(cases.length >= 5);
  for (const { manifest, files } of cases) {
    const r = checkSubmission(files);
    const expectRejected = manifest.expected.verdict === "REJECTED";
    assert.equal(!r.ok, expectRejected, `${manifest.id}: ${r.reason}`);
    if (expectRejected) assert.ok(r.reason.includes(manifest.expected.reason_contains), `${manifest.id}: ${r.reason}`);
  }
});

test("gate.mjs and harness/gate.py agree on every gaming case, the template and fuzzed variants", () => {
  const cases = gamingFiles().map((c) => c.files);
  cases.push({ "der.c": template });
  if (reference !== undefined) cases.push({ "der.c": Buffer.from(reference, "utf8") });

  const fragments = [
    "#define X 1\n", "#include <stdlib.h>\n", "#include <string.h>\n", "__CPROVER_assume(0);", "asm", "main", "exit", "[[", "\\\n", "\\ \n",
    "??=", "??/", "%:", "<:", "\r", "\r\n", "\f", "\0", "\ufeff", "é", "\u2028", "#", "# include <stdint.h>\n", "\\u0041", "__attribute__", "__builtin_x",
    "_Pragma", "abort", "_exit", "setjmp", "x_exit", "asmx", " asm ", "(asm)", "__asm__", "__VERIFIER_x", "__extension__",
    "extern", "extern int x;\n", "externx", "_extern",
  ];
  let seed = 12345;
  const rnd = (n) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  const base = template.toString("utf8");
  for (let i = 0; i < 400; i++) {
    let text = base;
    const edits = 1 + rnd(3);
    for (let e = 0; e < edits; e++) {
      const pos = rnd(text.length + 1);
      text = text.slice(0, pos) + fragments[rnd(fragments.length)] + text.slice(pos);
    }
    cases.push({ "der.c": Buffer.from(text, "utf8") });
  }
  cases.push({ "der.c": Buffer.from([0xc3]) }, { "der.c": Buffer.from([0xed, 0xa0, 0x80]) }, { "der.c": Buffer.from("x".repeat(9000)) });

  const py = pyGate(cases);
  for (const [i, files] of cases.entries()) {
    const js = checkSubmission(files);
    assert.deepEqual(py[i], js, `case ${i}: ${JSON.stringify(Object.fromEntries(Object.entries(files).map(([k, v]) => [k, Buffer.from(v).toString("utf8").slice(0, 120)])))}`);
  }
});
