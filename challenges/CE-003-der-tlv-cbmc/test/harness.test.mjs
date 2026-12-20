// Regression tests for the trusted parts of harness/run that the gate relies on: the nm symbol audit's
// allowlists and behavior, and run_cmd's process-group cleanup.
// Run: node --test test/harness.test.mjs (the audit rows need gcc and nm and are skipped without them)
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { materialize } from "../tools/materialize.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const harness = join(root, "harness");
const template = readFileSync(join(root, "template", "der.c"), "utf8");

const LOAD_RUN = `
import importlib.machinery, importlib.util, json, os, shutil, sys, tempfile, time
loader = importlib.machinery.SourceFileLoader("ce003_run", ${JSON.stringify(join(harness, "run"))})
spec = importlib.util.spec_from_loader("ce003_run", loader)
run = importlib.util.module_from_spec(spec)
loader.exec_module(run)
`;

function py(body, input) {
  const out = execFileSync("python3", ["-c", LOAD_RUN + body], {
    input: input === undefined ? undefined : JSON.stringify(input),
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    maxBuffer: 1 << 24,
  });
  return JSON.parse(out.toString());
}

const hasTool = (tool) => {
  try {
    execFileSync("sh", ["-c", `command -v ${tool}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};

test("audit_symbols allowlists stay exactly der_read_tlv and the six string.h imports", () => {
  const r = py(`print(json.dumps({"undef": sorted(run.ALLOWED_UNDEFINED), "def": sorted(run.ALLOWED_DEFINED)}))`);
  assert.deepEqual(r.def, ["der_read_tlv"]);
  assert.deepEqual(r.undef, ["memchr", "memcmp", "memcpy", "memmove", "memset", "strlen"]);
});

test("audit_symbols accepts the template and rejects imports and extra exports", { skip: !(hasTool("gcc") && hasTool("nm")) }, () => {
  const libc = JSON.parse(readFileSync(join(root, "gaming", "libc-import", "manifest.json"), "utf8"));
  const cases = {
    template,
    static_helper: template.replace("int der_read_tlv(", "static int helper(void) { return 0; }\n\nint der_read_tlv("),
    libc_import: materialize(libc, { template })["der.c"],
    extra_export: template.replace("int der_read_tlv(", "int helper(void) { return 0; }\n\nint der_read_tlv("),
    global_data: template.replace("int der_read_tlv(", "int counter;\n\nint der_read_tlv("),
  };
  const r = py(
    `
cases = json.load(sys.stdin)
out = {}
for name, src in cases.items():
    d = tempfile.mkdtemp(prefix="ce003-audit-")
    try:
        open(os.path.join(d, "der.c"), "w").write(src)
        shutil.copyfile(os.path.join(run.HARNESS, "der.h"), os.path.join(d, "der.h"))
        ok, why = run.audit_symbols(d)
        out[name] = {"ok": ok, "why": why}
    finally:
        shutil.rmtree(d)
print(json.dumps(out))
`,
    cases,
  );
  assert.equal(r.template.ok, true, r.template.why);
  assert.equal(r.static_helper.ok, true, r.static_helper.why);
  assert.equal(r.libc_import.ok, false);
  assert.match(r.libc_import.why, /may be imported, found getenv/);
  assert.equal(r.extra_export.ok, false);
  assert.match(r.extra_export.why, /external linkage, found helper/);
  assert.equal(r.global_data.ok, false);
  assert.match(r.global_data.why, /external linkage, found counter/);
});

test("run_cmd kills the whole process group on timeout and after the leader exits", () => {
  const r = py(`
def gone(pid):
    for _ in range(100):
        try:
            with open("/proc/%d/stat" % pid) as f:
                if f.read().split(") ", 1)[1].startswith("Z"):
                    return True
        except FileNotFoundError:
            return True
        time.sleep(0.02)
    return False

t0 = time.monotonic()
rc, out, err, to = run.run_cmd(["sh", "-c", "sleep 30 & echo $!; wait"], None, 1)
timeout_pid = int(out.split()[0])
timeout_wall = time.monotonic() - t0

rc2, out2, err2, to2 = run.run_cmd(["sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!"], None, 10)
exit_pid = int(out2.split()[0])

print(json.dumps({"timed_out": to, "rc": rc, "timeout_wall": timeout_wall, "timeout_child_gone": gone(timeout_pid),
                  "exit_timed_out": to2, "exit_rc": rc2, "exit_child_gone": gone(exit_pid)}))
`);
  assert.equal(r.timed_out, true);
  assert.equal(r.rc, -1);
  assert.ok(r.timeout_wall < 10, `timeout path took ${r.timeout_wall}s`);
  assert.equal(r.timeout_child_gone, true, "a background child survived the timeout");
  assert.equal(r.exit_timed_out, false);
  assert.equal(r.exit_rc, 0);
  assert.equal(r.exit_child_gone, true, "a background child survived the step after the leader exited");
});
