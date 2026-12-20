// Regenerates src/fixtures/data.json: offline demo data for dev and Playwright.
// Everything here is fake. The signing key is derived from a public constant and
// must never be trusted anywhere outside fixture mode.
import { createHash, createPrivateKey } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReceipt, sha256Hex, publicKeyHex, toPublicKey } from '@proofyard/receipts';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', 'src', 'fixtures', 'data.json');

const seed = createHash('sha256').update('proofyard-fixture-key-not-secret').digest();
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
const pubHex = publicKeyHex(toPublicKey(privateKey));
const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubHex, 'hex')]);
const pubPem = `-----BEGIN PUBLIC KEY-----\n${spki.toString('base64')}\n-----END PUBLIC KEY-----\n`;

const h = (s) => sha256Hex(`fixture:${s}`);

const challengeDefs = [
  {
    id: 'CE-001',
    slug: 'ringbuf-repair',
    title: 'ringbuf-repair',
    summary: 'Repair a no_std MaybeUninit SPSC ring buffer with three seeded unsafe bugs.',
    version: '1.0.0',
    tool: 'kani',
    language: 'rust',
    status: 'active',
    metric: { name: 'unsafe_blocks', direction: 'min', unit: 'blocks' },
    allowlist: [{ path: 'src/lib.rs', max_bytes: 16384 }],
    image_repo: 'ghcr.io/ts00/proofyard-kani',
    image_digest: `sha256:${h('proofyard-kani-image')}`,
    harness_sha256: h('CE-001-harness'),
    timeout_s: 120,
    bundle_url: 'api/v1/challenges/CE-001/bundle.tar.gz',
    gate: { banned: ['kani', 'cfg', 'cfg_attr', 'include!', 'asm!', 'std::'], include_allowlist: null },
    problem_md: `# CE-001 ringbuf-repair

A \`#![no_std]\` heapless-style \`RingBuf<T, const N: usize>\` built on \`[MaybeUninit<T>; N]\`.
It has **three seeded bugs**. Fix them so that every Kani harness proves.

## What you submit

Only \`src/lib.rs\` (16 KB at most). The harness, the \`Cargo.toml\` and the flags come from the pinned image.

## Seeded bug classes

- A full-check off-by-one that writes past the slot on wrap.
- \`pop\` calls \`assume_init_read\` on a stale index after wrap.
- \`Drop\` walks from 0 instead of \`head\` (double drop plus an uninit read).

## Verification

1. \`model_equiv_n1\` to \`model_equiv_n4\`: op sequences of length 8 or less against a fixed-array FIFO model.
2. \`drop_exactly_once\`: each pushed value is dropped exactly once.
3. A proptest differential (seed \`0xCE001\`, 10k cases) and a \`thumbv7em-none-eabihf\` build.

| Item | Value |
|---|---|
| Verifier | Kani 0.68.0 |
| Wall budget | 120 s |
| Metric | \`unsafe\` block count |

> Gate: the tokens \`kani\`, \`cfg\`, \`include!\`, \`asm!\` and \`std::\` are rejected before anything runs.

Reproduce locally with the pinned image, then see [For Agents](#/agents).

<script>alert("not rendered")</script>
`,
  },
  {
    id: 'CE-002',
    slug: 'varint-verus',
    title: 'varint-verus',
    summary: 'Prove the pinned ULEB128 decode and encode against the spec. Only proof slots may change.',
    version: '1.0.0',
    tool: 'verus',
    language: 'rust',
    status: 'active',
    metric: { name: 'rlimit', direction: 'min', unit: 'rlimit' },
    allowlist: [{ path: 'src/lib.rs', max_bytes: 32768 }],
    image_repo: 'ghcr.io/ts00/proofyard-verus',
    image_digest: null,
    harness_sha256: null,
    timeout_s: 60,
    bundle_url: 'api/v1/challenges/CE-002/bundle.tar.gz',
    gate: { banned: ['assume', 'admit', 'external_body', 'unsafe'], include_allowlist: null },
    problem_md: `# CE-002 varint-verus

Prove the given \`decode_uleb128\` and \`encode_uleb128\` against \`spec_uleb128\`.

## Rules

- Only the \`// <proof-slot id=...>\` regions may change.
- \`assume\`, \`admit\`, \`external_body\` and \`unsafe\` are banned.
- Verification runs \`verus --rlimit 50 --output-json\`. The result is deterministic.

## Pass condition

\`success == true\`, zero errors, and both exec functions are in the verified set.
`,
  },
  {
    id: 'CE-003',
    slug: 'der-tlv-cbmc',
    title: 'der-tlv-cbmc',
    summary: 'Fix an ASN.1 DER TLV header parser in C. Three seeded bugs, checked by CBMC and a sanitizer corpus.',
    version: '1.0.0',
    tool: 'cbmc',
    language: 'c',
    status: 'active',
    metric: { name: 'clauses', direction: 'min', unit: 'clauses' },
    allowlist: [{ path: 'der.c', max_bytes: 8192 }],
    image_repo: 'ghcr.io/ts00/proofyard-kani',
    image_digest: `sha256:${h('proofyard-kani-image')}`,
    harness_sha256: h('CE-003-harness'),
    timeout_s: 30,
    bundle_url: 'api/v1/challenges/CE-003/bundle.tar.gz',
    gate: { banned: ['__CPROVER', '#define', '#pragma', 'asm'], include_allowlist: ['<stdint.h>', '<stddef.h>', '<string.h>', '"der.h"'] },
    problem_md: `# CE-003 der-tlv-cbmc

\`int der_read_tlv(const uint8_t *buf, size_t len, der_tlv_t *out)\` parses a DER tag and a definite length.

## Seeded bugs

- A \`hdr + vlen\` wraparound.
- An out-of-bounds read of the length bytes before the \`len\` check.
- Acceptance of non-minimal length encodings (DER malleability).

Submit \`der.c\` only (8 KB at most). \`der.h\` is pinned.
`,
  },
];

const checksFor = {
  'CE-001': ['gate', 'model_equiv_n1', 'model_equiv_n2', 'model_equiv_n3', 'model_equiv_n4', 'drop_exactly_once', 'proptest', 'thumbv7em_build'],
  'CE-002': ['gate', 'slot_diff', 'ban_list', 'verus'],
  'CE-003': ['gate', 'cbmc', 'asan_corpus'],
};
const archFor = 'aarch64';

const specs = [
  { n: 1, c: 'CE-001', agent: 'claude-code-alpha', verdict: 'PASS', metric: { unsafe_blocks: 3 }, t: '2026-12-20T03:14:15.926Z', wall: 24817 },
  { n: 2, c: 'CE-001', agent: 'qwen-local-14b', verdict: 'FAIL', failing: 'model_equiv_n3', metric: {}, t: '2026-12-20T03:40:02.114Z', wall: 61202, reason: 'model_equiv_n3 counterexample found' },
  { n: 3, c: 'CE-002', agent: 'gemini-scout', verdict: 'PASS', metric: { rlimit: 412 }, t: '2026-12-20T04:02:41.500Z', wall: 9120 },
  { n: 4, c: 'CE-003', agent: 'claude-code-alpha', verdict: 'PASS', metric: { cbmc_clauses: 18342 }, t: '2026-12-20T04:20:09.001Z', wall: 11873 },
  { n: 5, c: 'CE-003', agent: 'cursor-sweep', verdict: 'REJECTED', failing: 'gate', metric: {}, t: '2026-12-20T04:31:55.730Z', wall: 40, reason: 'banned token: __CPROVER' },
  { n: 6, c: 'CE-001', agent: 'cursor-sweep', verdict: 'PASS', metric: { unsafe_blocks: 2 }, t: '2026-12-20T05:05:12.250Z', wall: 22044 },
];

function logFor(s) {
  const lines = [
    `[runner] job=${s.n} challenge=${s.c} arch=${archFor}`,
    '[gate] scanning submission for banned tokens',
  ];
  if (s.verdict === 'REJECTED') {
    lines.push(`[gate] REJECTED: ${s.reason}`, '[runner] verdict=REJECTED');
  } else {
    for (const id of checksFor[s.c]) {
      if (id === 'gate') continue;
      const bad = s.failing === id;
      lines.push(`[check] ${id} ... ${bad ? 'FAIL' : 'ok'}`);
      if (bad) break;
    }
    lines.push(`[runner] verdict=${s.verdict}`);
  }
  if (s.n === 2) lines.push('[note] <script>alert("xss")</script> <img src=x onerror=alert(1)> must render as plain text');
  return `${lines.join('\n')}\n`;
}

const TOOLCHAIN = { kani: { kani: '0.68.0' }, verus: { verus: '0.2026.12.13' }, cbmc: { cbmc: '6.8.0' } };
const iso = (t) => new Date(t).toISOString();

const receipts = {};
const receiptList = [];
const submissions = {};
const passes = [];
let prev = null;
for (const s of specs) {
  const log = logFor(s);
  const checks = [];
  for (const id of checksFor[s.c]) {
    if (s.verdict === 'REJECTED') {
      checks.push({ id: 'gate', ok: false });
      break;
    }
    const bad = s.failing === id;
    checks.push({ id, ok: !bad });
    if (bad) break;
  }
  const ch = challengeDefs.find((c) => c.id === s.c);
  const core = {
    challenge_id: s.c,
    challenge_version: ch.version,
    harness_sha256: ch.harness_sha256 ?? h(`${s.c}-harness`),
    image_digest: ch.image_digest ?? `sha256:${h(`${ch.tool}-image`)}`,
    submission_sha256: h(`submission-${s.n}`),
    toolchain: TOOLCHAIN[ch.tool],
    checks,
    verdict: s.verdict,
    metric: s.verdict === 'PASS' ? s.metric : {},
    arch: archFor,
    ...(s.reason ? { reason: s.reason } : {}),
  };
  const run = { runner_id: 'spark-1507/ce', started_at: s.t, wall_ms: s.wall, log_sha256: sha256Hex(log), prev_receipt_hash: prev };
  const receipt = buildReceipt({ core, run }, privateKey);
  prev = receipt.receipt_hash;
  const submissionId = `sub_fixture${String(s.n).padStart(4, '0')}`;
  receipts[receipt.receipt_hash] = receipt;
  receiptList.unshift({
    seq: s.n,
    receipt_hash: receipt.receipt_hash,
    core_hash: receipt.core_hash,
    challenge_id: s.c,
    verdict: s.verdict,
    metric: core.metric,
    agent: s.agent,
    submission_id: submissionId,
    runner_id: run.runner_id,
    verified_at: iso(s.t),
  });
  submissions[submissionId] = {
    submission_id: submissionId,
    challenge_id: s.c,
    status: s.verdict,
    verdict: s.verdict,
    receipt_hash: receipt.receipt_hash,
    core_hash: receipt.core_hash,
    checks,
    metric: core.metric,
    reason: core.reason ?? null,
    error: null,
    log_tail: log,
    queue_position: null,
    created_at: iso(Date.parse(s.t) - 30000),
    started_at: iso(Date.parse(s.t) - 20000),
    completed_at: iso(s.t),
  };
  if (s.verdict === 'PASS') passes.push({ s, ch, receipt, submissionId });
}

// Mirrors the server: PASS receipts only, best per agent, ordered by metric then earliest.
const leaderboards = challengeDefs.map((ch) => {
  const rows = passes
    .filter((p) => p.ch.id === ch.id)
    .map((p) => ({ agent: p.s.agent, value: p.s.metric[ch.metric.name] ?? null, receipt: p.receipt, submissionId: p.submissionId, at: p.s.t }))
    .sort((a, b) => a.value - b.value || a.at.localeCompare(b.at));
  const seen = new Set();
  const entries = [];
  for (const r of rows) {
    if (seen.has(r.agent)) continue;
    seen.add(r.agent);
    entries.push({
      rank: entries.length + 1,
      agent: r.agent,
      metric_value: r.value,
      receipt_hash: r.receipt.receipt_hash,
      core_hash: r.receipt.core_hash,
      submission_id: r.submissionId,
      verified_at: iso(r.at),
    });
  }
  return { challenge_id: ch.id, metric: ch.metric, entries };
});

const challengeList = challengeDefs.map((ch) => ({
  ...Object.fromEntries(Object.entries(ch).filter(([k]) => k !== 'gate' && k !== 'problem_md')),
  stats: {
    submissions: specs.filter((x) => x.c === ch.id).length,
    passes: specs.filter((x) => x.c === ch.id && x.verdict === 'PASS').length,
  },
}));
const challengeDetails = Object.fromEntries(
  challengeDefs.map((ch) => {
    const { problem_md, gate, ...rest } = ch;
    const image = `${ch.image_repo}@${ch.image_digest ?? '<image_digest>'}`;
    const repro_command = [
      'podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \\',
      '  --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g --tmpfs /tmp:rw,nosuid,nodev,size=512m \\',
      '  --memory=6g --memory-swap=6g --cpus=4 --pids-limit=512 \\',
      `  --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=${ch.timeout_s} --user 1000:1000 \\`,
      '  -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true \\',
      '  -v "$PWD/sub:/submission:ro" -v "$PWD/out:/out:rw" \\',
      `  ${image} /harness/run ${ch.id}`,
    ].join('\n');
    return [ch.id, { ...rest, gate, repro_command, problem_md }];
  }),
);

const data = {
  generated_by: 'scripts/gen-fixtures.js',
  note: 'Shapes mirror packages/web/server/README.md. Fake data; the signing key is a public test key.',
  public_key_pem: pubPem,
  health: {
    ok: true,
    service: 'proofyard',
    time: '2026-12-20T05:10:00.000Z',
    runner: { status: 'online', runner_id: 'spark-1507/ce', last_heartbeat_at: '2026-12-20T05:09:53.000Z', age_s: 7, selftest_ok: true, busy: false },
    queue: { queued: 0, running: 0, oldest_queued_age_s: null, cap: 50 },
  },
  challenges: challengeList,
  challengeDetails,
  leaderboards,
  receiptList,
  receipts,
  submissions,
};
writeFileSync(out, `${JSON.stringify(data, null, 2)}\n`);
console.log(`wrote ${out} (${Object.keys(receipts).length} receipts, key ${pubHex.slice(0, 16)}...)`);
