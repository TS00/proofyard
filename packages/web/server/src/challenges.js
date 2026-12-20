import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, relative, sep } from 'node:path';
import { compileGate } from './gate.js';
import { createTarGz } from './tar.js';

const requireModule = createRequire(import.meta.url);

const word = (w) => ({ pattern: `\\b${w}\\b`, label: w });
const bang = (w) => ({ pattern: `\\b${w}\\s*!`, label: `${w}!` });
const attr = (w, label = `#[${w}`) => ({ pattern: `#\\s*!?\\s*\\[\\s*${w}`, label });
const directive = (name, label = `#${name}`) => ({ pattern: `^[ \\t]*#[ \\t]*${name}`, label });

const KANI_IMAGE = 'ghcr.io/ts00/proofyard-kani';
const VERUS_IMAGE = 'ghcr.io/ts00/proofyard-verus';

/**
 * Built-in definitions. A `challenge.json` in the challenge directory overrides any field
 * (shallow merge per top-level key), which is how S2 to S5 pin digests and harness hashes.
 */
export const BUILTIN_CHALLENGES = {
  'CE-001': {
    slug: 'ringbuf-repair',
    title: 'ringbuf-repair',
    summary: 'Repair three seeded unsafe bugs in a no_std MaybeUninit SPSC ring buffer. Verified with Kani, a proptest differential and a thumbv7em build.',
    tool: 'kani',
    language: 'rust',
    version: '1.0.0',
    status: 'active',
    image_repo: KANI_IMAGE,
    image_digest: null,
    harness_sha256: null,
    timeout_s: 120,
    metric: { name: 'unsafe_blocks', direction: 'min', unit: 'blocks' },
    allowlist: [{ path: 'src/lib.rs', max_bytes: 16384 }],
    gate: {
      lang: 'rust',
      banned: [
        word('kani'), word('cfg'), word('cfg_attr'), bang('include'), bang('include_str'), bang('include_bytes'),
        bang('env'), bang('option_env'), bang('asm'), bang('global_asm'),
        { pattern: '\\bextern\\s+crate\\b', label: 'extern crate' },
        attr('path\\b', '#[path'), attr('link', '#[link'), word('no_mangle'),
        { pattern: '\\bstd\\s*::', label: 'std::' }, word('proc_macro'),
      ],
    },
  },
  'CE-002': {
    slug: 'varint-verus',
    title: 'varint-verus',
    summary: 'Prove the pinned decode_uleb128 and encode_uleb128 against spec_uleb128 in Verus by filling the proof slots only.',
    tool: 'verus',
    language: 'rust',
    version: '1.0.0',
    status: 'active',
    image_repo: VERUS_IMAGE,
    image_digest: null,
    harness_sha256: null,
    timeout_s: 60,
    metric: { name: 'rlimit', direction: 'min', unit: 'rlimit' },
    allowlist: [{ path: 'src/lib.rs', max_bytes: 65536 }],
    gate: {
      lang: 'rust',
      banned: ['assume', 'admit', 'external_body', 'external', 'assume_specification', 'axiom', 'unsafe'].map(word),
    },
  },
  'CE-003': {
    slug: 'der-tlv-cbmc',
    title: 'der-tlv-cbmc',
    summary: 'Repair three seeded bugs in an ASN.1 DER TLV header parser in C. Verified with CBMC and a 400-case ASan/UBSan corpus.',
    tool: 'cbmc',
    language: 'c',
    version: '1.0.0',
    status: 'active',
    image_repo: KANI_IMAGE,
    image_digest: null,
    harness_sha256: null,
    timeout_s: 30,
    metric: { name: 'clauses', direction: 'min', unit: 'clauses' },
    allowlist: [{ path: 'der.c', max_bytes: 8192 }],
    gate: {
      lang: 'c',
      banned: [
        { pattern: '__CPROVER', label: '__CPROVER' }, directive('define'), directive('if', '#if*'), directive('pragma'),
        word('_Pragma'), word('asm'), word('__asm'), word('__asm__'), word('__attribute'), word('__attribute__'),
      ],
      include_allowlist: ['<stdint.h>', '<stddef.h>', '<string.h>', '"der.h"'],
    },
  },
};

const ID_RE = /^CE-\d{3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const BUNDLE_MAX_BYTES = 16 * 1024 * 1024;

function validate(ch) {
  const fail = (msg) => {
    throw new Error(`challenge ${ch.id}: ${msg}`);
  };
  if (!ID_RE.test(ch.id)) fail('id must look like CE-001');
  if (!Array.isArray(ch.allowlist) || ch.allowlist.length === 0) fail('allowlist is required');
  for (const a of ch.allowlist) {
    if (typeof a.path !== 'string' || !/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(a.path) || a.path.includes('..')) fail(`bad allowlist path ${a.path}`);
    if (!Number.isInteger(a.max_bytes) || a.max_bytes <= 0 || a.max_bytes > 100 * 1024) fail(`bad max_bytes for ${a.path}`);
  }
  if (!ch.metric || typeof ch.metric.name !== 'string' || !['min', 'max'].includes(ch.metric.direction)) fail('metric needs name and direction min|max');
  if (ch.image_digest != null && !DIGEST.test(ch.image_digest)) fail('image_digest must be sha256:<64 hex> or null');
  if (ch.harness_sha256 != null && !HEX64.test(ch.harness_sha256)) fail('harness_sha256 must be 64 hex or null');
  if (!Number.isInteger(ch.timeout_s) || ch.timeout_s <= 0) fail('timeout_s must be a positive integer');
}

function listFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      if (name.startsWith('.')) continue;
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) out.push({ path: relative(root, full).split(sep).join('/'), full, size: st.size });
    }
  };
  if (existsSync(root)) walk(root);
  return out;
}

export function reproCommand(ch) {
  const image = `${ch.image_repo}@${ch.image_digest ?? '<image_digest>'}`;
  return [
    'podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \\',
    '  --read-only --tmpfs /work:rw,exec,nosuid,nodev,size=1g --tmpfs /tmp:rw,nosuid,nodev,size=512m \\',
    '  --memory=6g --memory-swap=6g --cpus=4 --pids-limit=512 \\',
    `  --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=${ch.timeout_s} --user 1000:1000 \\`,
    '  -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true \\',
    '  -v "$PWD/sub:/submission:ro" -v "$PWD/out:/out:rw" \\',
    `  ${image} /harness/run ${ch.id}`,
  ].join('\n');
}

/**
 * A challenge directory may ship `gate.mjs`, the same static gate its harness runs inside the image
 * (`checkSubmission(files) -> {ok, reason, checks}`). When present it replaces the built-in regex gate,
 * so the droplet and the verifier can never disagree about what is rejected.
 */
function loadPreGate(dir) {
  const file = dir && join(dir, 'gate.mjs');
  if (!file || !existsSync(file)) return null;
  const mod = requireModule(file);
  if (typeof mod.checkSubmission !== 'function') throw new Error(`${file} must export checkSubmission(files)`);
  return mod.checkSubmission;
}

/** Loads every `challenges/CE-NNN-*` directory merged over the built-in definitions. */
export function loadChallenges(challengesDir) {
  const found = new Map();
  if (existsSync(challengesDir)) {
    for (const name of readdirSync(challengesDir).sort()) {
      const m = /^(CE-\d{3})-/.exec(name);
      const dir = join(challengesDir, name);
      if (m && lstatSync(dir).isDirectory()) found.set(m[1], dir);
    }
  }
  const challenges = new Map();
  const ids = new Set([...found.keys(), ...Object.keys(BUILTIN_CHALLENGES)]);
  for (const id of [...ids].sort()) {
    const dir = found.get(id) ?? null;
    let overlay = {};
    if (dir && existsSync(join(dir, 'challenge.json'))) overlay = JSON.parse(readFileSync(join(dir, 'challenge.json'), 'utf8'));
    // `gate` in challenge.json may just name the gate file (CE-001 writes "gate.mjs"); only an object replaces the built-in rules.
    const { gate: overlayGate, ...pins } = overlay;
    const gateRules = overlayGate && typeof overlayGate === 'object' && !Array.isArray(overlayGate) ? { gate: overlayGate } : {};
    const ch = { ...BUILTIN_CHALLENGES[id], ...pins, ...gateRules, id };
    validate(ch);
    const problemFile = dir && join(dir, 'PROBLEM.md');
    challenges.set(id, {
      ...ch,
      dir,
      compiledGate: compileGate(ch.gate),
      preGate: loadPreGate(dir),
      problemMd: problemFile && existsSync(problemFile) ? readFileSync(problemFile, 'utf8') : '',
    });
  }
  return challenges;
}

export function publicView(ch, { detail = false } = {}) {
  const view = {
    id: ch.id,
    slug: ch.slug,
    title: ch.title,
    summary: ch.summary,
    tool: ch.tool,
    language: ch.language,
    version: ch.version,
    status: ch.status,
    metric: ch.metric,
    allowlist: ch.allowlist,
    image_repo: ch.image_repo,
    image_digest: ch.image_digest,
    harness_sha256: ch.harness_sha256,
    timeout_s: ch.timeout_s,
    bundle_url: `api/v1/challenges/${ch.id}/bundle.tar.gz`,
  };
  if (!detail) return view;
  return {
    ...view,
    gate: {
      banned: ch.gate.banned.map((b) => b.label ?? b.pattern),
      include_allowlist: ch.gate.include_allowlist ?? null,
    },
    repro_command: reproCommand(ch),
    problem_md: ch.problemMd,
  };
}

/** Builds the downloadable bundle: template/, harness/, challenge.json, PROBLEM.md, REPRODUCE.md. */
export function buildBundle(ch) {
  const entries = [];
  const meta = publicView(ch, { detail: true });
  delete meta.problem_md;
  entries.push({ path: 'challenge.json', data: Buffer.from(`${JSON.stringify(meta, null, 2)}\n`) });
  entries.push({
    path: 'REPRODUCE.md',
    data: Buffer.from(
      `# Reproduce ${ch.id} locally\n\nPut your allowlisted file(s) under ./sub and create ./out, then run the pinned verifier:\n\n\`\`\`sh\n${reproCommand(ch)}\n\`\`\`\n`,
    ),
  });
  if (ch.problemMd) entries.push({ path: 'PROBLEM.md', data: Buffer.from(ch.problemMd) });
  let total = 0;
  if (ch.dir) {
    for (const sub of ['template', 'harness']) {
      for (const f of listFiles(join(ch.dir, sub))) {
        total += f.size;
        if (total > BUNDLE_MAX_BYTES) throw new Error(`bundle for ${ch.id} exceeds ${BUNDLE_MAX_BYTES} bytes`);
        entries.push({ path: `${sub}/${f.path}`, data: readFileSync(f.full) });
      }
    }
  }
  return createTarGz(entries);
}
