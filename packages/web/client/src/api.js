// All network access lives here. Paths are relative to the page, so the app works at
// lab.ixxa.com/proofyard/ (and in the hub iframe) without knowing its mount point:
//   api/v1/*   keys/runner-ed25519.pub   healthz
// Response shapes are the server's, see packages/web/server/README.md.
// Fixture mode serves bundled offline data of the same shapes. It is on with ?fixtures=1 (or
// localStorage proofyard_fixtures=1) and, in `vite dev` only, as a fallback when the API is down.
import {
  normalizeChallenges,
  normalizeChallenge,
  normalizeLeaderboards,
  normalizeReceiptList,
  normalizeReceipt,
  normalizeSubmission,
  normalizeHealth,
} from './normalize.js';

const listeners = new Set();
const state = { fixtures: explicitFixtures(), fallback: false };

function explicitFixtures() {
  try {
    if (new URLSearchParams(window.location.search).get('fixtures') === '1') return true;
    return window.localStorage.getItem('proofyard_fixtures') === '1';
  } catch {
    return false;
  }
}

const emit = () => listeners.forEach((l) => l());
export const fixtureStore = {
  subscribe(l) {
    listeners.add(l);
    return () => listeners.delete(l);
  },
  getSnapshot: () => state.fixtures || state.fallback,
};

export class ApiError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

let fixturesPromise;
const loadFixtures = () => (fixturesPromise ??= import('./fixtures/data.json').then((m) => m.default));

const HASH = '[0-9a-f]{64}';

function fixtureResponse(data, path) {
  const [route, query = ''] = path.split('?');
  const params = new URLSearchParams(query);
  const notFound = (what) => new ApiError(`no such ${what}`, 404, `unknown_${what}`);
  if (route === 'healthz') return data.health;
  if (route === 'keys/runner-ed25519.pub') return data.public_key_pem;
  if (route === 'api/v1/challenges') return { challenges: data.challenges };
  let m = /^api\/v1\/challenges\/([^/]+)$/.exec(route);
  if (m) {
    const c = data.challengeDetails[decodeURIComponent(m[1])];
    if (!c) throw notFound('challenge');
    return c;
  }
  if (route === 'api/v1/leaderboard') {
    const ch = params.get('challenge');
    if (ch && !data.challengeDetails[ch]) throw notFound('challenge');
    return { leaderboards: data.leaderboards.filter((b) => !ch || b.challenge_id === ch) };
  }
  if (route === 'api/v1/receipts') {
    const ch = params.get('challenge');
    const before = params.get('before') === null ? Infinity : Number(params.get('before'));
    const limit = Math.min(Math.max(Number(params.get('limit') ?? 50) || 50, 1), 100);
    const rows = data.receiptList.filter((r) => (!ch || r.challenge_id === ch) && r.seq < before).slice(0, limit);
    return { receipts: rows, next_before: rows.length === limit ? rows[rows.length - 1].seq : null };
  }
  m = new RegExp(`^api/v1/receipts/(${HASH})$`).exec(route);
  if (m) {
    const r = data.receipts[m[1]];
    if (!r) throw notFound('receipt');
    return r;
  }
  m = /^api\/v1\/submissions\/([^/]+)$/.exec(route);
  if (m) {
    const s = data.submissions[decodeURIComponent(m[1])];
    if (!s) throw notFound('submission');
    return s;
  }
  throw new ApiError(`no fixture for ${route}`, 404, 'not_found');
}

async function request(path, kind = 'json') {
  if (state.fixtures) return fixtureResponse(await loadFixtures(), path);
  try {
    const res = await fetch(new URL(path, document.baseURI), { headers: { accept: kind === 'text' ? 'text/plain' : 'application/json' } });
    if (!res.ok) {
      let detail = {};
      try {
        detail = (await res.json()).error ?? {};
      } catch {
        /* not a JSON error body */
      }
      throw new ApiError(detail.message ?? `${res.status} ${res.statusText || 'request failed'}`, res.status, detail.code);
    }
    if (kind === 'text') return await res.text();
    const type = res.headers.get('content-type') ?? '';
    if (!type.includes('json')) throw new ApiError('API returned a non-JSON response', res.status);
    return await res.json();
  } catch (e) {
    if (import.meta.env.DEV) {
      const data = await loadFixtures();
      if (!state.fallback) {
        state.fallback = true;
        emit();
      }
      return fixtureResponse(data, path);
    }
    throw e;
  }
}

const query = (params) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : '';
};

export const api = {
  challenges: async () => normalizeChallenges(await request('api/v1/challenges')),
  challenge: async (id) => normalizeChallenge(await request(`api/v1/challenges/${encodeURIComponent(id)}`)),
  leaderboards: async (challenge) => normalizeLeaderboards(await request(`api/v1/leaderboard${query({ challenge })}`)),
  receipts: async ({ challenge, limit, before } = {}) => normalizeReceiptList(await request(`api/v1/receipts${query({ challenge, limit, before })}`)),
  receipt: async (hash) => {
    const receipt = normalizeReceipt(await request(`api/v1/receipts/${encodeURIComponent(hash)}`));
    if (!receipt) throw new ApiError('malformed receipt response', 502);
    return receipt;
  },
  submission: async (id) => normalizeSubmission(await request(`api/v1/submissions/${encodeURIComponent(id)}`)),
  /**
   * The receipt endpoint returns only the signed receipt. The agent handle and the verifier log live
   * on the list entry and on the submission, so this looks them up on a best-effort basis.
   */
  receiptContext: async (receipt) => {
    try {
      const { items } = await api.receipts({ challenge: receipt.core?.challenge_id, limit: 100 });
      const entry = items.find((r) => r.receiptHash === receipt.receipt_hash);
      if (!entry) return { agent: '', submissionId: '', log: null };
      let log = null;
      if (entry.submissionId) {
        try {
          log = (await api.submission(entry.submissionId)).logTail;
        } catch {
          /* log is optional */
        }
      }
      return { agent: entry.agent, submissionId: entry.submissionId, log };
    } catch {
      return { agent: '', submissionId: '', log: null };
    }
  },
  publicKey: () => request('keys/runner-ed25519.pub', 'text'),
  health: async () => {
    try {
      return normalizeHealth(await request('healthz'));
    } catch {
      return normalizeHealth(null);
    }
  },
};
