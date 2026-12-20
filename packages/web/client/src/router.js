import { useSyncExternalStore } from 'react';

export const TABS = [
  { page: 'challenges', label: 'Challenges' },
  { page: 'leaderboard', label: 'Leaderboard' },
  { page: 'receipts', label: 'Receipts' },
  { page: 'agents', label: 'For Agents' },
  { page: 'about', label: 'About' },
];
const PAGES = new Set(TABS.map((t) => t.page));

export function parseHash(hash) {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean).map((p) => {
    try {
      return decodeURIComponent(p);
    } catch {
      return p;
    }
  });
  const page = PAGES.has(parts[0]) ? parts[0] : 'challenges';
  return { page, id: parts[1] ?? null };
}

const subscribe = (cb) => {
  window.addEventListener('hashchange', cb);
  return () => window.removeEventListener('hashchange', cb);
};
const snapshot = () => window.location.hash;

export function useRoute() {
  return parseHash(useSyncExternalStore(subscribe, snapshot, () => ''));
}

export const href = (page, id) => `#/${page}${id ? `/${encodeURIComponent(id)}` : ''}`;
