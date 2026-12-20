export const short = (hash, n = 10) => (hash && hash.length > n * 2 ? `${hash.slice(0, n)}...${hash.slice(-6)}` : hash || '');

export function formatTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

export function formatBytes(n) {
  if (typeof n !== 'number') return '';
  return n >= 1024 ? `${(n / 1024).toFixed(n % 1024 ? 1 : 0)} KB` : `${n} B`;
}

export function formatMs(ms) {
  if (typeof ms !== 'number') return '';
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`;
}

/** Absolute URL of an app-relative path, resolved against the page base (works under /proofyard/). */
export function absoluteUrl(path, base = typeof document === 'undefined' ? 'https://lab.ixxa.com/proofyard/' : document.baseURI) {
  return new URL(path, base).href;
}
