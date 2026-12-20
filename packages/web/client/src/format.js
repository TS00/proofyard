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
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms} ms`;
}

export function formatNum(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return 'n/a';
  return n.toLocaleString('en-US');
}

export function formatMetricValue(name, value) {
  if (value == null) return 'n/a';
  const formatted = typeof value === 'number' ? formatNum(value) : String(value);
  return name ? `${formatted} ${name}` : formatted;
}

/** Absolute URL of an app-relative path, resolved against the page base (works under /proofyard/). */
export function absoluteUrl(path, base = typeof document === 'undefined' ? 'https://lab.ixxa.com/proofyard/' : document.baseURI) {
  return new URL(path, base).href;
}

/** Offline CLI verify command for a receipt hash against the active server base URL. */
export function offlineVerifyCommand(receiptHash, base = absoluteUrl('./').replace(/\/$/, '')) {
  const safeHash = String(receiptHash || '<receipt_hash>');
  return [
    `curl -sS "${base}/api/v1/receipts/${safeHash}" > receipt.json`,
    `curl -sS "${base}/keys/runner-ed25519.pub" -o runner.pub`,
    `npx --yes @proofyard/receipts verify receipt.json --pubkey runner.pub`,
  ].join(' && \\\n  ');
}
