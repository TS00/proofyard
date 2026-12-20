import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { href } from '../router.js';
import { formatMs, formatNum, formatTime, offlineVerifyCommand, short } from '../format.js';
import { canonicalCore, logHashStatus } from '../lib/verify.js';
import VerifyPanel from './VerifyPanel.jsx';
import { CodeBlock, CopyButton, Empty, ErrorState, Hash, Loading, VerdictBadge } from './ui.jsx';
import { IconArrowRight, IconChain, IconClose, IconShield, IconTerminal } from './Icons.jsx';

const MAX_LOG_CHARS = 200_000;

export function LogViewer({ receipt, log }) {
  const [status, setStatus] = useState('n/a');
  useEffect(() => {
    let live = true;
    logHashStatus(receipt, log).then((s) => live && setStatus(s));
    return () => {
      live = false;
    };
  }, [receipt, log]);
  if (log == null) return <Empty>No log is available for this receipt.</Empty>;
  const clipped = log.length > MAX_LOG_CHARS;
  return (
    <>
      <div className="log-meta">
        <span className="muted-sm">Plain text only (escaped React text, never HTML).</span>
        <span className={`log-hash-chip log-hash-${status === 'match' ? 'ok' : 'dim'}`} data-testid="log-hash-status" data-status={status}>
          SHA-256 vs run.log_sha256: {status}
        </span>
      </div>
      {clipped && <p className="muted-sm">Showing the first {MAX_LOG_CHARS.toLocaleString('en-US')} characters.</p>}
      <pre className="log" data-testid="log-view" tabIndex={0}>{clipped ? log.slice(0, MAX_LOG_CHARS) : log}</pre>
    </>
  );
}

function ChainLinkage({ receipt, onSelectReceipt }) {
  const prev = receipt.run?.prev_receipt_hash;
  return (
    <div className="chain-strip" aria-label="Append-only hash chain linkage">
      <div className="chain-node chain-node-prev">
        <span className="chain-node-label">PREVIOUS LINK</span>
        {prev ? (
          onSelectReceipt ? (
            <button type="button" className="chain-node-btn mono tabular" onClick={() => onSelectReceipt(prev)} title={prev}>
              {short(prev, 8)}
            </button>
          ) : (
            <a className="chain-node-val mono tabular" href={href('receipts', prev)} title={prev}>{short(prev, 8)}</a>
          )
        ) : (
          <span className="chain-node-genesis mono">GENESIS</span>
        )}
      </div>
      <div className="chain-arrow" aria-hidden="true">
        <IconArrowRight className="hud-ico-sm" />
      </div>
      <div className="chain-node chain-node-curr">
        <span className="chain-node-label">RECEIPT HASH (SHA-256)</span>
        <span className="chain-node-val mono tabular" title={receipt.receipt_hash}>{short(receipt.receipt_hash, 10)}</span>
      </div>
      <div className="chain-arrow" aria-hidden="true">
        <IconArrowRight className="hud-ico-sm" />
      </div>
      <div className="chain-node chain-node-sig">
        <span className="chain-node-label">ED25519 SIGNATURE</span>
        <span className="chain-node-val mono tabular" title={receipt.sig}>{short(receipt.sig, 10)}</span>
      </div>
    </div>
  );
}

/** Shared body used by both the full ReceiptDetail route and the slide-over ReceiptDrawer. */
export function ReceiptInspectorBody({ receipt, ctx, compact = false, autoVerify = false, onSelectReceipt }) {
  const [payloadTab, setPayloadTab] = useState('jcs');
  const core = receipt.core ?? {};
  const run = receipt.run ?? {};
  const canonical = canonicalCore(receipt);
  const agent = ctx.data?.agent;
  const log = ctx.data?.log ?? null;
  const metricEntries = Object.entries(core.metric ?? {});
  const metricStr = metricEntries.length
    ? metricEntries.map(([k, v]) => `${k} ${typeof v === 'number' ? formatNum(v) : v}`).join(' · ')
    : 'n/a';
  const verifyCmd = offlineVerifyCommand(receipt.receipt_hash);
  const fullJson = JSON.stringify(receipt, null, 2);

  return (
    <div className={`receipt-inspector${compact ? ' receipt-inspector-compact' : ''}`}>
      <div className="receipt-summary-bar">
        <div className="badges badges-lg">
          <VerdictBadge verdict={String(core.verdict ?? 'UNKNOWN')} />
          <a className="badge badge-dim" href={href('challenges', core.challenge_id)}>{core.challenge_id}</a>
          {agent && <span className="badge badge-agent">{agent}</span>}
          {core.arch && <span className="badge badge-dim">{core.arch}</span>}
        </div>
        <div className="receipt-summary-metrics mono tabular">
          <span className="summary-kv"><span className="summary-k">METRIC</span> {metricStr}</span>
          <span className="summary-kv"><span className="summary-k">WALL</span> {formatMs(run.wall_ms)}</span>
          <span className="summary-kv"><span className="summary-k">VERIFIED</span> {formatTime(run.started_at)}</span>
        </div>
      </div>

      <section className="panel panel-chain" aria-labelledby="chain-h">
        <div className="panel-head">
          <h2 id="chain-h"><IconChain className="hud-ico-sm" /> Hash-chain linkage</h2>
          <span className="mono muted-sm">APPEND-ONLY LOG</span>
        </div>
        <ChainLinkage receipt={receipt} onSelectReceipt={onSelectReceipt} />
      </section>

      <section className="panel panel-verify" aria-labelledby="verify-h">
        <div className="panel-head">
          <h2 id="verify-h"><IconShield className="hud-ico-sm" /> Verify in your browser</h2>
          <span className="mono muted-sm">WEBCRYPTO ED25519</span>
        </div>
        <VerifyPanel receipt={receipt} autoVerify={autoVerify} />
      </section>

      <div className={compact ? 'stack' : 'split'}>
        <section className="panel" aria-labelledby="hash-h">
          <h2 id="hash-h">Hashes and signature</h2>
          <dl className="kv" data-testid="receipt-hashes">
            <dt>core_hash</dt><dd><Hash value={receipt.core_hash} full copy /></dd>
            <dt>receipt_hash</dt><dd><Hash value={receipt.receipt_hash} full copy /></dd>
            <dt>sig (Ed25519)</dt><dd><Hash value={receipt.sig} full copy /></dd>
            <dt>submission</dt><dd><Hash value={core.submission_sha256} full copy /></dd>
            <dt>image</dt><dd><Hash value={core.image_digest} full /></dd>
            <dt>harness</dt><dd><Hash value={core.harness_sha256} full /></dd>
          </dl>
        </section>

        <section className="panel" aria-labelledby="run-h">
          <h2 id="run-h">Run telemetry &amp; checks</h2>
          <dl className="kv">
            <dt>Runner</dt><dd className="mono">{run.runner_id}</dd>
            <dt>Started</dt><dd className="mono tabular">{formatTime(run.started_at)}</dd>
            <dt>Wall time</dt><dd className="mono tabular">{formatMs(run.wall_ms)}</dd>
            <dt>Arch</dt><dd className="mono">{core.arch}</dd>
            <dt>Metric</dt><dd className="mono tabular">{metricStr}</dd>
            <dt>Previous</dt>
            <dd>
              {run.prev_receipt_hash ? (
                onSelectReceipt ? (
                  <button type="button" className="link-btn mono tabular" onClick={() => onSelectReceipt(run.prev_receipt_hash)}>
                    {short(run.prev_receipt_hash, 8)}
                  </button>
                ) : (
                  <a className="mono tabular" href={href('receipts', run.prev_receipt_hash)}>{short(run.prev_receipt_hash, 8)}</a>
                )
              ) : (
                <span className="muted-sm">genesis</span>
              )}
            </dd>
            {core.reason && (<><dt>Reason</dt><dd className="reason-text">{core.reason}</dd></>)}
          </dl>
          {Array.isArray(core.checks) && core.checks.length > 0 && (
            <ul className="checks" aria-label="Checks">
              {core.checks.map((c, i) => (
                <li key={`${c.id}-${i}`} className={c.ok ? 'check-ok' : 'check-bad'}>
                  <span className="check-dot" aria-hidden="true" />
                  <span className="mono">{String(c.id)}</span>
                  <span className="check-state">{c.ok ? 'OK' : 'FAIL'}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="panel" aria-labelledby="offline-h">
        <div className="panel-head">
          <h2 id="offline-h"><IconTerminal className="hud-ico-sm" /> Offline CLI verification</h2>
          <CopyButton text={verifyCmd} label="Copy command" />
        </div>
        <CodeBlock id="offline-verify-cmd" label="sh (recomputes hashes & checks Ed25519 offline)" text={verifyCmd} copy={false} compact />
      </section>

      <section className="panel" aria-labelledby="json-h">
        <div className="panel-head">
          <h2 id="json-h">Canonical JSON &amp; Envelope</h2>
          <div className="seg-group" role="tablist" aria-label="Receipt payload view">
            <button type="button" role="tab" aria-selected={payloadTab === 'jcs'} className={`seg-btn${payloadTab === 'jcs' ? ' active' : ''}`} onClick={() => setPayloadTab('jcs')}>
              RFC 8785 JCS
            </button>
            <button type="button" role="tab" aria-selected={payloadTab === 'full'} className={`seg-btn${payloadTab === 'full' ? ' active' : ''}`} onClick={() => setPayloadTab('full')}>
              Full JSON
            </button>
          </div>
        </div>
        <div hidden={payloadTab !== 'jcs'}>
          <CodeBlock id="canonical-core" label="core, RFC 8785 JCS (exact bytes hashed into core_hash)" text={canonical ?? 'core could not be canonicalized'} compact={compact} />
        </div>
        <div hidden={payloadTab !== 'full'}>
          <CodeBlock id="receipt-json" label="full signed receipt envelope" text={fullJson} compact={compact} />
        </div>
      </section>

      <section className="panel" aria-labelledby="log-h">
        <h2 id="log-h">Verifier log</h2>
        {ctx.loading ? <Loading what="log" /> : <LogViewer receipt={receipt} log={log} />}
      </section>
    </div>
  );
}

/** Slide-over modal drawer to inspect and verify any receipt without losing current context. */
export default function ReceiptDrawer({ hash, onClose, onSelectReceipt }) {
  const { data: receipt, error, loading } = useAsync(() => (hash ? api.receipt(hash) : Promise.resolve(null)), hash || 'closed');
  const ctx = useAsync(
    () => (hash && receipt ? api.receiptContext(receipt) : Promise.resolve(null)),
    hash && receipt ? receipt.receipt_hash : 'drawer-none',
  );

  useEffect(() => {
    if (!hash) return;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [hash, onClose]);

  if (!hash) return null;

  return (
    <div className="drawer-backdrop" onClick={onClose} data-testid="receipt-drawer-backdrop">
      <div
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="drawer-title"
        data-testid="receipt-drawer"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div className="drawer-head-left">
            <span className="hud-kicker">CRYPTOGRAPHIC RECEIPT INSPECTOR</span>
            <h2 id="drawer-title" className="drawer-title mono tabular">
              {receipt?.core?.challenge_id ? `${receipt.core.challenge_id} · ` : ''}
              {short(hash, 10)}
            </h2>
          </div>
          <div className="drawer-head-actions">
            <a className="btn btn-sm" href={href('receipts', hash)} onClick={onClose}>
              Full page
            </a>
            <button type="button" className="icon-btn drawer-close" onClick={onClose} aria-label="Close receipt inspector">
              <IconClose className="hud-ico-sm" />
            </button>
          </div>
        </div>
        <div className="drawer-body">
          {loading && <Loading what="receipt" />}
          {error && <ErrorState error={error} what="receipt" />}
          {receipt && (
            <ReceiptInspectorBody
              receipt={receipt}
              ctx={ctx}
              compact
              autoVerify
              onSelectReceipt={onSelectReceipt}
            />
          )}
        </div>
      </div>
    </div>
  );
}
