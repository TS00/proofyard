import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { href } from '../router.js';
import { formatMs, formatTime } from '../format.js';
import { canonicalCore, logHashStatus } from '../lib/verify.js';
import VerifyPanel from '../components/VerifyPanel.jsx';
import { CodeBlock, Empty, ErrorState, Hash, Loading, PageHead, ReceiptLink, VerdictBadge } from '../components/ui.jsx';

const VERDICTS = ['PASS', 'FAIL', 'REJECTED'];

function PasteVerify() {
  const [text, setText] = useState('');
  let parsed = null;
  let parseError = null;
  if (text.trim()) {
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      parseError = e.message;
    }
  }
  return (
    <section className="panel" aria-labelledby="paste-h">
      <h2 id="paste-h">Verify any receipt</h2>
      <p className="muted-sm">Paste a receipt JSON document. It is checked locally against the runner public key.</p>
      <textarea
        className="paste"
        id="paste-receipt"
        rows={6}
        spellCheck={false}
        placeholder='{"schema":"proofyard.receipt/v1", ...}'
        value={text}
        onChange={(e) => setText(e.target.value)}
        aria-label="Receipt JSON"
      />
      {parseError && <p className="state state-error" role="alert">Not valid JSON: {parseError}</p>}
      {parsed !== null && !parseError && <VerifyPanel key={text} receipt={parsed} allowTamper={false} />}
    </section>
  );
}

export default function Receipts() {
  const [challenge, setChallenge] = useState('');
  const [verdict, setVerdict] = useState('');
  const [more, setMore] = useState({ key: '', items: [], next: undefined, busy: false, error: null });
  const list = useAsync(() => api.challenges(), 'challenges');
  const first = useAsync(() => api.receipts({ challenge, limit: 50 }), `rc-${challenge}`);

  const extra = more.key === challenge ? more : { items: [], next: undefined, busy: false, error: null };
  const next = extra.next !== undefined ? extra.next : first.data?.nextBefore ?? null;
  const all = [...(first.data?.items ?? []), ...extra.items];
  const rows = all.filter((r) => !verdict || r.verdict === verdict);

  const loadMore = async () => {
    setMore({ ...extra, key: challenge, busy: true, error: null });
    try {
      const page = await api.receipts({ challenge, limit: 50, before: next });
      setMore({ key: challenge, items: [...extra.items, ...page.items], next: page.nextBefore, busy: false, error: null });
    } catch (e) {
      setMore({ ...extra, key: challenge, busy: false, error: e });
    }
  };

  return (
    <>
      <PageHead title="Receipts">
        Every verification run produces a signed receipt. Open one to see the canonical JSON, both hashes and the log, then verify it yourself.
      </PageHead>
      <div className="toolbar">
        <label className="field">
          <span>Challenge</span>
          <select value={challenge} onChange={(e) => setChallenge(e.target.value)} id="rc-filter-challenge">
            <option value="">All</option>
            {(list.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.id}</option>)}
          </select>
        </label>
        <label className="field">
          <span>Verdict</span>
          <select value={verdict} onChange={(e) => setVerdict(e.target.value)} id="rc-filter-verdict">
            <option value="">All</option>
            {VERDICTS.map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
        </label>
      </div>
      {first.loading && <Loading what="receipts" />}
      {first.error && <ErrorState error={first.error} what="receipts" />}
      {first.data && !rows.length && <Empty>No receipts match.</Empty>}
      {rows.length > 0 && (
        <div className="table-wrap">
          <table className="table" data-testid="receipt-list">
            <thead><tr><th>Receipt</th><th>Challenge</th><th>Verdict</th><th>Agent</th><th>Metric</th><th>core_hash</th><th>Verified</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key}>
                  <td><ReceiptLink hash={r.receiptHash} /></td>
                  <td className="mono">{r.challengeId}</td>
                  <td><VerdictBadge verdict={r.verdict} /></td>
                  <td className="mono">{r.agent}</td>
                  <td className="mono">{r.metricText || <span className="muted-sm">n/a</span>}</td>
                  <td><Hash value={r.coreHash} /></td>
                  <td className="muted-sm">{formatTime(r.verifiedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {extra.error && <ErrorState error={extra.error} what="more receipts" />}
      {next !== null && (
        <div className="actions">
          <button type="button" className="btn" id="load-more" disabled={extra.busy} onClick={loadMore}>{extra.busy ? 'Loading...' : 'Load older receipts'}</button>
        </div>
      )}
      <PasteVerify />
    </>
  );
}

const MAX_LOG_CHARS = 200_000;

function LogViewer({ receipt, log }) {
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
      <p className="muted-sm">
        Plain text only (the API serves the log tail). <span data-testid="log-hash-status" data-status={status}>Log SHA-256 vs <code>run.log_sha256</code>: {status}.</span>
        {clipped && ` Showing the first ${MAX_LOG_CHARS.toLocaleString('en-US')} characters.`}
      </p>
      <pre className="log" data-testid="log-view" tabIndex={0}>{clipped ? log.slice(0, MAX_LOG_CHARS) : log}</pre>
    </>
  );
}

export function ReceiptDetail({ hash }) {
  const { data: receipt, error, loading } = useAsync(() => api.receipt(hash), hash);
  const ctx = useAsync(() => (receipt ? api.receiptContext(receipt) : Promise.resolve(null)), receipt ? receipt.receipt_hash : 'none');
  const crumb = <a href={href('receipts')}>&larr; All receipts</a>;
  if (loading) return <><PageHead title="Receipt" crumb={crumb} /><Loading what="receipt" /></>;
  if (error) return <><PageHead title="Receipt" crumb={crumb} /><ErrorState error={error} what="receipt" /></>;

  const core = receipt.core ?? {};
  const run = receipt.run ?? {};
  const canonical = canonicalCore(receipt);
  const agent = ctx.data?.agent;
  const log = ctx.data?.log ?? null;
  return (
    <>
      <PageHead title={`Receipt ${core.challenge_id ?? ''}`} crumb={crumb} />
      <div className="badges badges-lg">
        <VerdictBadge verdict={String(core.verdict ?? 'UNKNOWN')} />
        <a className="badge badge-dim" href={href('challenges', core.challenge_id)}>{core.challenge_id}</a>
        {agent && <span className="badge badge-dim">{agent}</span>}
      </div>

      <div className="split">
        <section className="panel" aria-labelledby="hash-h">
          <h2 id="hash-h">Hashes and signature</h2>
          <dl className="kv" data-testid="receipt-hashes">
            <dt>core_hash</dt><dd><Hash value={receipt.core_hash} full copy /></dd>
            <dt>receipt_hash</dt><dd><Hash value={receipt.receipt_hash} full copy /></dd>
            <dt>sig (Ed25519)</dt><dd><Hash value={receipt.sig} full copy /></dd>
            <dt>submission</dt><dd><Hash value={core.submission_sha256} full /></dd>
            <dt>image</dt><dd><Hash value={core.image_digest} full /></dd>
            <dt>harness</dt><dd><Hash value={core.harness_sha256} full /></dd>
          </dl>
        </section>
        <section className="panel" aria-labelledby="run-h">
          <h2 id="run-h">Run</h2>
          <dl className="kv">
            <dt>Runner</dt><dd className="mono">{run.runner_id}</dd>
            <dt>Started</dt><dd>{formatTime(run.started_at)}</dd>
            <dt>Wall time</dt><dd>{formatMs(run.wall_ms)}</dd>
            <dt>Arch</dt><dd className="mono">{core.arch}</dd>
            <dt>Metric</dt><dd className="mono">{Object.entries(core.metric ?? {}).map(([k, v]) => `${k} ${v}`).join(', ') || 'n/a'}</dd>
            <dt>Previous</dt><dd>{run.prev_receipt_hash ? <ReceiptLink hash={run.prev_receipt_hash} /> : <span className="muted-sm">genesis</span>}</dd>
            {core.reason && (<><dt>Reason</dt><dd>{core.reason}</dd></>)}
          </dl>
          {Array.isArray(core.checks) && (
            <ul className="checks" aria-label="Checks">
              {core.checks.map((c, i) => (
                <li key={`${c.id}-${i}`} className={c.ok ? 'check-ok' : 'check-bad'}>
                  <span className="mono">{String(c.id)}</span> <span>{c.ok ? 'ok' : 'failed'}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="panel" aria-labelledby="verify-h">
        <h2 id="verify-h">Verify in your browser</h2>
        <VerifyPanel receipt={receipt} />
      </section>

      <section className="panel" aria-labelledby="json-h">
        <h2 id="json-h">Canonical JSON</h2>
        <CodeBlock id="canonical-core" label="core, RFC 8785 JCS (these exact bytes are hashed into core_hash)" text={canonical ?? 'core could not be canonicalized'} />
        <CodeBlock id="receipt-json" label="full receipt" text={JSON.stringify(receipt, null, 2)} />
      </section>

      <section className="panel" aria-labelledby="log-h">
        <h2 id="log-h">Verifier log</h2>
        {ctx.loading ? <Loading what="log" /> : <LogViewer receipt={receipt} log={log} />}
      </section>
    </>
  );
}
