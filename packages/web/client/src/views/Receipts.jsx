import { useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { href } from '../router.js';
import { formatTime, short } from '../format.js';
import VerifyPanel from '../components/VerifyPanel.jsx';
import { ReceiptInspectorBody } from '../components/ReceiptDrawer.jsx';
import { Empty, ErrorState, Hash, Loading, PageHead, ReceiptLink, VerdictBadge } from '../components/ui.jsx';
import { IconChain, IconShield } from '../components/Icons.jsx';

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
      <div className="panel-head">
        <h2 id="paste-h"><IconShield className="hud-ico-sm" /> Verify any receipt</h2>
        <span className="mono muted-sm">ZERO NETWORK ROUND-TRIP</span>
      </div>
      <p className="muted-sm">Paste a signed receipt JSON document. It is canonicalized (RFC 8785 JCS) and verified locally against the runner Ed25519 public key.</p>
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

export default function Receipts({ onInspectReceipt }) {
  const [challenge, setChallenge] = useState('');
  const [verdict, setVerdict] = useState('');
  const [more, setMore] = useState({ key: '', items: [], next: undefined, busy: false, error: null });
  const list = useAsync(() => api.challenges(), 'challenges');
  const first = useAsync(() => api.receipts({ challenge, limit: 50 }), `rc-${challenge}`);

  const extra = more.key === challenge ? more : { items: [], next: undefined, busy: false, error: null };
  const next = extra.next !== undefined ? extra.next : first.data?.nextBefore ?? null;
  const all = [...(first.data?.items ?? []), ...extra.items];
  const rows = all.filter((r) => !verdict || r.verdict === verdict);
  const head = all[0] ?? null;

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
      <PageHead title="Receipts" kicker="APPEND-ONLY PROOF LEDGER // ED25519 + RFC 8785 JCS">
        Every verification run produces a signed, hash-chained receipt. Open any receipt to inspect its canonical JCS payload, verify its Ed25519 signature in WebCrypto, or copy the offline CLI command.
      </PageHead>

      {head && (
        <div className="chain-banner">
          <span className="chain-banner-item mono tabular">
            <IconChain className="hud-ico-sm" />
            <span>CHAIN TIP #{head.seq ?? all.length}</span>
            <code>{short(head.receiptHash, 10)}</code>
          </span>
          <span className="chain-banner-item mono muted-sm tabular">
            SHOWING {rows.length} OF {all.length} RECEIPTS · SIGNATURE ED25519
          </span>
        </div>
      )}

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
        <div className="panel panel-table">
          <div className="table-wrap">
            <table className="table" data-testid="receipt-list">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Receipt</th>
                  <th>Challenge</th>
                  <th>Verdict</th>
                  <th>Agent</th>
                  <th>Metric</th>
                  <th>core_hash</th>
                  <th>Verified</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.key}>
                    <td className="mono tabular muted-sm">#{r.seq ?? '-'}</td>
                    <td><ReceiptLink hash={r.receiptHash} onInspect={onInspectReceipt} /></td>
                    <td className="mono">{r.challengeId}</td>
                    <td><VerdictBadge verdict={r.verdict} /></td>
                    <td className="mono agent-cell">{r.agent}</td>
                    <td className="mono tabular">{r.metricText || <span className="muted-sm">n/a</span>}</td>
                    <td><Hash value={r.coreHash} chars={8} /></td>
                    <td className="muted-sm mono tabular">{formatTime(r.verifiedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {extra.error && <ErrorState error={extra.error} what="more receipts" />}
      {next !== null && (
        <div className="actions">
          <button type="button" className="btn" id="load-more" disabled={extra.busy} onClick={loadMore}>
            {extra.busy ? 'Loading...' : 'Load older receipts'}
          </button>
        </div>
      )}
      <PasteVerify />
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
  return (
    <>
      <PageHead title={`Receipt ${core.challenge_id ?? ''}`} kicker={`SIGNED PROOF ENVELOPE // ${receipt.schema ?? 'proofyard.receipt/v1'}`} crumb={crumb} />
      <ReceiptInspectorBody receipt={receipt} ctx={ctx} />
    </>
  );
}
