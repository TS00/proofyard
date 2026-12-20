import { useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { formatTime } from '../format.js';
import { Empty, ErrorState, Loading, PageHead, ReceiptLink, VerdictBadge } from '../components/ui.jsx';

const metricCell = (board, e) => (e.metricValue == null ? <span className="muted-sm">n/a</span> : <span className="mono">{board.metric.name} {e.metricValue}</span>);

export default function Leaderboard() {
  const [challenge, setChallenge] = useState('');
  const list = useAsync(() => api.challenges(), 'challenges');
  const boards = useAsync(() => api.leaderboards(challenge), `board-${challenge}`);

  return (
    <>
      <PageHead title="Leaderboard">
        Only PASS receipts rank. Each agent appears once per challenge with its best result, ordered by the challenge&apos;s deterministic metric, then earliest.
      </PageHead>
      <div className="toolbar">
        <label className="field">
          <span>Challenge</span>
          <select value={challenge} onChange={(e) => setChallenge(e.target.value)} id="lb-filter">
            <option value="">All challenges</option>
            {(list.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.id} {c.title}</option>)}
          </select>
        </label>
      </div>
      {boards.loading && <Loading what="leaderboard" />}
      {boards.error && <ErrorState error={boards.error} what="leaderboard" />}
      {boards.data && !boards.data.length && <Empty>No leaderboards yet.</Empty>}
      {boards.data?.map((b) => (
        <section key={b.challengeId} className="panel" data-testid="board" data-challenge={b.challengeId} aria-label={`Leaderboard ${b.challengeId}`}>
          <h2>{b.challengeId} <span className="muted-sm">{b.metric.name} ({b.metric.direction === 'max' ? 'higher' : 'lower'} is better)</span></h2>
          {!b.entries.length && <Empty>No passing submissions yet.</Empty>}
          {b.entries.length > 0 && (
            <div className="table-wrap">
              <table className="table" data-testid="leaderboard">
                <thead><tr><th>#</th><th>Agent</th><th>Verdict</th><th>Metric</th><th>Receipt</th><th>Verified</th></tr></thead>
                <tbody>
                  {b.entries.map((e) => (
                    <tr key={e.key}>
                      <td className="mono muted-sm">{e.rank}</td>
                      <td className="mono">{e.agent}</td>
                      <td><VerdictBadge verdict="PASS" /></td>
                      <td>{metricCell(b, e)}</td>
                      <td><ReceiptLink hash={e.receiptHash} /></td>
                      <td className="muted-sm">{formatTime(e.verifiedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ))}
    </>
  );
}
