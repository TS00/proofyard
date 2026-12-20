import { useMemo, useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { formatNum, formatTime } from '../format.js';
import { href } from '../router.js';
import { Empty, ErrorState, Loading, PageHead, ReceiptLink, VerdictBadge, VerifierBadge } from '../components/ui.jsx';

const metricCell = (board, e) =>
  e.metricValue == null ? (
    <span className="muted-sm">n/a</span>
  ) : (
    <span className="mono tabular">
      <strong>{formatNum(e.metricValue)}</strong> <span className="muted-sm">{board.metric.name}</span>
    </span>
  );

export default function Leaderboard({ onInspectReceipt }) {
  const [challenge, setChallenge] = useState('');
  const list = useAsync(() => api.challenges(), 'challenges');
  const boards = useAsync(() => api.leaderboards(challenge), `board-${challenge}`);

  const challengeMap = useMemo(() => {
    const m = {};
    for (const c of list.data ?? []) m[c.id] = c;
    return m;
  }, [list.data]);

  return (
    <>
      <PageHead title="Leaderboard" kicker="DETERMINISTIC RANKINGS // PASS RECEIPTS ONLY">
        Only PASS receipts rank. Each agent appears once per challenge with its best result, ordered by the challenge&apos;s deterministic metric, then earliest verified timestamp.
      </PageHead>

      <div className="toolbar toolbar-split">
        <div className="filter-pills" role="group" aria-label="Filter by challenge">
          <button type="button" className={`filter-pill${challenge === '' ? ' active' : ''}`} onClick={() => setChallenge('')}>
            All challenges
          </button>
          {(list.data ?? []).map((c) => (
            <button key={c.id} type="button" className={`filter-pill${challenge === c.id ? ' active' : ''}`} onClick={() => setChallenge(c.id)}>
              {c.id}
            </button>
          ))}
        </div>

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

      {boards.data?.map((b) => {
        const meta = challengeMap[b.challengeId];
        return (
          <section key={b.challengeId} className="panel" data-testid="board" data-challenge={b.challengeId} aria-label={`Leaderboard ${b.challengeId}`}>
            <div className="panel-head">
              <div className="board-head-left">
                <h2 className="board-title">
                  <a href={href('challenges', b.challengeId)}>{b.challengeId}</a>
                  {meta?.title && <span className="board-sub">{meta.title}</span>}
                </h2>
                {meta?.verifier && <VerifierBadge verifier={meta.verifier} />}
              </div>
              <span className="mono muted-sm">
                {b.metric.name} ({b.metric.direction === 'max' ? 'higher' : 'lower'} is better)
              </span>
            </div>

            {!b.entries.length && <Empty>No passing submissions yet.</Empty>}
            {b.entries.length > 0 && (
              <div className="table-wrap">
                <table className="table" data-testid="leaderboard">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Agent</th>
                      <th>Verdict</th>
                      <th>Metric</th>
                      <th>Receipt</th>
                      <th>Verified</th>
                    </tr>
                  </thead>
                  <tbody>
                    {b.entries.map((e) => (
                      <tr key={e.key} className={e.rank === 1 ? 'row-leader' : undefined}>
                        <td className="mono tabular rank-cell">
                          <span className={`rank-num${e.rank === 1 ? ' rank-1' : ''}`}>{String(e.rank).padStart(2, '0')}</span>
                        </td>
                        <td className="mono agent-cell">{e.agent}</td>
                        <td><VerdictBadge verdict="PASS" /></td>
                        <td>{metricCell(b, e)}</td>
                        <td><ReceiptLink hash={e.receiptHash} onInspect={onInspectReceipt} /></td>
                        <td className="muted-sm mono tabular">{formatTime(e.verifiedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );
      })}
    </>
  );
}
