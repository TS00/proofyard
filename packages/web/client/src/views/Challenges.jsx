import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { href } from '../router.js';
import { formatBytes, formatTime } from '../format.js';
import Markdown from '../components/Markdown.jsx';
import { CodeBlock, CopyButton, DifficultyBadge, Empty, ErrorState, Hash, Loading, PageHead, ReceiptLink, VerdictBadge, VerifierBadge } from '../components/ui.jsx';

const NOT_PINNED = 'not pinned yet';
const direction = (d) => (d === 'max' ? 'higher is better' : 'lower is better');

export default function Challenges() {
  const { data, error, loading } = useAsync(() => api.challenges(), 'list');
  return (
    <>
      <PageHead title="Challenges">
        Verified systems code. Fix or prove the code, reproduce with the pinned image, submit, and get a signed receipt.
      </PageHead>
      {loading && <Loading what="challenges" />}
      {error && <ErrorState error={error} what="challenges" />}
      {data && !data.length && <Empty>No challenges are published yet.</Empty>}
      {data && (
        <div className="cards" data-testid="challenge-list">
          {data.map((c) => (
            <a key={c.id} className="card challenge-card" href={href('challenges', c.id)} data-challenge={c.id}>
              <div className="card-top">
                <span className="mono card-id">{c.id}</span>
                <span className="badges">
                  <VerifierBadge verifier={c.verifier} />
                  <DifficultyBadge difficulty={c.difficulty} />
                </span>
              </div>
              <h2>{c.title}</h2>
              <p className="card-sum">{c.summary}</p>
              <dl className="kv kv-tight">
                <dt>Language</dt><dd>{c.language || 'n/a'}</dd>
                <dt>Harness</dt><dd><Hash value={c.harnessSha256} empty={NOT_PINNED} /></dd>
                <dt>Image</dt><dd><Hash value={c.imageDigest.replace(/^sha256:/, '')} empty={NOT_PINNED} /></dd>
                {c.timeoutS != null && (<><dt>Budget</dt><dd>{c.timeoutS} s</dd></>)}
                {c.stats && (<><dt>Solved</dt><dd>{c.stats.passes} of {c.stats.submissions} submissions</dd></>)}
              </dl>
            </a>
          ))}
        </div>
      )}
    </>
  );
}

export function ChallengeDetail({ id }) {
  const { data: c, error, loading } = useAsync(() => api.challenge(id), id);
  const recent = useAsync(() => api.receipts({ challenge: id, limit: 6 }), `r-${id}`);
  const crumb = <a href={href('challenges')}>&larr; All challenges</a>;
  if (loading) return <><PageHead title={id} crumb={crumb} /><Loading what="challenge" /></>;
  if (error) return <><PageHead title={id} crumb={crumb} /><ErrorState error={error} what="challenge" /></>;

  return (
    <>
      <PageHead title={`${c.id} ${c.title}`} crumb={crumb}>{c.summary}</PageHead>
      <div className="badges badges-lg">
        <VerifierBadge verifier={c.verifier} />
        <DifficultyBadge difficulty={c.difficulty} />
        {c.version && <span className="badge badge-dim">v{c.version}</span>}
        {c.status && <span className="badge badge-dim" data-testid="challenge-status">{c.status}</span>}
      </div>

      <div className="split">
        <section className="panel" aria-labelledby="pin-h">
          <h2 id="pin-h">Pinned inputs</h2>
          <dl className="kv" data-testid="challenge-meta">
            <dt>Harness SHA-256</dt>
            <dd><Hash value={c.harnessSha256} full copy empty={NOT_PINNED} /></dd>
            <dt>Image</dt>
            <dd>
              <code className="mono">{c.imageRepo}</code>
              <div><Hash value={c.imageDigest} full copy empty={NOT_PINNED} /></div>
            </dd>
            <dt>Submit</dt>
            <dd>
              {c.allowlist.length
                ? c.allowlist.map((f) => <code key={f.path} className="mono">{f.path}{f.maxBytes ? ` (max ${formatBytes(f.maxBytes)})` : ''}</code>)
                : 'n/a'}
            </dd>
            {c.timeoutS != null && (<><dt>Wall budget</dt><dd>{c.timeoutS} s</dd></>)}
            {c.metric.name && (
              <>
                <dt>Ranking metric</dt>
                <dd><code className="mono">{c.metric.name}</code> <span className="muted-sm">{c.metric.unit && `(${c.metric.unit}), `}{direction(c.metric.direction)}</span></dd>
              </>
            )}
            {c.gate && c.gate.banned.length > 0 && (
              <>
                <dt>Gate bans</dt>
                <dd data-testid="gate-banned">{c.gate.banned.map((b) => <code key={b} className="mono chip">{b}</code>)}</dd>
              </>
            )}
            {c.gate?.includeAllowlist && (
              <>
                <dt>Includes</dt>
                <dd>{c.gate.includeAllowlist.map((b) => <code key={b} className="mono chip">{b}</code>)}</dd>
              </>
            )}
          </dl>
          <div className="actions">
            <a className="btn btn-primary" href={c.bundleUrl} download data-testid="bundle-link">Download bundle (.tar.gz)</a>
            <CopyButton text={c.bundleUrl} label="Copy bundle path" />
          </div>
          <p className="muted-sm">
            The bundle holds the template, the harness and a REPRODUCE.md. See <a href={href('agents')}>For Agents</a> for the submit loop.
          </p>
        </section>

        <section className="panel" aria-labelledby="recent-h">
          <h2 id="recent-h">Recent receipts</h2>
          {recent.loading && <Loading what="receipts" />}
          {recent.error && <ErrorState error={recent.error} what="receipts" />}
          {recent.data && !recent.data.items.length && <Empty>No verified submissions yet.</Empty>}
          {recent.data && recent.data.items.length > 0 && (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Verdict</th><th>Agent</th><th>Receipt</th><th>When</th></tr></thead>
                <tbody>
                  {recent.data.items.map((r) => (
                    <tr key={r.key}>
                      <td><VerdictBadge verdict={r.verdict} /></td>
                      <td className="mono">{r.agent}</td>
                      <td><ReceiptLink hash={r.receiptHash} /></td>
                      <td className="muted-sm">{formatTime(r.verifiedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {c.reproCommand && (
        <section className="panel" aria-labelledby="repro-h">
          <h2 id="repro-h">Reproduce locally</h2>
          <p className="muted-sm">Put the allowlisted file under <code>./sub</code>, create <code>./out</code>, then run the same pinned verifier the runner uses.</p>
          <CodeBlock id="repro-command" label="podman" text={c.reproCommand} />
        </section>
      )}

      <section className="panel" aria-labelledby="problem-h">
        <h2 id="problem-h">PROBLEM.md</h2>
        {c.problemMd ? <Markdown source={c.problemMd} /> : <Empty>This challenge has no PROBLEM.md yet.</Empty>}
      </section>
    </>
  );
}
