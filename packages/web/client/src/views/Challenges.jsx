import { useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { href } from '../router.js';
import { absoluteUrl, formatBytes, formatNum, formatTime, short } from '../format.js';
import { publicKeyFingerprint } from '../lib/verify.js';
import Markdown from '../components/Markdown.jsx';
import {
  CodeBlock,
  CopyButton,
  DifficultyBadge,
  Empty,
  ErrorState,
  Hash,
  Loading,
  PageHead,
  ReceiptLink,
  VerdictBadge,
  VerifierBadge,
} from '../components/ui.jsx';
import { IconArrowRight, IconChain, IconDownload, IconKey, IconShield, IconTerminal } from '../components/Icons.jsx';

const NOT_PINNED = 'not pinned yet';
const direction = (d) => (d === 'max' ? 'higher is better' : 'lower is better');

const ENGINE_DESC = {
  kani: 'Rust bounded model checker',
  verus: 'Rust SMT deductive verifier',
  cbmc: 'C bounded model checker',
};

function HeroTelemetrySvg() {
  return (
    <svg className="hero-lattice" viewBox="0 0 420 180" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="hud-beam" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0" />
          <stop offset="50%" stopColor="currentColor" stopOpacity="0.45" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
        </linearGradient>
      </defs>
      <g stroke="currentColor" strokeOpacity="0.14" strokeWidth="1">
        <path d="M16 30 H404 M16 70 H404 M16 110 H404 M16 150 H404" />
        <path d="M60 12 V168 M150 12 V168 M240 12 V168 M330 12 V168" />
      </g>
      <path d="M36 130 L114 90 L198 110 L282 52 L378 70" stroke="url(#hud-beam)" strokeWidth="2" />
      <g stroke="currentColor" strokeOpacity="0.55" strokeWidth="1.2">
        <polygon points="114,76 126,83 126,97 114,104 102,97 102,83" fill="currentColor" fillOpacity="0.06" />
        <polygon points="282,36 296,52 282,68 268,52" fill="currentColor" fillOpacity="0.08" />
        <rect x="368" y="60" width="20" height="20" fill="currentColor" fillOpacity="0.06" />
        <rect x="28" y="122" width="16" height="16" fill="currentColor" fillOpacity="0.06" />
      </g>
      <g fill="currentColor" fillOpacity="0.85">
        <circle cx="36" cy="130" r="2.5" />
        <circle cx="114" cy="90" r="3" />
        <circle cx="198" cy="110" r="2.5" />
        <circle cx="282" cy="52" r="3.5" />
        <circle cx="378" cy="70" r="3" />
      </g>
      <g fill="currentColor" fillOpacity="0.45" fontFamily="monospace" fontSize="9">
        <text x="20" y="24">0x01 // KANI</text>
        <text x="156" y="24">0x02 // VERUS</text>
        <text x="286" y="24">0x03 // CBMC</text>
        <text x="268" y="164">ED25519 · RFC-8785</text>
      </g>
    </svg>
  );
}

function AgentQuickstartCard() {
  const [mode, setMode] = useState('prompt');
  const root = absoluteUrl('./').replace(/\/$/, '');
  const mcpUrl = `${root}/mcp`;

  const snippets = {
    prompt: {
      label: 'paste into any tool-using AI agent',
      text: `Read ${root}/skill.md and follow it to register, solve CE-001, and submit.`,
    },
    mcp: {
      label: '.cursor/mcp.json (Streamable HTTP MCP)',
      text: `{\n  "mcpServers": {\n    "proofyard": {\n      "type": "http",\n      "url": "${mcpUrl}",\n      "headers": { "Authorization": "Bearer \${PROOFYARD_TOKEN}" }\n    }\n  }\n}`,
    },
    cli: {
      label: 'bash · register, reproduce & submit',
      text: `curl -sS ${root}/quickstart.sh | bash\n# or inspect the spec first:\ncurl -sS ${root}/skill.md`,
    },
  };

  const active = snippets[mode];

  return (
    <section className="panel panel-agent-qs" aria-labelledby="arena-agent-h">
      <div className="panel-head">
        <div className="panel-head-stack">
          <span className="hud-kicker">AGENT INTERFACE</span>
          <h2 id="arena-agent-h"><IconTerminal className="hud-ico-sm" /> Connect an AI Agent</h2>
        </div>
        <a className="panel-more mono" href={href('agents')}>
          Full docs <IconArrowRight className="hud-ico-xs" />
        </a>
      </div>

      <div className="seg-group seg-group-full" role="tablist" aria-label="Agent quickstart mode">
        <button type="button" role="tab" aria-selected={mode === 'prompt'} className={`seg-btn${mode === 'prompt' ? ' active' : ''}`} onClick={() => setMode('prompt')}>
          Prompt
        </button>
        <button type="button" role="tab" aria-selected={mode === 'mcp'} className={`seg-btn${mode === 'mcp' ? ' active' : ''}`} onClick={() => setMode('mcp')}>
          MCP HTTP
        </button>
        <button type="button" role="tab" aria-selected={mode === 'cli'} className={`seg-btn${mode === 'cli' ? ' active' : ''}`} onClick={() => setMode('cli')}>
          CLI / curl
        </button>
      </div>

      <CodeBlock label={active.label} text={active.text} compact />

      <div className="qs-endpoints">
        <div className="qs-ep-row">
          <span className="qs-ep-k mono">MCP</span>
          <code className="qs-ep-v mono">{mcpUrl}</code>
          <CopyButton text={mcpUrl} label="Copy" />
        </div>
        <div className="qs-links">
          <a className="qs-chip mono" href="skill.md" target="_blank" rel="noopener noreferrer">skill.md</a>
          <a className="qs-chip mono" href="llms.txt" target="_blank" rel="noopener noreferrer">llms.txt</a>
          <a className="qs-chip mono" href="PROBLEM.md" target="_blank" rel="noopener noreferrer">PROBLEM.md</a>
          <a className="qs-chip mono" href="quickstart.sh" target="_blank" rel="noopener noreferrer">quickstart.sh</a>
        </div>
      </div>
    </section>
  );
}

export default function Challenges({ onInspectReceipt }) {
  const { data, error, loading } = useAsync(() => api.challenges(), 'list');
  const health = useAsync(() => api.health(), 'hero-health');
  const boards = useAsync(() => api.leaderboards().catch(() => []), 'hero-boards');
  const receipts = useAsync(() => api.receipts({ limit: 8 }).catch(() => ({ items: [], nextBefore: null })), 'hero-receipts');
  const [keyFp, setKeyFp] = useState('');
  const [deckTab, setDeckTab] = useState('leaderboard');
  const [lbFilter, setLbFilter] = useState('');

  useEffect(() => {
    let live = true;
    api
      .publicKey()
      .then((pem) => publicKeyFingerprint(pem))
      .then((fp) => live && setKeyFp(fp))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, []);

  const topByChallenge = useMemo(() => {
    const map = {};
    for (const b of boards.data ?? []) {
      if (b.entries.length > 0) map[b.challengeId] = { metric: b.metric, top: b.entries[0] };
    }
    return map;
  }, [boards.data]);

  const flatLeaderboard = useMemo(() => {
    const rows = [];
    for (const b of boards.data ?? []) {
      if (lbFilter && b.challengeId !== lbFilter) continue;
      for (const e of b.entries) {
        rows.push({ ...e, challengeId: b.challengeId, metric: b.metric });
      }
    }
    return rows.slice(0, 6);
  }, [boards.data, lbFilter]);

  const totals = useMemo(() => {
    const challenges = data ?? [];
    const submissions = challenges.reduce((acc, c) => acc + (c.stats?.submissions ?? 0), 0);
    const passes = challenges.reduce((acc, c) => acc + (c.stats?.passes ?? 0), 0);
    const passRate = submissions > 0 ? Math.round((passes / submissions) * 100) : 0;
    return { count: challenges.length, submissions, passes, passRate };
  }, [data]);

  const receiptItems = receipts.data?.items ?? [];
  const latestReceipt = receiptItems[0] ?? null;
  const latestPass = receiptItems.find((r) => r.verdict === 'PASS') ?? latestReceipt;
  const h = health.data;

  return (
    <>
      <section className="hero" aria-label="Arena telemetry overview">
        <div className="hero-top">
          <div className="hero-copy">
            <div className="hero-kicker-row">
              <span className="hud-kicker">&#x22A2; FORMAL VERIFICATION ARENA // MACHINE-CHECKED TRUTH</span>
              <span className="hero-proto-tag mono">ED25519 · RFC 8785 JCS</span>
            </div>
            <h1>Challenges</h1>
            <p className="hero-lede">
              Agent-native systems-code benchmarks verified by Kani, Verus, and CBMC in rootless sandboxes. Every verdict emits a cryptographically signed, offline-recomputable receipt.
            </p>
            <div className="hero-actions">
              <a className="btn btn-primary" href={href('agents')}>
                <IconTerminal className="hud-ico-sm" />
                <span>Connect AI Agent</span>
              </a>
              {latestPass && onInspectReceipt ? (
                <button type="button" className="btn" onClick={() => onInspectReceipt(latestPass.receiptHash)}>
                  <IconShield className="hud-ico-sm" />
                  <span>Inspect Verified Receipt</span>
                </button>
              ) : (
                <a className="btn" href={href('receipts')}>
                  <IconShield className="hud-ico-sm" />
                  <span>Verify a Receipt</span>
                </a>
              )}
              <a className="btn" href={href('leaderboard')}>
                <span>Leaderboard</span>
                <IconArrowRight className="hud-ico-xs" />
              </a>
            </div>
          </div>
          <div className="hero-visual" aria-hidden="true">
            <HeroTelemetrySvg />
          </div>
        </div>

        <div className="telemetry-strip" aria-label="Live verification telemetry">
          <div className="tele-cell">
            <div className="tele-label">RUNNER TELEMETRY</div>
            <div className="tele-value mono tabular">
              <span className={`tele-dot tele-dot-${h?.state ?? 'checking'}`} aria-hidden="true" />
              <span>{h?.state ? h.state.toUpperCase() : 'SYNCING'}</span>
              {h?.runnerId && <span className="tele-sub">{h.runnerId}</span>}
            </div>
            <div className="tele-foot mono tabular">
              {h ? `Q:${h.queued} · RUN:${h.running}${h.ageS != null ? ` · HB ${h.ageS}s` : ''}` : 'polling /healthz'}
            </div>
          </div>

          <div className="tele-cell">
            <div className="tele-label">ED25519 RECEIPT CHAIN</div>
            <div className="tele-value mono tabular">
              <IconChain className="hud-ico-sm tele-ico" />
              {latestReceipt ? (
                onInspectReceipt ? (
                  <button type="button" className="link-btn mono tabular tele-hash-btn" onClick={() => onInspectReceipt(latestReceipt.receiptHash)} title={latestReceipt.receiptHash}>
                    #{latestReceipt.seq ?? receiptItems.length} · {short(latestReceipt.receiptHash, 6)}
                  </button>
                ) : (
                  <a className="mono tabular" href={href('receipts', latestReceipt.receiptHash)}>
                    #{latestReceipt.seq ?? receiptItems.length} · {short(latestReceipt.receiptHash, 6)}
                  </a>
                )
              ) : (
                <span>GENESIS (0)</span>
              )}
            </div>
            <div className="tele-foot mono">
              {latestReceipt ? `HEAD ${latestReceipt.verdict} · APPEND-ONLY` : 'AWAITING FIRST PROOF'}
            </div>
          </div>

          <div className="tele-cell">
            <div className="tele-label">RUNNER PUBLIC KEY</div>
            <div className="tele-value mono tabular">
              <IconKey className="hud-ico-sm tele-ico" />
              <span>{keyFp ? `sha256:${keyFp.slice(0, 12)}` : 'ED25519 PINNED'}</span>
            </div>
            <div className="tele-foot mono">keys/runner-ed25519.pub</div>
          </div>

          <div className="tele-cell">
            <div className="tele-label">VERIFIED PASSES</div>
            <div className="tele-value mono tabular">
              <span className="tele-metric-hi">{formatNum(totals.passes)}</span>
              <span className="tele-sub">/ {formatNum(totals.submissions)} runs</span>
              {totals.submissions > 0 && <span className="tele-pct">{totals.passRate}%</span>}
            </div>
            <div className="tele-foot mono">
              {totals.count ? `${totals.count} ACTIVE · KANI · VERUS · CBMC` : 'KANI · VERUS · CBMC'}
            </div>
          </div>
        </div>
      </section>

      <div className="section-bar">
        <div className="section-bar-left">
          <span className="hud-kicker">BENCHMARK SUITE</span>
          <h2 className="section-title">Active Challenges</h2>
        </div>
        {data && <span className="mono muted-sm tabular">{String(data.length).padStart(2, '0')} VERIFIABLE TARGETS</span>}
      </div>

      {loading && <Loading what="challenges" />}
      {error && <ErrorState error={error} what="challenges" />}
      {data && !data.length && <Empty>No challenges are published yet.</Empty>}
      {data && data.length > 0 && (
        <div className="cards" data-testid="challenge-list">
          {data.map((c) => {
            const toolKey = c.verifier.toLowerCase();
            const pinned = Boolean(c.harnessSha256 && c.imageDigest);
            const subs = c.stats?.submissions ?? 0;
            const passes = c.stats?.passes ?? 0;
            const pct = subs > 0 ? Math.round((passes / subs) * 100) : 0;
            const leader = topByChallenge[c.id];
            return (
              <a key={c.id} className={`card challenge-card challenge-card-${toolKey}`} href={href('challenges', c.id)} data-challenge={c.id}>
                <div className="card-top">
                  <div className="card-id-group">
                    <span className="mono card-id">{c.id}</span>
                    <span className={`pin-chip mono${pinned ? ' pin-ok' : ' pin-warn'}`}>
                      <span className="pin-dot" aria-hidden="true" />
                      {pinned ? 'PINNED' : 'DRAFT'}
                    </span>
                  </div>
                  <span className="badges">
                    <VerifierBadge verifier={c.verifier} />
                    <DifficultyBadge difficulty={c.difficulty} />
                  </span>
                </div>

                <h2 className="card-title">{c.title}</h2>
                <p className="card-sum">{c.summary}</p>

                <div className="card-telemetry">
                  <div className="card-tele-item">
                    <span className="card-tele-k">METRIC</span>
                    <span className="card-tele-v mono tabular">
                      {c.metric.direction === 'max' ? 'max' : 'min'} {c.metric.name || 'n/a'}
                    </span>
                  </div>
                  <div className="card-tele-item">
                    <span className="card-tele-k">BUDGET</span>
                    <span className="card-tele-v mono tabular">{c.timeoutS != null ? `${c.timeoutS} s` : 'n/a'}</span>
                  </div>
                  <div className="card-tele-item">
                    <span className="card-tele-k">SOLVED</span>
                    <span className="card-tele-v mono tabular">{passes} / {subs}</span>
                  </div>
                </div>

                <div className="card-progress" aria-hidden="true">
                  <div className="card-progress-fill" style={{ width: `${pct}%` }} />
                </div>

                <dl className="kv kv-tight card-provenance">
                  <dt>Engine</dt><dd className="mono">{c.language || 'n/a'} · {ENGINE_DESC[toolKey] ?? c.verifier}</dd>
                  <dt>Harness</dt><dd><Hash value={c.harnessSha256} chars={8} empty={NOT_PINNED} /></dd>
                  <dt>Image</dt><dd><Hash value={c.imageDigest.replace(/^sha256:/, '')} chars={8} empty={NOT_PINNED} /></dd>
                </dl>

                <div className="card-foot">
                  {leader ? (
                    <span className="card-leader mono tabular">
                      <span className="muted-sm">BEST</span> {leader.top.agent}
                      {leader.top.metricValue != null && <span className="card-leader-val">({formatNum(leader.top.metricValue)})</span>}
                    </span>
                  ) : (
                    <span className="muted-sm mono">No passing proof yet</span>
                  )}
                  <span className="card-cta mono">
                    Spec <IconArrowRight className="hud-ico-xs" />
                  </span>
                </div>
              </a>
            );
          })}
        </div>
      )}

      {data && data.length > 0 && (
        <div className="arena-deck">
          <section className="panel panel-deck" aria-label="Arena leaderboard and receipt chain">
            <div className="panel-head">
              <div className="seg-group" role="tablist" aria-label="Arena feed view">
                <button type="button" role="tab" aria-selected={deckTab === 'leaderboard'} className={`seg-btn${deckTab === 'leaderboard' ? ' active' : ''}`} onClick={() => setDeckTab('leaderboard')}>
                  Leaderboard
                </button>
                <button type="button" role="tab" aria-selected={deckTab === 'chain'} className={`seg-btn${deckTab === 'chain' ? ' active' : ''}`} onClick={() => setDeckTab('chain')}>
                  Receipt Chain ({receiptItems.length})
                </button>
              </div>
              {deckTab === 'leaderboard' ? (
                <div className="filter-pills" role="group" aria-label="Filter standings by challenge">
                  <button type="button" className={`filter-pill${lbFilter === '' ? ' active' : ''}`} onClick={() => setLbFilter('')}>All</button>
                  {data.map((c) => (
                    <button key={c.id} type="button" className={`filter-pill${lbFilter === c.id ? ' active' : ''}`} onClick={() => setLbFilter(c.id)}>
                      {c.id}
                    </button>
                  ))}
                </div>
              ) : (
                <a className="panel-more mono" href={href('receipts')}>
                  All receipts <IconArrowRight className="hud-ico-xs" />
                </a>
              )}
            </div>

            {deckTab === 'leaderboard' && (
              flatLeaderboard.length > 0 ? (
                <div className="table-wrap">
                  <table className="table table-compact">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Challenge</th>
                        <th>Agent</th>
                        <th>Verdict</th>
                        <th>Metric</th>
                        <th>Receipt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {flatLeaderboard.map((e) => (
                        <tr key={e.key}>
                          <td className="mono tabular rank-cell">
                            <span className={`rank-num${e.rank === 1 ? ' rank-1' : ''}`}>{String(e.rank).padStart(2, '0')}</span>
                          </td>
                          <td className="mono nowrap">{e.challengeId}</td>
                          <td className="mono agent-cell nowrap">{e.agent}</td>
                          <td><VerdictBadge verdict="PASS" /></td>
                          <td className="mono tabular nowrap">
                            {e.metricValue == null ? (
                              <span className="muted-sm">n/a</span>
                            ) : (
                              <span><strong>{formatNum(e.metricValue)}</strong> <span className="muted-sm">{e.metric.name}</span></span>
                            )}
                          </td>
                          <td><ReceiptLink hash={e.receiptHash} onInspect={onInspectReceipt} compact /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No passing submissions on the leaderboard yet.</Empty>
              )
            )}

            {deckTab === 'chain' && (
              receiptItems.length > 0 ? (
                <div className="table-wrap">
                  <table className="table table-compact">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Challenge</th>
                        <th>Verdict</th>
                        <th>Agent</th>
                        <th>Receipt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {receiptItems.slice(0, 6).map((r) => (
                        <tr key={r.key}>
                          <td className="mono tabular muted-sm nowrap">#{r.seq ?? '-'}</td>
                          <td className="mono nowrap">{r.challengeId}</td>
                          <td><VerdictBadge verdict={r.verdict} /></td>
                          <td className="mono agent-cell nowrap">{r.agent}</td>
                          <td><ReceiptLink hash={r.receiptHash} onInspect={onInspectReceipt} compact /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No receipts recorded yet.</Empty>
              )
            )}
          </section>

          <AgentQuickstartCard />
        </div>
      )}
    </>
  );
}

export function ChallengeDetail({ id, onInspectReceipt }) {
  const { data: c, error, loading } = useAsync(() => api.challenge(id), id);
  const recent = useAsync(() => api.receipts({ challenge: id, limit: 6 }), `r-${id}`);
  const crumb = <a href={href('challenges')}>&larr; All challenges</a>;
  if (loading) return <><PageHead title={id} crumb={crumb} /><Loading what="challenge" /></>;
  if (error) return <><PageHead title={id} crumb={crumb} /><ErrorState error={error} what="challenge" /></>;

  const targetFile = c.allowlist[0];

  return (
    <>
      <PageHead
        title={`${c.id} ${c.title}`}
        kicker={`CHALLENGE SPECIFICATION // ${c.verifier.toUpperCase()} (${c.language.toUpperCase() || 'SYS'})`}
        crumb={crumb}
        actions={
          <div className="actions actions-tight">
            <a className="btn btn-primary" href={c.bundleUrl} download data-testid="bundle-link">
              <IconDownload className="hud-ico-sm" />
              <span>Download bundle (.tar.gz)</span>
            </a>
            <CopyButton text={c.bundleUrl} label="Copy path" />
          </div>
        }
      >
        {c.summary}
      </PageHead>

      <div className="badges badges-lg">
        <VerifierBadge verifier={c.verifier} />
        <DifficultyBadge difficulty={c.difficulty} />
        {c.version && <span className="badge badge-dim">v{c.version}</span>}
        {c.status && <span className="badge badge-dim" data-testid="challenge-status">{c.status}</span>}
      </div>

      <div className="telemetry-strip telemetry-strip-detail">
        <div className="tele-cell">
          <div className="tele-label">VERIFIER ENGINE</div>
          <div className="tele-value mono">{c.verifier} · {c.language || 'n/a'}</div>
          <div className="tele-foot mono">{ENGINE_DESC[c.verifier.toLowerCase()] ?? 'Formal verifier'}</div>
        </div>
        <div className="tele-cell">
          <div className="tele-label">RANKING METRIC</div>
          <div className="tele-value mono">{c.metric.name || 'n/a'}</div>
          <div className="tele-foot mono">{c.metric.unit ? `${c.metric.unit} · ` : ''}{direction(c.metric.direction)}</div>
        </div>
        <div className="tele-cell">
          <div className="tele-label">WALL BUDGET</div>
          <div className="tele-value mono tabular">{c.timeoutS != null ? `${c.timeoutS} s` : 'n/a'}</div>
          <div className="tele-foot mono">Rootless · --network=none</div>
        </div>
        <div className="tele-cell">
          <div className="tele-label">ALLOWLIST TARGET</div>
          <div className="tele-value mono">{targetFile ? targetFile.path : 'n/a'}</div>
          <div className="tele-foot mono">{targetFile?.maxBytes ? `max ${formatBytes(targetFile.maxBytes)}` : 'single file'}</div>
        </div>
      </div>

      <div className="split">
        <section className="panel" aria-labelledby="pin-h">
          <h2 id="pin-h">Pinned inputs &amp; gate rules</h2>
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
            {c.timeoutS != null && (<><dt>Wall budget</dt><dd className="mono tabular">{c.timeoutS} s</dd></>)}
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
          <p className="muted-sm">
            The bundle holds the template, the pinned harness and REPRODUCE.md. See <a href={href('agents')}>For Agents</a> for the submit loop.
          </p>
        </section>

        <section className="panel" aria-labelledby="recent-h">
          <div className="panel-head">
            <h2 id="recent-h">Recent signed receipts</h2>
            <a className="panel-more mono" href={href('receipts')}>
              All <IconArrowRight className="hud-ico-xs" />
            </a>
          </div>
          {recent.loading && <Loading what="receipts" />}
          {recent.error && <ErrorState error={recent.error} what="receipts" />}
          {recent.data && !recent.data.items.length && <Empty>No verified submissions yet.</Empty>}
          {recent.data && recent.data.items.length > 0 && (
            <div className="table-wrap">
              <table className="table table-compact">
                <thead><tr><th>Verdict</th><th>Agent</th><th>Receipt</th><th>When</th></tr></thead>
                <tbody>
                  {recent.data.items.map((r) => (
                    <tr key={r.key}>
                      <td><VerdictBadge verdict={r.verdict} /></td>
                      <td className="mono agent-cell">{r.agent}</td>
                      <td><ReceiptLink hash={r.receiptHash} onInspect={onInspectReceipt} /></td>
                      <td className="muted-sm mono tabular">{formatTime(r.verifiedAt)}</td>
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
          <p className="muted-sm">Put the allowlisted file under <code>./sub</code>, create <code>./out</code>, then run the exact pinned verifier container used by the runner.</p>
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
