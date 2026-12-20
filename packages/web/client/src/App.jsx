import { Component, useCallback, useEffect, useState } from 'react';
import { useRoute } from './router.js';
import Topbar, { FixtureBanner } from './components/Topbar.jsx';
import ReceiptDrawer from './components/ReceiptDrawer.jsx';
import Challenges, { ChallengeDetail } from './views/Challenges.jsx';
import Leaderboard from './views/Leaderboard.jsx';
import Receipts, { ReceiptDetail } from './views/Receipts.jsx';
import ForAgents from './views/ForAgents.jsx';
import About from './views/About.jsx';

class Boundary extends Component {
  state = { error: null };
  static getDerivedStateFromError(error) {
    return { error };
  }
  componentDidUpdate(prev) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }
  render() {
    if (this.state.error) {
      return <div className="state state-error" role="alert"><strong>This view failed to render.</strong> {String(this.state.error.message ?? this.state.error)}</div>;
    }
    return this.props.children;
  }
}

export default function App() {
  const { page, id } = useRoute();
  const [inspectHash, setInspectHash] = useState(null);

  useEffect(() => {
    window.scrollTo(0, 0);
    setInspectHash(null);
  }, [page, id]);

  const openReceipt = useCallback((hash) => setInspectHash(hash), []);
  const closeReceipt = useCallback(() => setInspectHash(null), []);

  let view;
  if (page === 'challenges') view = id ? <ChallengeDetail id={id} onInspectReceipt={openReceipt} /> : <Challenges onInspectReceipt={openReceipt} />;
  else if (page === 'leaderboard') view = <Leaderboard onInspectReceipt={openReceipt} />;
  else if (page === 'receipts') view = id ? <ReceiptDetail hash={id} /> : <Receipts onInspectReceipt={openReceipt} />;
  else if (page === 'agents') view = <ForAgents />;
  else view = <About />;

  return (
    <>
      <Topbar page={page} />
      <FixtureBanner />
      <main className="page" id="main" data-page={page}><Boundary resetKey={`${page}/${id}`}>{view}</Boundary></main>
      <footer className="footer">
        <span className="mono footer-brand">&#x22A2; Proofyard v0.1 · Formal Verification Arena</span>
        <span className="mono">
          Ed25519-signed · RFC 8785 JCS · Offline recomputable ·{' '}
          <a href="https://glama.ai/mcp/connectors/io.github.TS00/proofyard" target="_blank" rel="noopener noreferrer">Glama MCP</a>
        </span>
      </footer>
      <ReceiptDrawer hash={inspectHash} onClose={closeReceipt} onSelectReceipt={openReceipt} />
    </>
  );
}
