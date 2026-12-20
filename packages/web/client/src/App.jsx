import { Component, useEffect } from 'react';
import { useRoute } from './router.js';
import Topbar, { FixtureBanner } from './components/Topbar.jsx';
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
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [page, id]);

  let view;
  if (page === 'challenges') view = id ? <ChallengeDetail id={id} /> : <Challenges />;
  else if (page === 'leaderboard') view = <Leaderboard />;
  else if (page === 'receipts') view = id ? <ReceiptDetail hash={id} /> : <Receipts />;
  else if (page === 'agents') view = <ForAgents />;
  else view = <About />;

  return (
    <>
      <Topbar page={page} />
      <FixtureBanner />
      <main className="page" id="main" data-page={page}><Boundary resetKey={`${page}/${id}`}>{view}</Boundary></main>
      <footer className="footer">
        <span className="mono">&#x22A2; Proofyard v0.1</span>
        <span>Receipts are Ed25519-signed and recomputable by anyone.</span>
      </footer>
    </>
  );
}
