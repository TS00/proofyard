import { useEffect, useState, useSyncExternalStore } from 'react';
import { TABS, href } from '../router.js';
import { api, fixtureStore } from '../api.js';
import { getTheme, toggleTheme } from '../theme.js';
import { IconMoon, IconSun } from './Icons.jsx';

const POLL_MS = 15000;

function RunnerPill() {
  const [health, setHealth] = useState({ state: 'checking', detail: 'checking', queued: 0, running: 0 });
  useEffect(() => {
    let live = true;
    const tick = () => api.health().then((h) => live && setHealth(h));
    tick();
    const t = setInterval(tick, POLL_MS);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);
  const queueTag =
    health.state === 'online' || health.state === 'degraded'
      ? health.running > 0
        ? ` · ${health.running} run`
        : health.queued > 0
          ? ` · ${health.queued} q`
          : ''
      : '';
  return (
    <span className={`pill pill-${health.state}`} id="runner-pill" data-state={health.state} title={health.detail} role="status">
      <span className="live-dot" aria-hidden="true" />
      <span className="tabular">runner {health.state}{queueTag}</span>
    </span>
  );
}

function ThemeButton() {
  const [theme, setTheme] = useState(getTheme());
  useEffect(() => {
    const on = (e) => setTheme(e.detail);
    window.addEventListener('proofyard-theme', on);
    return () => window.removeEventListener('proofyard-theme', on);
  }, []);
  return (
    <button
      type="button"
      id="theme-btn"
      className="icon-btn"
      aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
      onClick={() => setTheme(toggleTheme())}
    >
      {theme === 'light' ? <IconMoon className="hud-ico-sm" /> : <IconSun className="hud-ico-sm" />}
      <span>{theme === 'light' ? 'Dark' : 'Light'}</span>
    </button>
  );
}

export default function Topbar({ page }) {
  return (
    <header className="topbar" id="topbar">
      <div className="topbar-inner">
        <a className="brand" href={href('challenges')} id="brand-link">
          <span className="brand-mark" aria-hidden="true">&#x22A2;</span>
          <span className="brand-text">Proofyard</span>
        </a>
        <nav className="tabs" id="main-tabs" aria-label="Proofyard navigation">
          {TABS.map((t) => (
            <a key={t.page} className={`tab${page === t.page ? ' active' : ''}`} href={href(t.page)} data-nav={t.page} aria-current={page === t.page ? 'page' : undefined}>
              {t.label}
            </a>
          ))}
        </nav>
        <div className="topbar-right">
          <RunnerPill />
          <ThemeButton />
        </div>
      </div>
    </header>
  );
}

export function FixtureBanner() {
  const on = useSyncExternalStore(fixtureStore.subscribe, fixtureStore.getSnapshot, () => false);
  if (!on) return null;
  return (
    <div className="banner" role="note" id="fixture-banner">
      Fixture data. No backend is connected, and the signing key shown here is a public test key.
    </div>
  );
}
