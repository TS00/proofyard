// Shared lab theme sync, same contract as the other lab apps:
//  - lab_theme in localStorage ("light" or "dark")
//  - the hub posts {type: "lab-theme", theme}; accepted only from our direct parent, same origin
//  - storage events from sibling tabs and frames
//  - html.in-iframe (set by public/theme-boot.js) hides the brand and the theme button in CSS
const THEME_KEY = 'lab_theme';

export const getTheme = () => (document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark');

export function applyTheme(theme, persist = false) {
  const next = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  if (persist) {
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      /* storage can be blocked (private mode, sandboxed frame) */
    }
  }
  window.dispatchEvent(new CustomEvent('proofyard-theme', { detail: next }));
  return next;
}

export function toggleTheme() {
  return applyTheme(getTheme() === 'light' ? 'dark' : 'light', true);
}

export function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem(THEME_KEY);
  } catch {
    /* ignore */
  }
  applyTheme(saved === 'light' ? 'light' : 'dark', false);

  const onMessage = (e) => {
    const d = e.data;
    if (!d || d.type !== 'lab-theme' || (d.theme !== 'light' && d.theme !== 'dark')) return;
    if (window.parent === window || e.source !== window.parent || e.origin !== window.location.origin) return;
    applyTheme(d.theme, false);
  };
  const onStorage = (e) => {
    if (e.key === THEME_KEY) applyTheme(e.newValue === 'light' ? 'light' : 'dark', false);
  };
  window.addEventListener('message', onMessage);
  window.addEventListener('storage', onStorage);
  return () => {
    window.removeEventListener('message', onMessage);
    window.removeEventListener('storage', onStorage);
  };
}
