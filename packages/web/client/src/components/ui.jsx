import { useState } from 'react';
import { href } from '../router.js';
import { short } from '../format.js';

export function VerdictBadge({ verdict }) {
  const cls = verdict === 'PASS' ? 'ok' : verdict === 'FAIL' ? 'bad' : verdict === 'REJECTED' ? 'warn' : 'dim';
  return <span className={`badge badge-${cls}`} data-verdict={verdict}>{verdict}</span>;
}

export function VerifierBadge({ verifier }) {
  return <span className={`badge badge-tool badge-tool-${verifier.toLowerCase()}`}>{verifier}</span>;
}

export function DifficultyBadge({ difficulty }) {
  if (!difficulty) return null;
  return <span className={`badge badge-diff badge-diff-${difficulty.toLowerCase()}`}>{difficulty}</span>;
}

export function CopyButton({ text, label = 'Copy' }) {
  const [state, setState] = useState('idle');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState('done');
    } catch {
      setState('failed');
    }
    setTimeout(() => setState('idle'), 1600);
  };
  return (
    <button type="button" className="btn btn-sm" onClick={copy}>
      {state === 'done' ? 'Copied' : state === 'failed' ? 'Copy failed' : label}
    </button>
  );
}

export function Hash({ value, full = false, copy = false, empty = 'n/a' }) {
  if (!value) return <span className="muted-sm">{empty}</span>;
  return (
    <span className="hash">
      <code className="mono" title={value}>{full ? value : short(value)}</code>
      {copy && <CopyButton text={value} />}
    </span>
  );
}

export function CodeBlock({ text, label, copy = true, id }) {
  return (
    <div className="codeblock">
      {(label || copy) && (
        <div className="codeblock-bar">
          <span className="codeblock-label">{label}</span>
          {copy && <CopyButton text={text} />}
        </div>
      )}
      <pre className="codeblock-pre" id={id} tabIndex={0}>{text}</pre>
    </div>
  );
}

export function ReceiptLink({ hash }) {
  if (!hash) return <span className="muted-sm">n/a</span>;
  return <a className="mono" href={href('receipts', hash)}>{short(hash, 8)}</a>;
}

export function Loading({ what }) {
  return <p className="state" role="status">Loading {what}...</p>;
}

export function ErrorState({ error, what }) {
  return (
    <div className="state state-error" role="alert">
      <strong>Could not load {what}.</strong> {error?.message ?? 'Unknown error'}
    </div>
  );
}

export function Empty({ children }) {
  return <p className="state">{children}</p>;
}

export function PageHead({ title, children, crumb }) {
  return (
    <header className="page-head">
      {crumb && <div className="crumb">{crumb}</div>}
      <h1>{title}</h1>
      {children && <p className="lede">{children}</p>}
    </header>
  );
}
