import { useState } from 'react';
import { href } from '../router.js';
import { short } from '../format.js';
import { EngineIcon, IconCheck, IconCopy } from './Icons.jsx';

export function VerdictBadge({ verdict }) {
  const v = String(verdict || 'UNKNOWN').toUpperCase();
  const cls =
    v === 'PASS'
      ? 'ok'
      : v === 'FAIL'
        ? 'bad'
        : v === 'REJECTED'
          ? 'warn'
          : v === 'QUEUED' || v === 'RUNNING'
            ? 'queued'
            : 'dim';
  return (
    <span className={`badge badge-status badge-${cls}`} data-verdict={v}>
      <span className="status-pip" aria-hidden="true" />
      <span>{v}</span>
    </span>
  );
}

export function VerifierBadge({ verifier }) {
  return (
    <span className={`badge badge-tool badge-tool-${verifier.toLowerCase()}`}>
      <EngineIcon verifier={verifier} className="engine-ico" />
      <span>{verifier}</span>
    </span>
  );
}

export function DifficultyBadge({ difficulty }) {
  if (!difficulty) return null;
  return <span className={`badge badge-diff badge-diff-${difficulty.toLowerCase()}`}>{difficulty}</span>;
}

export function CopyButton({ text, label = 'Copy', className = '' }) {
  const [state, setState] = useState('idle');
  const copy = async (e) => {
    if (e) e.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
      setState('done');
    } catch {
      setState('failed');
    }
    setTimeout(() => setState('idle'), 1600);
  };
  return (
    <button type="button" className={`btn btn-sm btn-copy${state === 'done' ? ' is-copied' : ''}${className ? ` ${className}` : ''}`} onClick={copy}>
      {state === 'done' ? <IconCheck className="hud-ico-xs" /> : <IconCopy className="hud-ico-xs" />}
      <span>{state === 'done' ? 'Copied' : state === 'failed' ? 'Failed' : label}</span>
    </button>
  );
}

export function Hash({ value, full = false, copy = false, empty = 'n/a', chars = 10 }) {
  if (!value) return <span className="muted-sm">{empty}</span>;
  return (
    <span className={`hash${full ? ' hash-full' : ''}`}>
      <code className="mono tabular" title={value}>{full ? value : short(value, chars)}</code>
      {copy && <CopyButton text={value} />}
    </span>
  );
}

export function CodeBlock({ text, label, copy = true, id, compact = false }) {
  return (
    <div className={`codeblock${compact ? ' codeblock-compact' : ''}`}>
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

export function ReceiptLink({ hash, onInspect, compact = false }) {
  if (!hash) return <span className="muted-sm">n/a</span>;
  const label = compact ? `${hash.slice(0, 7)}…` : short(hash, 8);
  return (
    <span className="receipt-link-group">
      <a className="mono tabular receipt-hash-link" href={href('receipts', hash)} title={hash}>{label}</a>
      {onInspect && (
        <button
          type="button"
          className="btn-ghost-inspect"
          onClick={(e) => {
            e.preventDefault();
            onInspect(hash);
          }}
          aria-label={`Inspect receipt ${short(hash, 8)}`}
        >
          Inspect
        </button>
      )}
    </span>
  );
}

export function Loading({ what }) {
  return (
    <p className="state state-loading" role="status">
      <span className="loading-bar" aria-hidden="true" />
      <span>Loading {what}...</span>
    </p>
  );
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

export function PageHead({ title, kicker, children, crumb, actions }) {
  return (
    <header className="page-head">
      {crumb && <div className="crumb">{crumb}</div>}
      <div className="page-head-row">
        <div className="page-head-copy">
          {kicker && <div className="hud-kicker">{kicker}</div>}
          <h1>{title}</h1>
          {children && <p className="lede">{children}</p>}
        </div>
        {actions && <div className="page-head-actions">{actions}</div>}
      </div>
    </header>
  );
}
