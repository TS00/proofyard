import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { tamperedCopy, verifyInBrowser } from '../lib/verify.js';
import { Hash } from './ui.jsx';
import { IconShield } from './Icons.jsx';

/** Interactive WebCrypto Ed25519 verification. `receipt` may be any untrusted JSON. */
export default function VerifyPanel({ receipt, allowTamper = true, autoVerify = false }) {
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState(null);

  const run = async (target, label) => {
    setBusy(true);
    setOut(null);
    try {
      const pem = await api.publicKey();
      const res = await verifyInBrowser(target, pem);
      setOut({ ...res, label });
    } catch (e) {
      setOut({ ok: false, label, fatal: e?.message ?? String(e), steps: [], errors: [] });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!autoVerify || !receipt) return;
    let live = true;
    setBusy(true);
    api
      .publicKey()
      .then((pem) => verifyInBrowser(receipt, pem))
      .then((res) => live && setOut({ ...res, label: 'receipt' }))
      .catch((e) => live && setOut({ ok: false, label: 'receipt', fatal: e?.message ?? String(e), steps: [], errors: [] }))
      .finally(() => live && setBusy(false));
    return () => {
      live = false;
    };
  }, [autoVerify, receipt]);

  return (
    <div className="verify">
      <div className="actions">
        <button type="button" className="btn btn-primary" id="verify-btn" disabled={busy || !receipt} onClick={() => run(receipt, 'receipt')}>
          <IconShield className="hud-ico-sm" />
          <span>{busy ? 'Verifying...' : 'Verify Signature (WebCrypto Ed25519)'}</span>
        </button>
        {allowTamper && (
          <button type="button" className="btn" id="tamper-btn" disabled={busy || !receipt?.core?.submission_sha256} onClick={() => run(tamperedCopy(receipt), 'tampered copy')}>
            Verify a tampered copy
          </button>
        )}
      </div>
      <p className="muted-sm verify-note">
        Fetches <code>keys/runner-ed25519.pub</code>, recomputes <code>core_hash</code> and <code>receipt_hash</code> from RFC 8785 JCS bytes, and verifies the Ed25519 signature locally in WebCrypto.
      </p>
      {out && (
        <div className={`result result-${out.ok ? 'pass' : 'fail'}`} id="verify-result" data-result={out.ok ? 'PASS' : 'FAIL'} role="status">
          <div className="result-head">
            <span className="result-badge-wrap">
              <span className="status-pip" aria-hidden="true" />
              <strong>{out.ok ? 'PASS' : 'FAIL'}</strong>
            </span>
            <span className="mono muted-sm">{out.ok ? 'CRYPTOGRAPHICALLY VERIFIED' : 'VERIFICATION FAILED'} · {out.label}</span>
          </div>
          {out.fatal && <p className="result-fatal">{out.fatal}</p>}
          <ul className="steps">
            {out.steps.map((s) => (
              <li key={s.id} data-step={s.id} data-state={s.state}>
                <span className={`step-mark step-${s.state}`}>{s.state === 'ok' ? 'OK' : s.state === 'fail' ? 'FAIL' : 'SKIP'}</span>
                <span className="step-label">{s.label}</span>
              </li>
            ))}
          </ul>
          {out.computedCore && (
            <dl className="kv kv-tight verify-hashes">
              <dt>Computed core_hash</dt><dd><Hash value={out.computedCore} full /></dd>
              <dt>Computed receipt_hash</dt><dd><Hash value={out.computedReceipt} full /></dd>
            </dl>
          )}
          {out.errors.length > 0 && (
            <ul className="errors">
              {out.errors.map((e, i) => <li key={i}><code>{e.code}</code> {e.message}</li>)}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
