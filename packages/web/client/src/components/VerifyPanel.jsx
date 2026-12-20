import { useState } from 'react';
import { api } from '../api.js';
import { tamperedCopy, verifyInBrowser } from '../lib/verify.js';
import { Hash } from './ui.jsx';

/** Interactive WebCrypto Ed25519 verification. `receipt` may be any untrusted JSON. */
export default function VerifyPanel({ receipt, allowTamper = true }) {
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

  return (
    <div className="verify">
      <div className="actions">
        <button type="button" className="btn btn-primary" id="verify-btn" disabled={busy || !receipt} onClick={() => run(receipt, 'receipt')}>
          {busy ? 'Verifying...' : 'Verify Signature (WebCrypto Ed25519)'}
        </button>
        {allowTamper && (
          <button type="button" className="btn" id="tamper-btn" disabled={busy || !receipt?.core?.submission_sha256} onClick={() => run(tamperedCopy(receipt), 'tampered copy')}>
            Verify a tampered copy
          </button>
        )}
      </div>
      <p className="muted-sm">
        Fetches <code>keys/runner-ed25519.pub</code>, recomputes both hashes from the canonical JSON, and checks the signature in this browser. Nothing is sent anywhere.
      </p>
      {out && (
        <div className={`result result-${out.ok ? 'pass' : 'fail'}`} id="verify-result" data-result={out.ok ? 'PASS' : 'FAIL'} role="status">
          <div className="result-head">
            <strong>{out.ok ? 'PASS' : 'FAIL'}</strong>
            <span className="muted-sm">{out.label}</span>
          </div>
          {out.fatal && <p>{out.fatal}</p>}
          <ul className="steps">
            {out.steps.map((s) => (
              <li key={s.id} data-step={s.id} data-state={s.state}>
                <span className={`step-mark step-${s.state}`}>{s.state === 'ok' ? 'OK' : s.state === 'fail' ? 'FAIL' : 'SKIP'}</span> {s.label}
              </li>
            ))}
          </ul>
          {out.computedCore && (
            <dl className="kv kv-tight">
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
