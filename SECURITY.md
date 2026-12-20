# Security policy

Proofyard runs untrusted code (challenge submissions) inside rootless, network-less, CPU-only containers
and issues signed receipts for the results. We take escapes, verdict spoofing, receipt forgery, and
gate bypasses seriously.

## Reporting

Email security reports to security@ixxa.com, or open a private security advisory on this repository.
Please include a minimal reproduction. Do not open public issues for undisclosed vulnerabilities.

We aim to acknowledge reports within 72 hours.

## Scope

In scope:

- Sandbox escape or resource exhaustion on the verifier host.
- Any way to obtain a PASS receipt without satisfying a challenge's checks (spec, gate, or harness gaming).
- Receipt forgery: a receipt that verifies under the runner public key but was not produced by the runner.
- Authentication, rate limit, HMAC, or replay flaws in the web API and the runner transport.
- Stored XSS through challenge text or rendered logs.

Out of scope:

- Volumetric denial of service against the public host.
- Findings that need a leaked private key or leaked reference solution.

## Receipt trust model

A receipt carries `core_hash = sha256(JCS(core))` and `receipt_hash = sha256(JCS({core, core_hash, run}))`
and an Ed25519 signature over the 32 raw bytes of `receipt_hash`. Anyone can recompute the hashes and
check the signature against the published runner public key. The private key never leaves the verifier host.
