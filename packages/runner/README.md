# @proofyard/runner

The sandboxed verifier runner. It runs as an unprivileged user (e.g. `ce`) on a dedicated Linux ARM64 host (such as a 4-vCPU / 8 GB RAM Ubuntu 24.04 VM) and drives this loop:

1. Long-poll the web server for a job.
2. Fetch each submitted file by SHA-256.
3. Run the challenge harness in rootless podman with no network and no devices.
4. Sign an Ed25519 receipt (`@proofyard/receipts`), chained to the previous one.
5. Post the receipt back.

It handles one job at a time, and only while the host has headroom.

```
proofyard-runner run                         claim, verify and sign jobs until SIGINT/SIGTERM
proofyard-runner selftest [--quick] [--challenge CE-001] [--json]
proofyard-runner check                       validate config, secrets and challenge pins (no network)
proofyard-runner pubkey                      print the signing public key hex and key id
proofyard-runner harness-hash <dir>          print harness_sha256 of a harness/ tree
```

Bootstrap a fresh Ubuntu 24.04 ARM64 VM as root with `sudo bash deploy/runner/bootstrap-ubuntu-arm64.sh`, build the verifier images as `ce` (`bash images/build.sh`), then deploy with `bash deploy/runner/push.sh ce@<runner-host>` (see the header of each script).

## Harness contract (S3 to S5)

Each challenge lives in `challenges/CE-NNN-<slug>/`:

| Path | Role |
| --- | --- |
| `challenge.json` | Pins, shallow-merged over the built-in defaults. The runner reads `id`, `version`, `image` or `image_repo` (may carry `@sha256:`), `image_digest`, `budget_s` or `timeout_s`, `allowlist` (strings or `{path, max_bytes}`), `has_native_step` and, optionally, `harness_sha256` |
| `harness/run` | Executable entry point. It is mounted read-only at `/harness` |
| `template/` | Starter files. The selftest expects them to FAIL, or whatever `template/expect.json` says |
| `gaming/` | Gaming attempts, in any of three layouts. (a) `gaming/<case>/expect.json` = `{"verdict": "REJECTED" \| "FAIL", "failed_check"?: "<id>", "reason_includes"?: "<text>"}`. (b) A top-level `gaming/manifest.json` with `cases[]` (`path`, `expected_verdict`, `expected_failing`, `expected_passing`, `expected_reason` or `expected_reason_substring`, `expected_failed_check`). (c) Per-case `gaming/<case>/manifest.json` with `base`, `edits`, `extra_files` and `expected{verdict, failed_checks, reason_contains, native}`, materialized by the challenge's `tools/materialize.mjs`. Cases that break the file layout (extra files, oversize, NUL, invalid UTF-8) run straight through the container gate |

The private reference solution lives in `proofyard-refs` at `challenges/CE-NNN/reference/`. The selftest expects it to PASS twice with an identical `core_hash`. Private gaming cases in `proofyard-refs/challenges/CE-NNN/gaming-private/` run as `private/<id>`.

**Phase 1 (verify).**
- Container command: `/harness/run verify`.
- The submission is at `/submission`, read-only and laid out by allowlisted path.
- `/work` (1 GiB, exec) and `/tmp` (512 MiB) are writable tmpfs; `/out` is writable.
- The harness writes `/out/result.json`:

```json
{ "verdict": "PASS", "reason": "optional, at most 256 chars",
  "toolchain": { "kani": "0.68.0", "cbmc": "6.11.0", "rustc": "1.100.1" },
  "checks": [{ "id": "gate", "ok": true }, { "id": "model_equiv_n4", "ok": true }],
  "metric": { "unsafe_blocks": 3 } }
```

`verdict` is `PASS`, `FAIL` or `REJECTED`. The runner enforces these rules:
- `checks` holds 1 to 40 unique slug ids, and the ids `budget` and `runner` are reserved.
- `toolchain` holds 1 to 16 slug keys with string values.
- `metric` values are non-negative safe integers.
- Unknown keys are ignored.

A harness PASS with any failing check, or a FAIL with every check ok, is recorded as FAIL plus `{id: "runner", ok: false}`.

**Phase 2 (native).** This phase runs only when `has_native_step` is true and phase 1 passed.
- It runs in a fresh container with a fresh `/out`, `-e PROOFYARD_NONCE=<32 hex>`, and `/harness/run native`.
- Its wall cap is whatever is left of `timeout_s`.
- It writes `/out/native-result.json` = `{"ok": bool, "checks": [{id, ok}], "nonce": "<PROOFYARD_NONCE>"}`.
- The nonce must match, `ok` must equal "every check ok", and check ids must not repeat phase 1 ids.

This phase executes submission code natively, so it can contribute checks only. The verdict, toolchain, metric and reason always come from phase 1.

**Runner-appended checks.**
- A container that exceeds its cap (podman `--timeout` exit 255 near the cap, OOM 137, or the watchdog) adds `{id: "budget", ok: false}`.
- A crash, a missing or invalid result file, a symlinked result file or a nonce mismatch adds `{id: "runner", ok: false}`.
- Either way the verdict is FAIL, and the toolchain falls back to the pins in `deploy/runner/images.json`.
- Podman or image failures (exit 125 to 127) produce no receipt. They are reported as retryable errors.

**Kani 0.68 note (S2).** Use `--output-format=terse` together with `--jobs 4`.

**`harness_sha256`** is `sha256_hex(JCS({"files": {"<relpath>": sha256_hex(bytes)}}))` over every regular file under `harness/`, with paths relative to `harness/` and separated by `/`. This is the same construction as `submission_sha256`. Symlinks and special files are refused. Print the value with `proofyard-runner harness-hash challenges/CE-001-ringbuf-repair/harness`. When `challenge.json` pins a value, the runner refuses to start the challenge until the tree matches it. The runner also recomputes the hash before every job.

A challenge is `pending` (never claimed) when any of these hold:
- it has no image digest;
- `harness/run` is missing or not executable;
- its pinned hash does not match the tree.

`proofyard-runner check` lists the status of every challenge.

## Sandbox

Every container is started with exactly these flags (`src/sandbox.js`, asserted in `test/sandbox.test.js`):

```
podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges --read-only
  --tmpfs /work:rw,exec,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777
  --memory=6g --memory-swap=6g --cpus=4 --cpuset-cpus=0-3 --pids-limit=512
  --ulimit nofile=1024:1024 --ulimit fsize=268435456 --timeout=<timeout_s> --user 1000:1000
  -e LC_ALL=C -e TZ=UTC -e SOURCE_DATE_EPOCH=0 -e CARGO_NET_OFFLINE=true [-e PROOFYARD_NONCE=<hex>]
  -v <harness>:/harness:ro -v <job>/sub:/submission:ro -v <job>/out-<phase>:/out:rw
  --name=proofyard-<id>-<phase>-<16 hex> localhost/proofyard-<tool>@sha256:<digest> /harness/run <phase>
```

The flags never include `--device`, `--gpus`, CDI, `--privileged`, added capabilities, secrets or extra mounts.

Podman's own environment contains only `PATH`, `HOME`, the user and XDG variables, the D-Bus address and `LC_ALL=C`; nothing `PROOFYARD_*` reaches it.

Container uid 1000 maps to a subuid, so file ownership is handled explicitly:
- `/out` is handed over with `podman unshare chown 1000:1000` before each run.
- Result files are reclaimed with `chown -h`, which never follows a link.
- Results are read with `O_NOFOLLOW` and capped at 64 KiB.
- Job directories are removed with `podman unshare rm -rf`.

Submission paths are validated:
- each segment matches `[A-Za-z0-9_][A-Za-z0-9._-]{0,63}`;
- depth is at most 4 and the path is at most 128 bytes;
- the path must be on the allowlist;
- contents must be UTF-8 without NUL;
- files are written with `O_EXCL|O_NOFOLLOW`.

The server cannot choose the image, digest, harness or limits. A claim whose challenge version or pins disagree with the local pins is refused as an error, and nothing runs.

## Wire protocol (packages/web/server README, "Runner endpoints")

Every request is signed:
- Headers: `x-py-timestamp`, `x-py-nonce` (32 hex, fresh per attempt) and `x-py-signature`.
- The signature is lowercase hex `HMAC-SHA256(secret, METHOD\nrequest-target\ntimestamp\nnonce\nsha256_hex(body))`.
- `request-target` includes `BASE_PATH`, for example `/proofyard/internal/v1/claim`.

| Call | Runner behaviour |
| --- | --- |
| `POST claim {runner_id, wait_s: 25}` | 204 means idle. A job is validated field by field |
| `GET blobs/<sha256>` | Read up to the claimed size; the SHA-256 is checked. The files must re-hash to `submission_sha256` |
| `POST heartbeat` | Every 30 s with `version`, `busy`, `job_id` (extends the lease), `selftest_ok`, `selftest_at` and `host` (`mem_available_bytes`, `psi_some_avg10`, `guard_ok`, `jobs`, `uptime_s`) |
| `POST complete {runner_id, job_id, receipt, log}` | See the receipt delivery list below |
| `POST complete {runner_id, job_id, error, retryable}` | Used for runner-side refusals and infra failures |

Receipt delivery works like this:
- `run.prev_receipt_hash` is the claim's `chain_head`.
- The log is capped below 100000 bytes, and `run.log_sha256` is the SHA-256 of the log string sent.
- The receipt goes into `state/outbox/` before it is sent.
- On 409 `chain_mismatch` the runner re-signs onto `details.chain_head` and retries.
- A `{duplicate: true}` response counts as delivered.
- Permanent refusals (`invalid_receipt`, `receipt_binding_mismatch`, `log_hash_mismatch`, `log_too_large`, `not_claimed`, `receipt_exists`) move the entry to `state/dead-letter/`.
- Network errors and 5xx keep the entry in the outbox, and no new job is claimed until it is delivered.

Delivered receipts are appended to `state/receipts.jsonl` (0600, fsync). Its last entry must verify against the signing key at startup.

Requests use https only (http is allowed for loopback or with `PROOFYARD_ALLOW_HTTP=1`) and refuse redirects. Retries use jittered exponential backoff and are signed again on every attempt.

## Host guard

Before each claim the runner reads `/proc/meminfo` and `/proc/pressure/memory`. It backs off exponentially, from 15 s up to 5 min, when either of these holds:
- `MemAvailable` is below 4 GiB (configurable via `guard.min_mem_available_gib` / `PROOFYARD_MIN_MEM_AVAILABLE_GIB`);
- memory PSI `some avg10` is 10 or more.

It also backs off when either file is unreadable.

## Configuration

The config file is `PROOFYARD_CONFIG` (`~/.config/proofyard/runner.json`, see `deploy/runner/runner.json.example`). Every value can be overridden by an environment variable:

| Variable | Default |
| --- | --- |
| `PROOFYARD_API_BASE` | `https://lab.ixxa.com/proofyard` |
| `PROOFYARD_RUNNER_ID` | `<short hostname>/<user>` |
| `PROOFYARD_HMAC_SECRET_FILE` | `~/.config/proofyard/hmac.secret` (0600, at least 32 bytes) |
| `PROOFYARD_SIGNING_KEY` | `~/.config/proofyard/private.pem` (0600, Ed25519 PKCS#8, owned by the runner user) |
| `PROOFYARD_STATE_DIR` | `~/.local/state/proofyard-runner` |
| `PROOFYARD_CHALLENGES_DIR`, `PROOFYARD_IMAGES_FILE` | `challenges/` and `deploy/runner/images.json` in the release |
| `PROOFYARD_REFS_DIR` | `~/proofyard-refs` |
| `PROOFYARD_PODMAN` | `podman` |
| `PROOFYARD_CPUSET_CPUS` | `0-3` (Linux cpuset list; also `cpuset_cpus` in `runner.json`) |
| `PROOFYARD_MIN_MEM_AVAILABLE_GIB`, `PROOFYARD_MAX_PSI_SOME_AVG10` | `4`, `10` |
| `PROOFYARD_MEMINFO_PATH`, `PROOFYARD_PSI_PATH` | `/proc/meminfo`, `/proc/pressure/memory` |
| `PROOFYARD_LOG_LEVEL` | `info` (JSON lines on stderr) |

## Selftest

`proofyard-runner selftest` uses the same flags as jobs. It writes `state/selftest.json`, which the heartbeat reports as `selftest_ok`. It checks three things:

- **Posture, per image.**
  - Identity and privileges: uid and gid 1000, CapEff 0 and NoNewPrivs 1.
  - Devices and network: no `/dev/nvidia*` or `/dev/dri`, only `lo`, and outbound TCP blocked.
  - Limits: cgroup memory 6 GiB, swap 0, 512 pids, `cpu.max 400000 100000`, cpuset matching `cpuset_cpus` (default `0-3`), nofile 1024.
  - Filesystem: read-only root and mounts, with writable `/work`, `/tmp` and `/out`.
  - Environment: no secret-looking variables.
- **Caps.** The memory, pids, wall-time and file-size limits actually trigger.
- **Matrix.** The template, the reference (twice, checking determinism) and every gaming case get their expected verdicts.

`--quick` skips the matrix. The runner lock prevents a selftest from overlapping a live `run`.

## Tests

`npm test --workspace @proofyard/runner` runs everything on any Linux host, with no podman needed:
- a mock web server that implements the S7 contract;
- a mock container driver;
- a fake `podman` binary;
- a dry run of the remote half of `deploy/runner/push.sh` in a throwaway `$HOME`.
