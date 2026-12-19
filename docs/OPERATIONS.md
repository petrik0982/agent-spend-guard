# Operator runbook — testnet acceptance

**Status: pre-1.0, testnet/mocks only.** This is a candidate for a developer-operated staging environment, not an
authorization to put real funds on the signer. Do not use a real wallet, production credentials or a live payment API for
the offline acceptance procedure.

## 1. Local acceptance (no key or credentials required)

From the checked out candidate branch on your local Docker host:

```sh
git status --short
docker compose config
docker compose run --rm --build acceptance
docker build --target test .
docker build --target signer -t asg-signer:acceptance .
```

The new acceptance service builds the ordinary dev image and runs typecheck, build, the full coverage-gated test suite,
mock attack scenarios and focused security mutants. It has no external network once the image is built. The initial
image and dependency installation need registry access. In Docker, the tracked-file hygiene tests may skip (no .git);
run `npm ci && npm run typecheck && npm test` in the Git checkout too. The mock attack table should match
docs/ATTACKS.md; run `npm run attacks -- --md && git diff --exit-code docs/ATTACKS.md` in the checkout.
Do not proceed if any command fails. Preserve the first failure log, Node version, Docker version and commit SHA.

For local non-Docker checks:

```sh
npm ci
npm run tools:install
npm run lint
npm run format:check
npm run typecheck
npm run build
FC_SEED=20261219 FC_RUNS=300 npm run coverage
npm run attacks
npm run test:security-mutations
npm audit --audit-level=high
```

Repeat full Stryker runs against the exact candidate after the quick checks. See CONTRIBUTING.md and MUTATION-LEDGER.md.
An unchanged historical percentage is not a current measurement. Package installation in a clean consumer, supported
Node 22.13/22/24 CI, container scan, Docker liveness/TLS configuration, and independent review remain release gates.

## 2. Staging signer configuration checklist

- Testnet-only key with a small expendable balance; no mainnet acknowledgement flag. Keep key outside the agent's files,
  environment and process. Never pass private keys or tokens in chat, commit them, or share logs containing them.
- Explicit allowed payees/assets and conservative per-payment/day/lifetime/rate limits for **every agent**. Compare the sum
  of all agents' budgets to the wallet exposure; a global wallet ceiling is not implemented.
- Persistent local SQLite volume, dedicated audit file per signer instance, secret random HMAC audit key, external
  append-only storage for audit copies and periodic independently retained heads. Keep the signer's database, audit and
  policy generation together; do not let two processes write the same audit file.
- Run unprivileged, no capabilities, read-only root, restricted filesystem and network egress, access-controlled STOP
  path on persistent volume. Keep agent unable to read signer volume or admin tokens. On Linux confirm permissions for
  the container UID (1000 in the supplied image). Ensure Docker logs cannot expose secrets and have quotas.
- Use TLS with verified CA and mTLS for a remote signer (no disabled certificate verification); restrict the ingress even
  with TLS. Static bearer tokens require least-privilege roles; rotate by adding new hash, restart, switch client, remove
  old hash, restart, confirm rejection of the old token. Do not grant halt-only automation resume privileges.
- For TLS deployments override the supplied image's default plaintext loopback healthcheck with a certificate-verifying
  TLS probe suitable for your environment. Do not switch TLS off to make the probe green.

## 3. Probes and incident response

`GET /healthz` is liveness, 200 means the HTTP process answered. `GET /readyz` reports 200 when the stop state can be
read and no halt is in effect, or 503 otherwise. Neither probes key-provider availability, audit durability, chain
finality, remaining budget or a successful signing path. Both return no private details. Monitor readiness independently
of liveness: an intentional halt must not trigger an endless restart loop. Use the authenticated `/v1/stats` route
and audit reports for budgets; monitor error/denial rates, volume growth, time sync, disk space and startup failures.
Metrics, tracing and automated alerts still need implementation.

1. Halt using the narrow halt role or the persisted STOP file. Confirm readiness is 503 and new requests are refused.
2. Isolate affected agent/network. Treat outstanding authorizations as spendable until they cannot settle. A halt cannot
   revoke previously delivered signatures. Rotate compromised credentials; if the key may be compromised use a new wallet.
3. Preserve the database, WAL, audit logs (including rotated files), known audit heads, exact image and policy generation,
   and timestamps. Do not edit rows, truncate a log, reset counters or copy an old database over the live one.
4. Investigate from read-only copies. Verify hash chain and saved head with AuditLog.verifyFile/verifyRotated, and reconcile
   independently with a trusted chain source. For a torn tail use the documented AuditLog.repairTail only on a copy first.
5. Restore logging and check filesystem capacity. Do not resume if the historical budget is uncertain. Resume must
   first record an audit event and may fail; keep halted until diagnosis and explicit human approval.
6. Use a fresh throwaway staging environment to rehearse recovery before touching a retained instance.

## 4. Backup and restore (open gate)

Do not promise a simple file copy while SQLite is live. Stop admissions and stop the service, or use an SQLite-aware
consistent snapshot procedure, including WAL handling. Save a verified audit head externally together with the snapshot
and policy version. A restore to an older state can resurrect already spent budget/nonces; hold the restored signer
offline and compare all authorization and on-chain history against external evidence before allowing any key use.
If history is incomplete, remain halted and rotate to a fresh wallet after reconciliation. No tested rollback-detection
protocol, automated restore or production disaster-recovery guarantee is provided yet.

## 5. Requirement exploration and retention

Run `npm run test:specification` before reviewing a change to an economic or security guarantee. For extended replay
use the seed/path instructions in [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md). Review model-level counterexamples
with the owner separately from implementation regressions. A passing suite does not resolve the stronger product
guarantees. For guard SQLite pruning, retain at least the configured duplicate window as well as the minimum two-day
retention; never prune signer history as a retention policy. Dashboard amounts track admission windows, not actual
settlement-time debits. External provider timeouts with uncertain signing outcomes require investigation, not an
assumption that nothing was signed.
