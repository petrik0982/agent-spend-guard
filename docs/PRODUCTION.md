# Production deployment requirements

This is an operator design and acceptance guide, not a production approval. Use isolated staging until an
independent reviewer has signed off the exact candidate, host and configuration.

| Control | Local development | Isolated staging | High-risk production candidate |
| --- | --- | --- | --- |
| Funds | no funds or testnet tokens | isolated testnet KMS key | dedicated capped wallet; independent approval |
| Identity | local fixture | scoped temporary IAM credentials, mTLS + bearer | workload roles, least privilege, separate operators, revocation drills |
| Storage | memory / disposable SQLite | local persistent SQLite, FULL WAL, capacity alarm | measured durable local volume; independent restore anchor; no NFS |
| Audit | fixture | keyed JSONL, isolated collector and checkpoints | protected off-host retention and monitored delivery; demonstrate abort/recovery |
| Network | loopback | private signer listener, deny public ingress | private network, restricted egress, independent RPC, no shared agent credentials |
| Disaster recovery | tests | isolated restore drills | agreed RPO/RTO, independent checkpoint steward; rehearsed maintenance and resume |
| Release | unit tests | exact-candidate CI, scan, load, external integration | independent audit and documented explicit authorization |

Requirements: a single logical wallet authority, one coherent ledger; separate signer and agent;
non-root immutable container or hardened runtime; secrets mounted read-only; no root AWS credentials;
key ARN and address pinned; separate IAM admin and signer identities, KMS only for the required key.
A host compromise that enables direct Sign is outside the application boundary. Do not mount the Docker
socket, share the signer role with agents, or expose the signer publicly. Protect the audit key and external
checkpoint credentials separately. Use the exact-image scan, readiness/liveness probes, disk-capacity alarms,
time synchronization with alerting, and independently review CloudTrail. An unavailable dependency must
not cause automatic release of uncertain liabilities.

Before deployment: choose workload SLO and storage headroom, run [scale tests](AUDIT3-SCALING.md),
[recovery](RECOVERY.md), [testnet qualification](TESTNET-QUALIFICATION.md), and
[release gates](RELEASE-QUALIFICATION.md). For a programmatic KMS signer see [AWS KMS](AWS-KMS.md);
the stock CLI does not acquire an AWS role or manage a PKI. Use a dedicated composition root with injected
client. Do not use the test-only CLI subprocess wrapper as an unreviewed production transport.

### Independent RPC reconciliation (P14)

For a guard configured to refund expired unused authorizations, use
`independentFinalizedChainVerifier(network => [providerA, providerB])` with two separately operated clients.
Both must report the expected chain and the same hash/timestamp at the lower shared finalized height;
both must agree on the nonce state, with canonical and finality rechecks after the read. Disagreement,
unavailability or timeout is unknown, never a refund. An unused observation is actionable only when the
shared finalized timestamp is strictly beyond expiry plus grace. Two endpoints on the same infrastructure
are not independent; the verifier cannot establish provider ownership, detect coordinated false data,
or cancel a transport already in flight. Configure transport timeouts, restricted egress and independent
chain checks. Generated mock reorg/outage tests are not a live multi-provider qualification.

### Certificate-to-principal binding and rotation (P15)

In addition to CA validation and bearer tokens, optionally configure `tls.clientPins` as a map of
`agent:<id>` or `role:<admin|halt|stats>` to 1–4 SHA-256 leaf certificate fingerprints (64 hex
characters, no colons). Every protected route then requires both the matching bearer token and the
authorized TLS peer's exact leaf. Unlisted principals are denied. The parser rejects sharing a pin
between identities; no forwarded certificate header is trusted. Readiness and liveness still expose
only their minimal status over the mTLS transport. In JSON configuration, add
`tls.clientCrlFile` (optional PEM CRL) with `tls.clientCaFile`. Programmatic configuration accepts
`clientCrl`. Use an external managed CA/PKI; do not use shipped test fixture keys.

Rotate while halted: stage the replacement certificate and pin alongside the old one, verify the
new credential on an isolated listener, cut over, then remove the old pin and restart all listeners
so old connections and TLS sessions are closed. For compromise, halt signing and close the old
listeners immediately, refresh CRL and pins, rotate bearer tokens, and independently verify denial
before resumption. Revocation is not instantaneous across running processes; automation belongs
to the deployment PKI and orchestrator, and must be qualified there. Existing CA-only configurations
retain their prior behavior; high-risk deployments should opt into binding. No automatic issuance,
live CRL download or CA rotation service is supplied by the library.
