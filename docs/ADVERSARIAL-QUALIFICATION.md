# Adversarial qualification (P19–P30)

The independent contract and test harness do not authorize release. Use only owned disposable
loopback services, synthetic keys, separate testnet KMS and allocated testnet balances. No mainnet,
no public-service flood, no destructive fault on the operator's real disk. The external P31
assessment requires a separate reviewer and written deployment scope.

| Claim | Preconditions | Existing evidence | Next evidence |
| --- | --- | --- | --- |
| Admission conserves budgets | one authoritative ledger/wallet, reliable time | specification, concurrent budget, projection | exposure and compound schedules |
| Only allowed typed data reach provider | supported exact domain/registry, authorized caller | parsing, KMS, role tests | independent digest and lifecycle |
| Revoked identities cannot admit new work | coherent deployment and credentials | role, pins, epoch | generation/fencing |
| No false refunds | independently trusted finalized chain | chain reconciliation | contradictory/stale observations |
| Crash/rollback does not silently forget liability | pinned external checkpoint, supported local storage | recovery bundle | boundary and external evidence tests |
| Evidence can detect a substituted history | independent collector/anchor not compromised | keyed audit, outbox, structural gate | independent observer and negative controls |
| Legitimate traffic remains possible | defined load, bounded dependencies | positive control, benchmarks | live loopback saturation and measurements |

For each branch: red witness or existing positive/negative proof, smallest justified change,
focused regression, exact SHA evidence. Final candidate: full CI, specification, mutations,
container runtime/scan, scale, owner Docker, live KMS/testnet and manual review. Results from
different SHAs must remain distinct. Never treat an absent evidence item as a passing test.

P19 baseline: P18.2 (see SECURITY-ASSURANCE). Stale historic assertions are not release evidence.

## P20 optional conservative settlement window

Programmatic signer option `conservativeSettlementWindow: true` requires a durable store and
wallet policy. It adds a conservative per-asset check against the wallet daily budget:
signed/settled rows count until their last possible validity plus one day, unresolved and
missing-validity rows remain charged. This is not a blockchain settlement report, a priced USD
cap, or a guarantee against external signers. All history must be retained, clocks trustworthy;
the option is sticky on the ledger. No pruning or downgrade. This reference source-row scan is
opt-in, intentionally not the default optimized admission path; measure before large deployments.

## P21 coordinated policy generation

Programmatic durable signer `policyGeneration` (positive integer) pins the resolved agent
policies, role/agent hashes, wallet fingerprint and admission controls. Same generation must
have the same configuration fingerprint; higher generation requires the durable halt latch;
old, absent and divergent generations cannot resume or admit. Stop all listeners before planned
rotation (TLS pins/CRL remain listener configuration); old released signatures are not revoked.
A failed higher-generation startup may leave the ledger fenced and halted: inspect rather than
lowering the generation. This is local shared-ledger coordination, not distributed PKI.

## P22 operation lifecycle

A halt/resume during a human approval invalidates the old attempt, even if the new state is
running. Reservation rechecks the epoch and latch transactionally. SDK after-creation matching
includes the resource URL as well as payment requirements. Strict signer rechecks validity
before key invocation and before returning a signature; expiration after provider success
withholds it without refunding the liability. Human approval remains a guard-side feature;
a compromised agent cannot self-approve a strict signer payment. Trusted independent approval
and business-task/body/nonce binding beyond the accepted SDK contract require a separate
application authority; not claimed by this patch.

## P23 actual socket boundary

Run `npx vitest run test/pentest/network.test.ts`. Both HTTP services bind only to loopback
and use a synthetic header. A plain-fetch negative control must actually reach the second
origin, while guarded paid redirect must not. This tests real transport, not a mocked fetch.
Unpaid fetch, DNS rebinding, proxies and a compromised agent's raw network access still require
deployment egress rules. Do not claim hostname allowlisting is a socket-level firewall. On the
staging host separately restrict to approved destinations at the transport/network boundary,
test a controlled DNS record change against private-address stand-ins and verify actual socket
peer and certificate; no probing external targets or real metadata addresses.

## P24 independent signing digest

The KMS cryptographic fixture computes the EIP-712 domain and struct hashes from ABI fields,
then hashes the EIP-191 prefix and both hashes; it does not use the signer's parser or
hashTypedData helper for its expected digest. It still uses the same underlying cryptographic
library primitives, not an independently certified cryptographic implementation.
Real AWS role, disable/enable, CloudTrail and testnet acceptance remain owner staging gates:
follow AWS-KMS.md with a dedicated isolated key, distinct credentials and bounded test spend.
No cloud credentials are required for the local campaign.

## P26 crash and clock

The existing crash worker now stops on three deterministic barriers (write-ahead intent,
provider entry, persisted signature confirmation). SIGKILL and reopen must retain both nonce
and cap. This is real process death on disposable SQLite, not physical power-loss evidence.
Optional `maxRestartClockGapMs` refuses startup if wall time regresses or exceeds the configured
maximum gap since the last persisted admission clock floor (including legitimate long idle).
It is a conservative operator check, not trusted external time. Configure it with a coherent
policy generation; if it trips, verify time, stop all processes and document an operator-approved
configuration change, never silently edit the floor. Physical power/storage faults and RPO
beyond the last independent anchor still require staging qualification.

## P27 finalized freshness

Independent RPC verifier optionally accepts a third argument `{maxFinalizedAgeMs, now?}`.
Both agreeing at an excessively old or future common block still yields unknown. A finalized
head retreat or same-height change during verification fails closed even above the common height.
Choose age tolerance for the actual network/finality behavior and monitor lag; do not reduce
finality to a head confirmation count. Nonce used does not independently prove the exact
transfer amount or distinguish cancellation on all contracts: qualification must check actual
receipts, expected token logs and isolated balances. Common-mode dishonest RPCs remain a risk.

## P28 bounded authentication traffic and operator observation

The HTTP signer applies an absolute authenticated body deadline, independent of Node's
periodic server request timeout checks. `maxBodyReadMs` defaults to 10000; expired bodies get
408 and release the signing slot without invoking the provider. Programmatic `server.metrics()`
reports bounded-cardinality counters and current inflight count (no credentials, no public endpoint).
The loopback saturation test keeps a valid-auth body unfinished, verifies 429 for a competing
request, successful halt, timeout and legitimate use after resume. This is not a load SLO;
run the scale qualification on actual hardware and measure event-loop/DB busy and control latency.

## P25 independent receipt collector

The example collector has its own SQLite store and Ed25519 signing key, pins the stream, commits
the batch before issuing a signed receipt, and verifies exact prefix and conflicting retry.
The sender verifies the pinned public key before acknowledging delivery. The test loses the
first acknowledgement, restarts the collector, restores an actual earlier same-stream source
snapshot, and removes pending evidence in a disposable copy. The quiesced source inspection is
limited to cursor/pending-prefix consistency, not full reconstruction of every acknowledged
financial row. This is a local reference protocol, not a deployed remote immutable audit service.

## P29 composed state exploration

A generated independent ledger oracle combines halt/resume, restart, credential-generation
rotations, nonce reuse, provider ambiguity and budget exhaustion; it checks admitted calls,
durable row states and continued legitimate use. The composed SQLite campaign is capped at
160 histories per invocation to keep ordinary CI bounded; use different FC_SEED values for
more exploration. Existing broader specification campaigns continue to honor FC_RUNS.
The new production modules are included in the full Stryker signer-service inventory, without
relaxing the measured baseline. Targeted mutations supplement that campaign, not replace it.

## P30 exact-candidate release evidence

The audit4 release branch triggers CI, CodeQL, secrets, container scanning, full mutation and
scale workflows. Dispatch specification exploration for the same SHA. The package job now
retains the actual tested tarball, its source commit and SHA-256. This is a digest manifest,
not a signed attestation or proof of an uncompromised builder. Verify the exact build/scan and
mutation artifacts before merging. Run `npm run test:pentest` on an isolated host or Docker
acceptance container; external staging pentesting is a separate gate. Real AWS and Base Sepolia
results from previous candidates demonstrate those candidates only. Record fresh results with
the new SHA and keep secrets, keys, private audit logs and unredacted infrastructure out of Git.

The independent reviewer must assess the actual signer deployment and privilege boundaries,
not only the code. No P19–P30 result grants mainnet or commercial deployment authorization.

## Status of the broader audit backlog

This candidate contains the software and isolated test increments. The following remaining
scope is not marked complete merely by a green regression. P31 is not an internal test suite.

| Stage | Implemented / exercised locally | Remaining acceptance or work |
| --- | --- | --- |
| P19 | Baseline and claims/assumptions table | Download raw P18.2 artifacts independently; full audit-item-to-evidence mapping |
| P20 | Conservative optional wallet exposure and delayed-settlement model | Separate economics/fees and real settlement, retained-history verification and opt-in performance |
| P21 | Generation across durable store, stale credentials, halt and pending result | Old binary/deployment fencing, PKI sessions and cluster revocation SLA |
| P22 | Approval epoch, resource/requirements correlation, validity | Independent trusted approver and complete method/body/business-operation binding if required |
| P23 | Real loopback paid cross-origin containment | DNS/peer/proxy and egress segmentation on isolated deployment |
| P24 | Independent expected digest | Dedicated real KMS, IAM denial, deadline, disable/re-enable, CloudTrail for this revision |
| P25 | Separate reference collector with signed receipts and rollback check | Independent remote retention, full historical financial/provider/chain observer and backpressure SLA |
| P26 | Three process-death barriers, optional restart clock gap | Physical/VM power, storage faults and off-host checkpoint/RPO qualification |
| P27 | RPC freshness and retreat negative controls | Actual receipt/cancellation and dual RPC evidence on testnet; correlated dishonest endpoints remain out of scope |
| P28 | Body deadline and local counters, mixed-history local stress | Target-host API soak, opt-in history scan cost, control latency and agreed SLOs |
| P29 | Composed independent model and targeted mutations | Full fresh Stryker, raw survivor review, wider adaptive combinations |
| P30 | Release triggers, artifact digest manifest | Owner Docker, exact-SHA CI/scan, fresh live acceptance and artifact review; signed provenance not implemented |
| P31 | Existing independent review charter | Outside reviewer, scoped staging deployment and penetration test, remediation and retest |

No SQLite schema change and no new runtime dependencies are introduced by this candidate.
The optional generation and settlement controls are programmatic service options; they are
not new configuration keys of the plaintext-key CLI. Do not run old binaries against a
ledger relying on new flags. The default fast accounting path is retained; the opt-in
settlement-window reference scan does not yet have a scalable projection. Production
integration must explicitly select and qualify the policy options.
