# Security assurance overview

Start here. This is the current navigation and evidence boundary, not an external audit certificate.

## Read in this order

| Reader | Required reading |
| --- | --- |
| Integrator | [README](../README.md), [architecture](ARCHITECTURE.md), [compatibility](COMPATIBILITY.md), [limits](LIMITS.md) |
| Signer operator | [production deployment](PRODUCTION.md), [operations](OPERATIONS.md), [AWS KMS](AWS-KMS.md), [SQLite migrations](SQLITE-MIGRATIONS.md), [recovery](RECOVERY.md) |
| Security reviewer | [claims](CLAIMS.md), [threat model](THREAT_MODEL.md), [invariants](INVARIANTS.md), [security test plan](SECURITY-TEST-PLAN.md), [specification testing](SPECIFICATION-TESTING.md), [independent review](INDEPENDENT-REVIEW.md) |
| Release owner | [release qualification](RELEASE-QUALIFICATION.md), [testnet](TESTNET-QUALIFICATION.md), [container](CONTAINER-SECURITY.md), [mutation evidence](MUTATION-LEDGER.md), [releasing](RELEASING.md) |

Historical records: AUDIT2-LEDGER, AUDIT2-STATUS, AUDIT3-STATUS, AUDIT3-SCALING,
ATTACKS and COVERAGE describe specific investigations or measured versions, not universal guarantees.

## Trust boundaries and data flow

```mermaid
flowchart LR
  subgraph Untrusted["Agent / resource trust boundary"]
    A["Agent + SpendGuard"]
    R["x402 resource"]
    A <-->|HTTP 402 / signed payment / receipt| R
  end
  subgraph S["Restricted signer host"]
    H["TLS + bearer authentication"]
    P["Strict policy / admission / nonce ledger"]
    DB[("Local SQLite")]
    L[("Keyed JSONL audit")]
    H --> P
    P <-->|Atomic admission / lifecycle| DB
    P -->|Intent + confirmation| L
  end
  A -->|Typed authorization request; never private key| H
  H -->|Authorized signature only| A
  P -->|Pinned digest / Sign| K["External KMS"]
  R --> F["Facilitator"]
  F --> C["EIP-3009 token / chain"]
  C --> RPC["RPC trust boundary"]
  RPC -->|Finalized state / reconciliation| A
  L --> E["External evidence / checkpoint steward"]
  DB --> B["Protected backup / independent restore anchor"]
```

The strict signer and its ledger are the spending boundary, not the resource receipt. The agent-side
guard is an additional control, not isolation from the agent itself. A compromise of signer host IAM
credentials allowing direct KMS Sign can bypass the application. KMS prevents key export, not misuse of
authorized API access. P8 exercised an in-process KMS test harness; it is not separate-host mTLS evidence.

## Historical P10 baseline (owner-reported, 2026-12-19)

Candidate `53cb6a6ea50205531c953d8db47e5d45c3985509` was fast-forwarded to main; owner supplied ancestry
checks for P0–P10 and successful main CI/CodeQL/secrets/container checks (50524812047, 50524812040,
50524812084, 50524812065). Candidate runs: CI 50516456647, CodeQL 50516456637, secrets
50516456567, container 50516456569, specification 50516475100, mutation 50516456536, scale 50516456683.
All eight mutation groups passed their existing floors. Surviving mutants, no-coverage and timeouts still
require review; a passing gate is not a proof. Million-row mixed workload: 54.582 admissions/s, p99
184.987 ms, 100 agents, concurrency 10, 1000 samples, Linux x64, Node 24, 4 logical CPUs.
Recovery: 1,000,001 rows restored, 9.797 s to halted state, no missing rows at pinned checkpoint
in disposable local storage; no physical outage or post-checkpoint RPO claim.

The owner reported real AWS KMS/CloudTrail acceptance and two finalized Base Sepolia testnet USDC transfers
totaling 2000 atomic units for this candidate. The candidate checker returned structural consistency and
`releaseAuthorized: false`. This evidence is scoped to that SHA and environment; it is not a fresh run
on later candidates. Raw private artifacts remain with the owner. Independent audit and staging sign-off
remain outstanding.

## Claims discipline

No mainnet readiness, independent audit, distributed financial store or universal x402 compatibility is claimed.
Each new candidate requires renewed automation, relevant external integration acceptance and manual review.

## P11–P18 candidate additions
See [candidate status and measured workload evidence](P11-P18-STATUS.md).

- [Testnet checkpoint and continuation](TESTNET-QUALIFICATION.md): progress and read-only resume after a sealed scenario.
- [Transactional financial outbox](FINANCIAL-OUTBOX.md): opt-in exact source transitions and acknowledged delivery interface.
- [Production requirements](PRODUCTION.md): independent finalized RPCs, explicit principal-to-certificate binding and CRL.
- [Schema migrations](SQLITE-MIGRATIONS.md) and [scaling](AUDIT3-SCALING.md): schema 6 exact unresolved exposure and bounded quota lookup.
- [Independent review charter](INDEPENDENT-REVIEW.md): authorized staging-only scope and evidence expectations.

These are candidate features; previous owner evidence does not certify them. New external
integration and penetration testing remain required.

## P18.2 baseline for the next campaign (owner-reported, 2026-12-20)

`2b625945ddfef4d1714ffc8f1e4394af52b1183e`: 847 tests in 51 files; lines 97.65%, branches
92.89% in local regression. Candidate CI 50590450763, CodeQL 50590450855, secrets 50590450856,
container 50590450853, scale 50590450863, specification 50590467094, mutation 50590450854
were reported successful. Nine mutation groups, 4199 valid mutants, 3254 killed, 783 survived,
137 uncovered, 25 timed out; 1839 compile errors counted separately. The earlier P18 live evidence
is for `94e17c4b17c24ba1c9d48edc3e1c819822684498`, not this SHA. No external audit or current
deployment authorization follows from this evidence. See [next campaign](ADVERSARIAL-QUALIFICATION.md).

Current follow-up scope and limitations: [Adversarial qualification (P19–P30)](ADVERSARIAL-QUALIFICATION.md).
