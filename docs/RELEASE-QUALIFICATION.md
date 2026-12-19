# Candidate qualification and independent review

The qualification gate checks **consistency of evidence for the exact candidate SHA**, not authenticity
of arbitrary local JSON. It intentionally never declares a release authorized, an audit complete or
the product ready for mainnet. The project owner and a separate qualified reviewer must inspect
the source, actual provider and chain records, target environment and unresolved findings.

## Candidate evidence

One release candidate, one exact commit. First run the normal Docker acceptance, seven GitHub workflows
(ci, CodeQL, secrets, container security scan, specification exploration, mutation, scale qualification),
and the owner-run real Base Sepolia qualification in [TESTNET-QUALIFICATION.md](TESTNET-QUALIFICATION.md).
The mutation workflow must have all nine jobs green (eight for historical P10) and the raw reports must be reviewed. CI and
the scale workflow exercise local faults, not the actual production filesystem. Re-run the targeted
KMS tests if the adapter, policy or caller changes; confirm the P7 CloudTrail evidence, and separately
correlate the new two testnet Sign calls.

On the owner's host, from the exact candidate checkout:

```sh
SHA=$(git rev-parse HEAD)
BRANCH=petrik0982/audit3/release-p18-candidate
EVIDENCE="$PWD/data/p18-evidence-$SHA"
mkdir -p "$EVIDENCE"
gh run list --branch "$BRANCH" --commit "$SHA" --limit 100 \
  --json workflowName,headSha,status,conclusion,databaseId > "$EVIDENCE/runs.json"
# Copy the latest successful mutation and scale qualification run IDs for this SHA:
MUTATION_RUN=YOUR_MUTATION_RUN_ID
SCALE_RUN=YOUR_SCALE_RUN_ID
gh run view "$MUTATION_RUN" --json databaseId,headSha,status,conclusion,jobs > "$EVIDENCE/mutation.json"
gh run download "$SCALE_RUN" --name scale-recovery-evidence --dir "$EVIDENCE"
# ASG_TESTNET_STATE_DIR is the private directory from the **successful** P8 run:
cp "$ASG_TESTNET_STATE_DIR/qualification.json" "$EVIDENCE/testnet.json"
node tools/qualification-check.mjs "$SHA" "$EVIDENCE"
```

The checker rejects failed/latest missing workflow, different SHA, missing mutation groups, absent mixed
outcomes, row loss, stale/malformed recovery evidence, insufficient scale, nonfinalized or financially
inconsistent report, duplicated payment hashes and missing refusal scenarios. It checks the report's
assertions and inventory, not signatures from AWS, GitHub or the chain. The scale workflow reports
must be obtained directly from the exact run, not generated or edited to satisfy the checker.
A structurally consistent result is an input for manual release review, not approval. Keep raw
artifacts and reviewer findings in the trusted evidence location. Never include credentials, private
audit keys, raw signed authorizations, private fixture databases or secret-bearing environment files.

## Mandatory manual evidence

| Gate | Required owner / independent evidence |
| --- | --- |
| Real KMS | Named principals; real provider loss/deadline/denied-sign from P7 and testnet calls from P8 corroborated by CloudTrail; no leaked credentials. |
| Real settlement | Independently inspect Base Sepolia blocks/transactions, token events, nonce states, payer and receiver balances and signed/guard ledger; record third-party RPC/facilitator limitations. |
| CI/security | Review exact candidate workflow artifacts, all nine mutation groups (eight for historical P10), surviving/no-coverage/timeout/compile results, CodeQL and actual signer image digest/scan. Investigate any new weakness; do not reduce thresholds. |
| Scalability | Choose operator SLOs and target storage; measure sustained duration, p99, error/ambiguity rate and disk headroom at real cardinality. Hosted CI does not establish deployment SLOs. |
| Recovery | Exercise authorized disposable staging infrastructure, external checkpoint retention and physical/storage failure drills; measure separate time to halted state and approved resumption, count missing post-checkpoint events. |
| Independent review | Separate reviewer with no implementation involvement; dated signed findings, evidence, scope, candidate SHA, remediation and retest. Resolve blockers or explicitly keep the release non-production. |

## Finding report (independent reviewer supplies it)

- Candidate SHA, reviewer identity/organization, independence/conflict declaration, date, environments.
- Finding ID, severity, violated claim or threat, affected paths, minimal reproducer/evidence, expected vs actual,
  real operational impact, proposed remediation, responsible owner, status, retest SHA and result.
- Unreviewed areas, residual risks, rejected hypotheses, operational conditions and explicit scope of approval.
- Disposition: reject / approve for isolated test/staging only / separate written production decision.
  No automated result replaces the reviewer's professional judgment or makes mainnet safe.

See [independent review scope](INDEPENDENT-REVIEW.md) and [releasing](RELEASING.md).

## P18 candidate extension

Compared to historical P10, the current checker requires the ninth, financial-outbox Stryker group and the matching
`stress-pending.jsonl` artifact (same million-row workload with every second seeded row ambiguous).
Both scale reports must agree on the exact lifetime total and new-provider outcome census; unresolved
exposure must be higher in the pending-heavy run. The operator supplies actual target SLO thresholds using
`tools/scale-slo.mjs` separately. To inspect historical P10 evidence use the checker from the P10 SHA.
A new release requires a fresh testnet run on the exact SHA and a read-only continuation drill; do not
reuse a previous run's qualification file to satisfy the new candidate.

P18 manual gates include independent collector integration and high-water mark, two separately operated
RPCs, separate-host KMS/mTLS and PKI rotation/revocation, physical/storage fault qualification, and a signed
external code review and penetration-test disposition. See [engagement charter](INDEPENDENT-REVIEW.md).
