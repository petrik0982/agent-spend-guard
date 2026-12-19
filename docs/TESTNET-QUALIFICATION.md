# P8 — explicit, real Base Sepolia qualification

The existing live demo is kept. The opt-in **qualification** mode is stricter: it uses the actual x402 client,
Express resource server, remote testnet facilitator, real AWS KMS signatures, and actual Base Sepolia native USDC.
No mock or simulated balance passes this mode. Docker acceptance remains offline. The external run must be
performed on the owner's Mac with their isolated AWS profile; do not give an agent or CI the KMS credentials.

## Prerequisites

- A disposable KMS key with only testnet funds, already qualified under P7. Use an IAM identity scoped to that key.
  An explicit denial profile must never be used for the positive run. No mainnet funds or production credentials.
- A separate controlled receiver address and at least 0.01 testnet USDC on the KMS wallet. Choose Base Sepolia
  at the [Circle faucet](https://faucet.circle.com/); the native token is
  `0x036CbD53842c5426634e7929541eC2318f3dCF7e` ([Base documentation](https://docs.base.org/base-chain/network-information/ecosystem-bridges)).
  Testnet tokens have no monetary value. The facilitator submits the gas-paying transaction; its availability
  and sponsorship are external prerequisites. Do not purchase test tokens or bridge real funds.
- A trusted HTTPS Base Sepolia RPC supporting historical reads and finalized blocks; a trusted testnet
  facilitator supporting the pinned x402 version, network and exact scheme. The existing default is
  `https://x402.org/facilitator`; verify availability before execution. An external outage is inconclusive, not a pass.
- Use a clean checkout of the release candidate on the host, Node >=22.13, npm ci, AWS CLI v2. Keep both
  payer and receiver otherwise inactive for the entire run; confirm testnet USDC funding before starting.

```sh
unset AGENT_PRIVATE_KEY SIGNER_URL SIGNER_TOKEN SIGNER_TOKEN_SIM
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_DEFAULT_PROFILE
export AWS_PROFILE=asg-kms-signer
aws sts get-caller-identity --query Arn --output text
# Verify the actual IAM user/role, not root.
# Retain your existing immutable KMS_KEY_ARN and KMS_EXPECTED_ADDRESS.
export ASG_KMS_TESTNET_ONLY=yes
export ASG_TESTNET_QUALIFY=yes
export RECEIVER_ADDRESS='0xYOUR_CONTROLLED_TESTNET_RECEIVER'
export RPC_URL='https://YOUR_TRUSTED_BASE_SEPOLIA_RPC'
# Optional: export FACILITATOR_URL='https://YOUR_TRUSTED_TESTNET_FACILITATOR'
mkdir -p data
export ASG_TESTNET_STATE_DIR="$PWD/data/p8-$(date +%Y%m%d-%H%M%S)"
npm ci
npm run live
```

No repeat after any failure until the operator has independently reconciled **every** recorded authorization.
The state directory must not exist; it is private and retained even after success. Do not delete it or its ledger
to obtain another budget. The 0.002 USDC lifetime cap is **per isolated run**, not a global cap across new independent
databases; this mode must never be used with a funded production wallet. Do not change the directory to retry a
timed-out or uncertain run. Monitor/inspect the existing transaction hashes and signer/guard rows first.
The private directory also holds the HMAC audit key, which must never be uploaded or shared.

## Required evidence

1. Two successful 0.001 USDC x402 purchases, separated by the duplicate window. An immediate repetition,
   approval refusal and 15-request burst must produce no extra payments.
2. Exact signer refusal codes for nonce reuse, unlisted recipient, amount overflow of the per-payment policy,
   mismatched domain, expiry, halt, replay after reopening the same SQLite database, and exhausted budget.
   Refusals must produce no additional KMS Sign calls. No signature bytes are included in the report.
3. Exactly two distinct successful finalized settlement transactions. Compare each signer row to the guard's
   nonce, payer, recipient, amount, asset and transaction hash. Require the matching USDC AuthorizationUsed and
   Transfer events in the canonical receipt and read authorizationState for both at the finalized snapshot.
   The canonical starting/ending block hashes must still match. Both payer debit and receiver credit must equal
   2000 atomic units. The deliberately isolated qualification rejects a batched receipt rather than guessing.
4. Both keyed audit chains verify; durable signer is halted when the proof passes. The JSON report is
   `qualification.json`, includes exact Git SHA, UTC start/end times, chain, block and transaction hashes,
   nonces and amounts; **only this sanitized file** may be shared for review. Corroborate the two Sign requests
   by CloudTrail under the named signer. Check receipts independently on a trusted explorer/RPC.
   A finalized-head timeout fails the run; do not automatically resend or issue new authorizations.
   Default wait is 30 minutes (ASG_FINALITY_TIMEOUT_MS bounded 60s–60m); actual rollup finality may take longer.

A positive strict run qualifies this exact integration/candidate in the test environment. It does not qualify
mainnet, third-party RPC honesty, real distributed deployment or separate-process mTLS/KMS. The latter remains
a staging integration requirement. All ordinary unit tests use synthetic observations, not external calls.

### Interrupted finality (P11)

The live command prints the target, finalized height, remaining blocks and elapsed seconds. Height can
advance in steps rather than continuously. The initial snapshot is retained in `started.json`.
Only after all scenario checks pass, both controllers are halted and a keyed, non-overwritable
`scenario-complete.json` is persisted. If interrupted after this point, keep the same candidate and directory,
stop the original process, and run:

```sh
npm run live:resume
```

This command requires only the existing state directory and HTTPS RPC. It opens ledgers read-only,
checks the stored scenario, audit heads and state before and after chain verification, and writes the final
report without invoking KMS, a facilitator or a new payment. Missing or changed evidence fails closed.
An interruption before the scenario checkpoint cannot be made into a positive qualification: reconcile
the original rows and receipts manually. The checkpoint is local integrity evidence, not an external
rollback anchor or protection from an operator with access to both data and its HMAC key.
