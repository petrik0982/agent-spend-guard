# AWS KMS: isolated test key and acceptance

The signer entry exports createAwsKmsAccount. It accepts the structural AWS SDK v3 KMS getPublicKey/sign API and
pins the immutable key ARN and (if supplied) wallet address. Use ECC_SECG_P256K1 / SIGN_VERIFY only. The adapter
hashes the parsed EIP-712 authorization, sends the 32-byte digest with MessageType DIGEST and ECDSA_SHA_256, checks
the response key and algorithm, decodes strict DER, normalizes low-S and verifies the recovered wallet.
No AWS SDK dependency is added to the library. For an application using the npm AWS SDK, configure its KMS client
with maxAttempts: 1, bounded connect/read timeouts, IAM role credentials, and a key ARN scope; inject that client.

AWS references:
- https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html
- https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html

Never give the agent direct KMS access. Grant only the signer workload identity kms:GetPublicKey and kms:Sign on
the single test key ARN. Never grant administration/disable/delete/schedule deletion to the signer. Use a dedicated
test IAM role, AWS profile or short-lived session, not a pasted access key. Do not enroll a key holding mainnet funds.
Any failure after Sign invocation is ambiguous, including a response dropped after KMS returned a real signature.
The signer reserves before invoking the provider and retains ambiguous exposure and nonce. A provider deadline does
not prove cancellation, and simply retrying under a new nonce is unsafe.

## Real AWS acceptance on the owner's machine

Requires AWS CLI v2, Node >=22.13 and `npm ci`, plus an authenticated isolated profile. Create a new
asymmetric test key in the AWS console (ECC_SECG_P256K1, SIGN_VERIFY); copy its immutable key ARN.
This can incur AWS charges. Do not share credentials or audit keys. To keep the selected profile from being
shadowed by ambient environment credentials, run the following in a dedicated terminal:

```sh
npm ci
aws --version
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset ASG_KMS_TESTNET_ONLY ASG_KMS_DENIED_SIGN ASG_KMS_DRILL KMS_EXPECTED_ADDRESS
export AWS_PROFILE=your-isolated-test-profile
export KMS_KEY_ARN='arn:aws:kms:REGION:ACCOUNT:key/KEY-ID'
aws sts get-caller-identity --profile "$AWS_PROFILE"
node --import tsx examples/live/kms-smoke.ts
# Copy the printed public wallet address (not a private key):
export KMS_EXPECTED_ADDRESS='0x...'
export ASG_KMS_TESTNET_ONLY=yes
ASG_KMS_DRILL=response-loss node --import tsx examples/live/kms-smoke.ts
ASG_KMS_DRILL=deadline node --import tsx examples/live/kms-smoke.ts
```

The first invocation calls only GetPublicKey. Signing mode requires both the explicit test-only confirmation
and pinned wallet. The response-loss drill issues two actual Sign requests: the first returns a verified signature;
the second returns from the provider before its response is deliberately discarded. The deadline drill issues
one actual Sign request and deliberately holds the returned response past the signer's deadline, then verifies
the late signature. Slow provider responses that do not arrive before the deadline fail qualification instead
of being reported as a successful drill. Both use randomly chosen synthetic EIP-712 verifying contracts and
do not broadcast a transaction or target a real token. Both verify durable ambiguous liability, audit integrity,
halt/restart/resume, nonce replay rejection and no additional provider call when the budget is exhausted.
The AWS CLI bridge disables configured endpoint overrides, opts out of retries and bounds subprocess time.
Its failure categories are diagnostics, never proof of absence of a signature. AWS CLI service-error headers
may include a retry-count annotation even for a single attempt; the bridge recognizes both header formats.
An unrecognized header remains an unknown failure and cannot satisfy the IAM-denial drill.

For IAM failure, prepare a second dedicated profile with GetPublicKey permission for the same isolated key,
but denied Sign. Confirm that the two profiles resolve to distinct non-root identities with narrowly scoped
permissions on the immutable test key ARN; both must be able to call GetPublicKey. Do not grant administrative
or CloudTrail access to the signing identities just to make acceptance pass. If either GetPublicKey fails,
check the user/role policy and the key policy independently. Confirm the identity first:

```sh
aws sts get-caller-identity --profile your-test-readonly-profile
AWS_PROFILE=your-test-readonly-profile ASG_KMS_DRILL=denied-sign node --import tsx examples/live/kms-smoke.ts
```

The actual Sign request must return an access-denied diagnostic, not a generic transport failure. The ledger
must still retain an ambiguous obligation and block replay/further signing. The legacy
`ASG_KMS_DENIED_SIGN=yes` flag remains supported. Do not change production permissions or disable a production key.

Each pass emits a JSON summary with timestamps, public address, hashed key ARN, provider call and response
counts, persisted states and audit/restart assertions. Verify exact requests and outcomes independently in
CloudTrail over the reported time windows for the isolated key and caller (including actual AccessDenied).
No CloudTrail lookup is automated. Record the sanitized JSON and operator evidence, not raw signatures or
credentials. `ASG_KEEP_KMS_EVIDENCE=yes` retains the private temporary directory for inspection; otherwise
successful runs remove it. Failed runs retain private evidence. Store or remove it according to your test
data policy. These simulated response-path faults with real Sign calls do not simulate an AWS region outage.
No automatic infrastructure changes are made.

AWS CloudTrail reference: https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html

## Real settlement acceptance

For release qualification use the stricter opt-in [P8 finalized settlement procedure](TESTNET-QUALIFICATION.md), not the legacy balance-only demo below.

Fund only the isolated KMS-derived address with a small amount of testnet USDC on Base Sepolia. No mainnet funds.
Set an explicit controlled receiver, use a trusted Base Sepolia RPC, and clear plaintext or remote key config:

```sh
unset AGENT_PRIVATE_KEY SIGNER_URL SIGNER_TOKEN SIGNER_TOKEN_SIM
export RECEIVER_ADDRESS='0x...'
export RPC_URL='https://your-base-sepolia-rpc'
npm run live
```

The existing testnet x402 harness now optionally uses the real AWS KMS account behind a strict signer with a
fresh SQLite ledger, HMAC audit, domain pins, and a maximum total admission of 0.003 testnet USDC per invocation.
It checks the chain ID before using the key. The positive purchases and negative loop/approval paths use the
existing live test; the final balance must agree with the guard's settlement records and on-chain authorizationState for the charged nonces; the keyed signer audit must also verify. This in-process harness
does not test the mTLS network deployment. Do not rerun against the same wallet until earlier authorizations expire;
this temporary ledger is expressly test-only. Use a persistent ledger and the actual mTLS service in production.
The script uses the operator's trusted RPC/facilitator, not independent consensus verification.
Offline unit tests use local cryptographic fixtures and mock failures, not AWS. Real acceptance remains pending
until the operator executes these commands and records the results.
