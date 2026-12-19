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

Requires AWS CLI v2, authenticated isolated profile, Node and npm ci. Create a new asymmetric test key in the AWS
console (ECC_SECG_P256K1, SIGN_VERIFY); choose the correct region and copy the immutable key ARN. This can incur AWS
charges, even though no mainnet funds are used. Do not share AWS credentials or audit keys. Then:

```sh
export AWS_PROFILE=your-isolated-test-profile
export KMS_KEY_ARN='arn:aws:kms:REGION:ACCOUNT:key/KEY-ID'
node --import tsx examples/live/kms-smoke.ts
# Copy the printed public wallet address (not a private key):
export KMS_EXPECTED_ADDRESS='0x...'
export ASG_KMS_TESTNET_ONLY=yes
node --import tsx examples/live/kms-smoke.ts
```

The first invocation only calls GetPublicKey, unless the confirmation is already set. The second makes two actual
KMS Sign requests using a random non-token verifying contract on Base Sepolia; one valid response is recovered,
the other is deliberately discarded after the real provider call. It asserts no subsequent key call for a reused
nonce or exhausted wallet. It broadcasts nothing. A real denied-access/disable drill must use a separate test
identity/key and operator approval; the smoke's response-loss fault is synthetic, the KMS call is real.
Record CloudTrail request outcomes without logging signature bytes. No automatic IAM changes or deletion.

## Real settlement acceptance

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

For an actual IAM failure, prepare a second authorized test profile that can GetPublicKey for the same test key but
cannot Sign. Keep the pin and test-only confirmation, then run:

```sh
AWS_PROFILE=your-test-readonly-profile ASG_KMS_DENIED_SIGN=yes node --import tsx examples/live/kms-smoke.ts
```

The actual Sign request must fail, and the service must retain the unknown liability and block replay or further
admission. Verify AccessDenied for the exact request in CloudTrail: the script itself deliberately treats every
post-invocation failure as ambiguous, so another transport error is not accepted as proof that IAM was configured correctly.
Never change a production key or permission policy for this drill.
