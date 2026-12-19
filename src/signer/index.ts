/**
 * Entry point of the key-holding side: `@petrik0982/agent-spend-guard/signer`.
 *
 * The package root (`@petrik0982/agent-spend-guard`) is what an agent process imports: the guard, the policy, the audit
 * log and the remote-signer client. Nothing there can create a signature. This entry is what the signer process imports.
 * The split is enforced by `test/boundaries.test.ts`: the root may not reach any file under `src/signer/`, nor `viem/accounts`.
 */
export {
  SignerService,
  sha256Hex,
  tokenMatches,
  type SignerAgent,
  type SignerOptions,
  type AdminRole,
  type RequestContext,
  type SignerPolicy,
} from "./service.js";
export { createSignerServer, type SignerServerOptions, type SignerTlsOptions } from "./server.js";
export { assertKeyMayServe, isMainnetLike, TESTNET_CHAIN_IDS, type KeyProtection, type SignerAccount } from "./key-source.js";
export { parseTransferAuthorization, SignerDenied } from "./typed-data.js";
export { DefinitelyNotSignedError } from "../outcome.js";
export { createAwsKmsAccount, type AwsKmsApi } from "./aws-kms.js";
