import { SignerService, sha256Hex, type SignerOptions } from "../../src/signer/index.js";
import { assets, payer, payee, signature } from "../specification/fixtures.js";
import { START } from "../specification/signer-model.js";

const policy = {
  assets: [
    { network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "1", dailyBudget: "1", totalBudget: "1" },
  ],
  allowedPayTo: [payee],
};

export function recoverySigner(
  store: NonNullable<SignerOptions["store"]>,
  signTypedData: SignerOptions["account"]["signTypedData"] = () => Promise.resolve(signature),
  onAuditEvent?: SignerOptions["onAuditEvent"],
) {
  return new SignerService({
    account: { address: payer, signTypedData },
    keyProtection: "external",
    store,
    now: () => START,
    adminTokenSha256: sha256Hex("recovery-admin"),
    agents: {
      a: { tokenSha256: sha256Hex("recovery-a"), policy },
      b: { tokenSha256: sha256Hex("recovery-b"), policy },
    },
    walletPolicy: policy,
    ...(onAuditEvent ? { onAuditEvent } : {}),
  });
}
