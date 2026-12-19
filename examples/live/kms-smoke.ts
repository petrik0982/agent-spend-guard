/** Real external-provider acceptance. No transaction is broadcast, no token contract is targeted. */
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsKmsAccount, SignerService, sha256Hex } from "../../src/signer/index.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { awsKmsCli } from "./aws-kms-cli.js";
import { recoverTypedDataAddress, type Hex } from "viem";

const arn = process.env.KMS_KEY_ARN;
if (!arn) throw new Error("Set KMS_KEY_ARN to your disposable asymmetric KMS key ARN");
const real = awsKmsCli();
const account = await createAwsKmsAccount(real, arn, process.env.KMS_EXPECTED_ADDRESS as Hex | undefined);
console.log("Public wallet address:", account.address);
if (process.env.ASG_KMS_TESTNET_ONLY !== "yes") {
  console.log("Public-key check only; set ASG_KMS_TESTNET_ONLY=yes and KMS_EXPECTED_ADDRESS for signing acceptance.");
  process.exit(0);
}
if (!process.env.KMS_EXPECTED_ADDRESS) throw new Error("Pin KMS_EXPECTED_ADDRESS before signing");
const dir = mkdtempSync(join(tmpdir(), "asg-real-kms-"));
const store = new SqliteStore(join(dir, "ledger.db"));
const asset: Hex = `0x${randomBytes(20).toString("hex")}`; // disposable random non-token contract
const payee: Hex = `0x${randomBytes(20).toString("hex")}`;
const deniedMode = process.env.ASG_KMS_DENIED_SIGN === "yes";
let signCalls = 0,
  loseReply = false;
const faultAccount = await createAwsKmsAccount(
  {
    ...real,
    sign: async (args) => {
      signCalls++;
      const result = await real.sign(args);
      if (loseReply) throw new Error("synthetic loss of real KMS response");
      return result;
    },
  },
  arn,
  account.address,
);
const policy = {
  assets: [
    {
      network: "eip155:84532",
      asset,
      symbol: "NOT_A_TOKEN",
      decimals: 0,
      maxPerPayment: "1",
      dailyBudget: deniedMode ? "1" : "2",
      totalBudget: deniedMode ? "1" : "2",
      domainName: "ASG KMS acceptance only",
      domainVersion: "1",
    },
  ],
  allowedPayTo: [payee],
};
const service = new SignerService({
  account: faultAccount,
  store,
  keyProtection: "external",
  production: true,
  agents: { a: { tokenSha256: sha256Hex(randomBytes(32).toString("hex")), policy } },
  walletPolicy: policy,
  adminTokenSha256: sha256Hex(randomBytes(32).toString("hex")),
  auditPath: join(dir, "audit.jsonl"),
  auditKey: randomBytes(32).toString("hex"),
  providerTimeoutMs: 12_000,
});
const auth = () => ({
  domain: { name: "ASG KMS acceptance only", version: "1", chainId: 84532, verifyingContract: asset },
  types: {
    TransferWithAuthorization: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
    ],
  },
  primaryType: "TransferWithAuthorization" as const,
  message: {
    from: account.address,
    to: payee,
    value: 1n,
    validAfter: BigInt(Math.floor(Date.now() / 1000) - 1),
    validBefore: BigInt(Math.floor(Date.now() / 1000) + 60),
    nonce: `0x${randomBytes(32).toString("hex")}`,
  },
});
const refuse = async (data: unknown, code: string) => {
  try {
    await service.signTypedData("a", data);
  } catch (e) {
    if (typeof e === "object" && e !== null && "code" in e && e.code === code) return;
    throw e;
  }
  throw new Error("expected denial " + code);
};
let passed = false;
try {
  const first = auth();
  if (deniedMode) {
    await refuse(first, "SIGN_ERROR");
    await refuse(first, "NONCE_REUSED");
    await refuse(auth(), "OVER_DAILY_BUDGET");
    if (signCalls !== 1 || service.stats().wallet?.assets[0]?.outstanding !== "1") throw new Error("denied outcome not retained");
    console.log("PASS: signing failure retains liability; verify IAM AccessDenied in CloudTrail");
  } else {
    const sig = await service.signTypedData("a", first);
    if ((await recoverTypedDataAddress({ ...first, signature: sig })).toLowerCase() !== account.address.toLowerCase())
      throw new Error("live signature recovery failed");
    console.log("PASS: real KMS signature recovered (not broadcast)");
    loseReply = true;
    const second = auth();
    await refuse(second, "SIGN_ERROR");
    await refuse(second, "NONCE_REUSED");
    await refuse(auth(), "OVER_DAILY_BUDGET");
    if (signCalls !== 2 || service.stats().wallet?.assets[0]?.outstanding !== "1") throw new Error("unknown outcome was not retained");
    console.log("PASS: lost real KMS response retains liability and nonce; further signing refused");
  }
  console.log("No payments broadcast; disposable ledger:", dir);
  passed = true;
} catch (e) {
  console.error("KMS acceptance failed; preserve evidence directory", dir);
  throw e;
} finally {
  store.close();
  if (passed && process.env.ASG_KEEP_KMS_EVIDENCE !== "yes") rmSync(dir, { recursive: true, force: true });
}
