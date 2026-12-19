/** Real external-provider acceptance. No transaction is broadcast, no token contract is targeted. */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsKmsAccount } from "../../src/signer/index.js";
import { awsKmsCli } from "./aws-kms-cli.js";
import { qualifyKms, type KmsDrill } from "./kms-qualification.js";
import type { Hex } from "viem";

const arn = process.env.KMS_KEY_ARN;
if (!arn) throw new Error("Set KMS_KEY_ARN to your disposable asymmetric KMS key ARN");
const real = awsKmsCli();
const expected = process.env.KMS_EXPECTED_ADDRESS as Hex | undefined;
if (process.env.ASG_KMS_TESTNET_ONLY !== "yes") {
  const account = await createAwsKmsAccount(real, arn, expected);
  console.log("Public wallet address:", account.address);
  console.log("Public-key check only; pin KMS_EXPECTED_ADDRESS and set ASG_KMS_TESTNET_ONLY=yes for signing acceptance.");
  process.exit(0);
}
if (!expected || !/^0x[0-9a-fA-F]{40}$/.test(expected)) throw new Error("Pin KMS_EXPECTED_ADDRESS before signing");
const mode = process.env.ASG_KMS_DENIED_SIGN === "yes" ? "denied-sign" : (process.env.ASG_KMS_DRILL ?? "response-loss");
if (!["response-loss", "deadline", "denied-sign"].includes(mode)) throw new Error("Unknown ASG_KMS_DRILL");
const dir = mkdtempSync(join(tmpdir(), "asg-real-kms-"));
let passed = false;
try {
  const report = await qualifyKms({ client: real, keyArn: arn, expectedAddress: expected, directory: dir, mode: mode as KmsDrill });
  console.log(JSON.stringify(report, null, 2));
  writeFileSync(join(dir, "qualification.json"), JSON.stringify(report, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  console.log("PASS: KMS qualification; corroborate provider request outcomes in CloudTrail. No broadcast.");
  if (process.env.ASG_KEEP_KMS_EVIDENCE === "yes") console.log("Private evidence directory:", dir);
  passed = true;
} finally {
  if (passed && process.env.ASG_KEEP_KMS_EVIDENCE !== "yes") rmSync(dir, { recursive: true, force: true });
  else if (!passed) console.error("KMS acceptance failed; preserve private evidence directory:", dir);
}
