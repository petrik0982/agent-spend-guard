/** Operator-only AWS CLI transport for live acceptance. Production applications can inject AWS SDK v3 KMS instead. */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { AwsKmsApi } from "../../src/signer/index.js";

const run = promisify(execFile);
export function awsKmsCli(): AwsKmsApi {
  async function request(op: "get-public-key" | "sign", key: string, extra: string[] = []): Promise<Record<string, unknown>> {
    const region = key.split(":")[3]!;
    try {
      const { stdout } = await run(
        "aws",
        [
          "kms",
          op,
          "--key-id",
          key,
          "--region",
          region,
          "--output",
          "json",
          "--no-cli-pager",
          "--cli-binary-format",
          "base64",
          "--cli-connect-timeout",
          "3",
          "--cli-read-timeout",
          "5",
          ...extra,
        ],
        {
          timeout: 10_000,
          maxBuffer: 64 * 1024,
          env: { ...process.env, AWS_MAX_ATTEMPTS: "1", AWS_PAGER: "" },
        },
      );
      return JSON.parse(stdout) as Record<string, unknown>;
    } catch {
      // Do not print provider output, auth data, signature bytes, or CLI arguments.
      throw new Error(`AWS KMS ${op} failed; inspect CloudTrail or CLI credentials separately`);
    }
  }
  return {
    async getPublicKey({ KeyId }) {
      const response = await request("get-public-key", KeyId);
      const { PublicKey, ...meta } = response;
      return { ...meta, ...(typeof PublicKey === "string" ? { PublicKey: Buffer.from(PublicKey, "base64") } : {}) };
    },
    async sign({ KeyId, Message, MessageType, SigningAlgorithm }) {
      const response = await request("sign", KeyId, [
        "--message",
        Buffer.from(Message).toString("base64"),
        "--message-type",
        MessageType,
        "--signing-algorithm",
        SigningAlgorithm,
      ]);
      const { Signature, ...meta } = response;
      return { ...meta, ...(typeof Signature === "string" ? { Signature: Buffer.from(Signature, "base64") } : {}) };
    },
  };
}
