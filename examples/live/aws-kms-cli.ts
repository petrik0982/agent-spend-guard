/** Operator-only AWS CLI transport for live acceptance. Production applications can inject AWS SDK v3 KMS instead. */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { AwsKmsApi } from "../../src/signer/index.js";

const run = promisify(execFile);
export class AwsKmsCliFailure extends Error {
  constructor(
    readonly operation: "get-public-key" | "sign",
    readonly category: "access-denied" | "disabled" | "invalid-state" | "unknown",
  ) {
    super(`AWS KMS ${operation} failed (${category}); inspect CloudTrail separately`);
  }
}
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
          env: {
            ...process.env,
            AWS_MAX_ATTEMPTS: "1",
            AWS_PAGER: "",
            AWS_CLI_AUTO_PROMPT: "off",
            // A live drill must not accidentally target an inherited emulator/custom KMS endpoint.
            AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: "true",
          },
        },
      );
      return JSON.parse(stdout) as Record<string, unknown>;
    } catch (error) {
      // Retain only a bounded classification of AWS CLI's service error, never stdout/stderr, args or signature bytes.
      const stderr =
        typeof error === "object" && error !== null && "stderr" in error && typeof error.stderr === "string" ? error.stderr : "";
      const operation = op === "sign" ? "Sign" : "GetPublicKey";
      // AWS CLI may insert a retry-count annotation before the colon, even with max attempts set to one.
      // Match only the service-error header for the requested operation, not text within the error body.
      const code = new RegExp(
        `^(?:aws: \\[ERROR\\]: )?An error occurred \\((AccessDeniedException|AccessDenied|DisabledException|KMSInvalidStateException)\\) when calling the ${operation} operation(?: \\(reached max retries: [0-9]+\\))?:`,
      ).exec(stderr.trimStart())?.[1];
      throw new AwsKmsCliFailure(
        op,
        code?.startsWith("AccessDenied")
          ? "access-denied"
          : code === "DisabledException"
            ? "disabled"
            : code === "KMSInvalidStateException"
              ? "invalid-state"
              : "unknown",
      );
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
