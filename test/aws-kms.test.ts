import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { qualifyKms, type KmsDrill } from "../examples/live/kms-qualification.js";
import { awsKmsCli, AwsKmsCliFailure } from "../examples/live/aws-kms-cli.js";
import { createECDH, createPublicKey } from "node:crypto";
import { bytesToHex, recoverTypedDataAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount, sign } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";
import { createAwsKmsAccount, type AwsKmsApi, DefinitelyNotSignedError, SignerService, sha256Hex } from "../src/signer/index.js";
import { authorizationDigest } from "./support/authorization-digest.js";
import { request, typed, assets, payee } from "./specification/fixtures.js";
import { START } from "./specification/signer-model.js";

const arn = "arn:aws:kms:eu-central-1:123456789012:key/12345678-1234-1234-1234-123456789012";
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
function der(r: bigint, s: bigint) {
  const scalar = (v: bigint) => {
    const str = v.toString(16);
    const bytes = Buffer.from(str.length % 2 ? "0" + str : str, "hex");
    const p = bytes[0]! & 128 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes;
    return Buffer.concat([Buffer.from([2, p.length]), p]);
  };
  const body = Buffer.concat([scalar(r), scalar(s)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
function fixture(highS = true, checkDigest = true) {
  const pk = generatePrivateKey();
  const account = privateKeyToAccount(pk);
  const ec = createECDH("secp256k1");
  ec.setPrivateKey(Buffer.from(pk.slice(2), "hex"));
  const key = ec.getPublicKey();
  const publicKey = createPublicKey({
    key: { kty: "EC", crv: "secp256k1", x: key.subarray(1, 33).toString("base64url"), y: key.subarray(33).toString("base64url") },
    format: "jwk",
  }).export({ type: "spki", format: "der" });
  const td = typed(request(1, { amount: 1 }), START);
  td.message.from = account.address;
  const data = td as Parameters<typeof account.signTypedData>[0];
  let calls = 0;
  const api: AwsKmsApi = {
    getPublicKey: async () => ({
      KeyId: arn,
      KeySpec: "ECC_SECG_P256K1",
      KeyUsage: "SIGN_VERIFY",
      SigningAlgorithms: ["ECDSA_SHA_256"],
      PublicKey: publicKey,
    }),
    sign: async (args) => {
      calls++;
      expect(args).toMatchObject({ KeyId: arn, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" });
      if (checkDigest) expect(bytesToHex(args.Message)).toBe(authorizationDigest(td));
      const sig = await sign({ hash: bytesToHex(args.Message), privateKey: pk });
      // Intentionally return high-S DER to check normalization.
      return { KeyId: arn, SigningAlgorithm: "ECDSA_SHA_256", Signature: der(BigInt(sig.r), highS ? N - BigInt(sig.s) : BigInt(sig.s)) };
    },
  };
  return { api, data, account, calls: () => calls };
}
describe("AWS KMS adapter (cryptographic fixture, not a live KMS call)", () => {
  it.each([true, false])("signs the parsed digest and returns low-S (provider high-S: %s)", async (highS) => {
    const { api, data, account, calls } = fixture(highS);
    const kms = await createAwsKmsAccount(api, arn, account.address);
    const signature = await kms.signTypedData(data);
    expect(await recoverTypedDataAddress({ ...data, signature })).toBe(account.address);
    expect(BigInt("0x" + signature.slice(66, 130))).toBeLessThanOrEqual(N / 2n);
    expect(calls()).toBe(1);
  });
  it("refuses alias, wrong wallet, wrong key metadata and unsafe typed data before key invocation", async () => {
    const { api, data, calls } = fixture();
    await expect(createAwsKmsAccount(api, "alias/a")).rejects.toThrow("immutable");
    await expect(createAwsKmsAccount(api, arn, privateKeyToAccount(generatePrivateKey()).address)).rejects.toThrow("pinned wallet");
    await expect(
      createAwsKmsAccount(
        { ...api, getPublicKey: async () => ({ ...(await api.getPublicKey({ KeyId: arn })), KeySpec: "ECC_NIST_P256" }) },
        arn,
      ),
    ).rejects.toThrow("metadata");
    const kms = await createAwsKmsAccount(api, arn);
    await expect(kms.signTypedData({ ...data, primaryType: "Permit" })).rejects.toBeInstanceOf(DefinitelyNotSignedError);
    expect(calls()).toBe(0);
  });
  it.each([{ KeyId: arn + "-other" }, { KeyUsage: "ENCRYPT_DECRYPT" }, { SigningAlgorithms: ["ECDSA_SHA_384"] }, { PublicKey: undefined }])(
    "rejects independently mismatched GetPublicKey field %j",
    async (patch) => {
      const { api, calls } = fixture();
      await expect(
        createAwsKmsAccount(
          {
            ...api,
            getPublicKey: async (args) => {
              const result = await api.getPublicKey(args);
              if ("PublicKey" in patch) {
                delete result.PublicKey;
                return result;
              }
              return { ...result, ...patch };
            },
          },
          arn,
        ),
      ).rejects.toThrow("metadata mismatch");
      expect(calls()).toBe(0);
    },
  );
  it.each(["prefix", "suffix", "alias"] as const)("rejects an unpinned ARN (%s) before even fetching metadata", async (fault) => {
    const { api } = fixture();
    const bad = fault === "prefix" ? "x" + arn : fault === "suffix" ? arn + "x" : arn.replace(":key/", ":alias/");
    let fetched = false;
    await expect(
      createAwsKmsAccount(
        {
          ...api,
          getPublicKey: (args) => {
            fetched = true;
            return api.getPublicKey(args);
          },
        },
        bad,
      ),
    ).rejects.toThrow("immutable");
    expect(fetched).toBe(false);
  });
  it("rejects a different payer even if the typed data itself is valid", async () => {
    const { api, data, calls } = fixture();
    const kms = await createAwsKmsAccount(api, arn);
    await expect(
      kms.signTypedData({ ...data, message: { ...data.message, from: privateKeyToAccount(generatePrivateKey()).address } }),
    ).rejects.toBeInstanceOf(DefinitelyNotSignedError);
    expect(calls()).toBe(0);
  });
  // Each case violates a different DER grammar or scalar invariant. Test the rejecting layer,
  // not merely signature recovery: an error later in the pipeline would mask the parser regression.
  it.each([
    ["bad sequence tag", Buffer.from([0x31, 6, 2, 1, 1, 2, 1, 1]), "sequence"],
    ["bad sequence length", Buffer.from([0x30, 5, 2, 1, 1, 2, 1, 1]), "sequence"],
    ["bad integer tag", Buffer.from([0x30, 6, 3, 1, 1, 2, 1, 1]), "integer"],
    ["negative scalar", Buffer.from([0x30, 6, 2, 1, 0x80, 2, 1, 1]), "scalar"],
    ["unnecessary leading zero", Buffer.from([0x30, 7, 2, 2, 0, 1, 2, 1, 1]), "scalar"],
    ["empty scalar", Buffer.from([0x30, 6, 2, 0, 2, 2, 0, 0x80]), "scalar"],
    ["overlong scalar", Buffer.concat([Buffer.from([0x30, 39, 2, 34]), Buffer.alloc(34, 1), Buffer.from([2, 1, 1])]), "scalar"],
    ["truncated scalar", Buffer.from([0x30, 6, 2, 1, 1, 2, 2, 1]), "scalar"],
    ["scalar equal to curve order", der(N, 1n), "out of range"],
    ["zero second scalar", der(1n, 0n), "out of range"],
    ["trailing byte", Buffer.from([0x30, 7, 2, 1, 1, 2, 1, 1, 0]), "tail"],
    ["oversized sequence", Buffer.concat([Buffer.from([0x30, 71]), Buffer.alloc(71)]), "sequence"],
  ] as const)("rejects noncanonical DER: %s", async (_name, bytes, reason) => {
    const { api, data } = fixture();
    const kms = await createAwsKmsAccount(
      { ...api, sign: async () => ({ KeyId: arn, SigningAlgorithm: "ECDSA_SHA_256", Signature: bytes }) },
      arn,
    );
    await expect(kms.signTypedData(data)).rejects.toThrow(reason);
  });
  it.each([{ SigningAlgorithm: "ECDSA_SHA_384" }, { Signature: undefined }])(
    "rejects response metadata %j after invocation",
    async (patch) => {
      const { api, data } = fixture();
      const kms = await createAwsKmsAccount(
        {
          ...api,
          sign: async (args) => {
            const result = await api.sign(args);
            if ("Signature" in patch) {
              delete result.Signature;
              return result;
            }
            return { ...result, ...patch };
          },
        },
        arn,
      );
      await expect(kms.signTypedData(data)).rejects.toThrow("response mismatch");
    },
  );
  it.each(["timeout", "provider claims definitive", "wrong key", "bad DER", "zero scalar", "wrong signature"] as const)(
    "does not refund a %s outcome after Sign",
    async (fault) => {
      const { api, data } = fixture();
      const kms = await createAwsKmsAccount(
        {
          ...api,
          sign: async (args) => {
            if (fault === "timeout") throw new Error("timeout");
            if (fault === "provider claims definitive") throw new DefinitelyNotSignedError("untrusted provider claim");
            const good = await api.sign(args);
            if (fault === "wrong key") return { ...good, KeyId: "wrong" };
            if (fault === "bad DER") return { ...good, Signature: Buffer.from([0x30, 0]) };
            if (fault === "zero scalar") return { ...good, Signature: der(0n, 1n) };
            const other = await sign({ hash: bytesToHex(args.Message), privateKey: generatePrivateKey() });
            return { ...good, Signature: der(BigInt(other.r), BigInt(other.s)) };
          },
        },
        arn,
      );
      const error = await kms.signTypedData(data).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(DefinitelyNotSignedError);
    },
  );
});

it.each([true, false])("passes canonical EIP-712 integers through SignerService to KMS (bigint input: %s)", async (bigintInput) => {
  const { api, data, account, calls } = fixture();
  const kms = await createAwsKmsAccount(api, arn, account.address);
  const policy = {
    assets: [
      {
        network: "eip155:84532",
        asset: assets[0],
        symbol: "UNIT",
        decimals: 0,
        maxPerPayment: "1",
        dailyBudget: "2",
        totalBudget: "2",
        domainName: "Mock token",
        domainVersion: "1",
      },
    ],
    allowedPayTo: [payee],
  };
  const service = new SignerService({
    account: kms,
    keyProtection: "external",
    agents: { a: { tokenSha256: sha256Hex("a"), policy } },
    walletPolicy: policy,
    adminTokenSha256: sha256Hex("admin"),
    now: () => START,
  });
  // The direct API accepts SDK-style bigint; the HTTP JSON path supplies decimal strings. Both must reach KMS.
  const bigintData = {
    ...data,
    message: {
      ...data.message,
      value: BigInt(String(data.message.value)),
      validAfter: BigInt(String(data.message.validAfter)),
      validBefore: BigInt(String(data.message.validBefore)),
    },
  };
  const pending = service.signTypedData("a", bigintInput ? bigintData : data);
  await expect(pending).resolves.toMatch(/^0x[0-9a-f]{130}$/i);
  const signature = await pending;
  expect(await recoverTypedDataAddress({ ...data, signature })).toBe(account.address);
  expect(calls()).toBe(1);
});

it.each(["response-loss", "deadline", "denied-sign"] satisfies KmsDrill[])(
  "exercises the actual operator qualification scenario offline: %s",
  async (mode) => {
    const { api, account, calls } = fixture(true, false);
    let invocations = 0;
    const client: AwsKmsApi = {
      ...api,
      sign: async (args) => {
        invocations++;
        if (mode === "denied-sign") throw new AwsKmsCliFailure("sign", "access-denied");
        return api.sign(args);
      },
    };
    const directory = mkdtempSync(join(tmpdir(), "asg-kms-qualification-test-"));
    try {
      const report = await qualifyKms({ client, keyArn: arn, expectedAddress: account.address, directory, mode, providerTimeoutMs: 500 });
      expect(report).toMatchObject({
        mode,
        providerInvocations: mode === "response-loss" ? 2 : 1,
        providerResponses: mode === "denied-sign" ? 0 : mode === "response-loss" ? 2 : 1,
        persistedStates: mode === "response-loss" ? ["signed", "ambiguous"] : ["ambiguous"],
        keyedAuditVerified: true,
        restartVerified: true,
        nonceReplayDenied: true,
        exhaustedBudgetDenied: true,
        broadcastTransactions: 0,
      });
      expect(report.providerInvocations).toBe(invocations);
      expect(report.providerResponses).toBe(calls());
      await expect(qualifyKms({ client, keyArn: arn, expectedAddress: account.address, directory, mode })).rejects.toThrow("fresh empty");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  },
);

it("does not accept a generic transport failure as proof of an IAM-denial drill", async () => {
  const { api, account } = fixture();
  const directory = mkdtempSync(join(tmpdir(), "asg-kms-unproven-denial-"));
  try {
    await expect(
      qualifyKms({
        client: {
          ...api,
          sign: async () => {
            throw new Error("network disconnected");
          },
        },
        keyArn: arn,
        expectedAddress: account.address,
        directory,
        mode: "denied-sign",
      }),
    ).rejects.toThrow("actual provider response");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

it("drives the AWS CLI boundary with the exact digest and bounded transport, and sanitizes service errors", async () => {
  // Real subprocess and argument/env handling, fake executable in an isolated directory. No AWS/network/credentials.
  const dir = mkdtempSync(join(tmpdir(), "asg-kms-cli-fixture-"));
  try {
    writeFileSync(
      join(dir, "aws"),
      `#!/usr/bin/env node
const assert = require("node:assert/strict");
const args = process.argv.slice(2);
const val = (flag) => args[args.indexOf(flag)+1];
assert.equal(args[0],"kms");
assert.equal(val("--region"),"eu-central-1");
assert.equal(val("--key-id"),${JSON.stringify(arn)});
assert.equal(val("--cli-connect-timeout"),"3");
assert.equal(val("--cli-read-timeout"),"5");
assert.equal(process.env.AWS_MAX_ATTEMPTS,"1");
assert.equal(process.env.AWS_IGNORE_CONFIGURED_ENDPOINT_URLS,"true");
assert.equal(process.env.AWS_CLI_AUTO_PROMPT,"off");
if (args[1]!=="get-public-key") {
  assert.equal(args[1],"sign");
  assert.equal(val("--message-type"),"DIGEST");
  assert.equal(val("--signing-algorithm"),"ECDSA_SHA_256");
  assert.equal(val("--message"),Buffer.alloc(32,7).toString("base64"));
}
if (process.env.ASG_FIXTURE_FAILURE) {
  console.error(process.env.ASG_FIXTURE_FAILURE + ": untrusted-provider-detail");
  process.exit(1);
}
if (args[1]==="get-public-key") {
  console.log(JSON.stringify({ KeyId:val("--key-id"), PublicKey:"AQID" }));
} else {
  console.log(JSON.stringify({ KeyId:val("--key-id"), SigningAlgorithm:val("--signing-algorithm"), Signature:"BAUG" }));
}
`,
      { mode: 0o700 },
    );
    vi.stubEnv("PATH", dir + delimiter + process.env.PATH);
    vi.stubEnv("ASG_FIXTURE_FAILURE", "");
    const api = awsKmsCli();
    expect(await api.getPublicKey({ KeyId: arn })).toMatchObject({ PublicKey: Buffer.from([1, 2, 3]) });
    const input = { KeyId: arn, Message: Buffer.alloc(32, 7), MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" } as const;
    expect(await api.sign(input)).toMatchObject({ Signature: Buffer.from([4, 5, 6]) });
    for (const [message, category] of [
      ["An error occurred (AccessDeniedException) when calling the Sign operation", "access-denied"],
      ["aws: [ERROR]: An error occurred (AccessDeniedException) when calling the Sign operation (reached max retries: 0)", "access-denied"],
      ["An error occurred (AccessDenied) when calling the Sign operation (reached max retries: 2)", "access-denied"],
      ["aws: [ERROR]: An error occurred (DisabledException) when calling the Sign operation (reached max retries: 0)", "disabled"],
      [
        "aws: [ERROR]: An error occurred (KMSInvalidStateException) when calling the Sign operation (reached max retries: 0)",
        "invalid-state",
      ],
      [
        "aws: [ERROR]: An error occurred (AccessDeniedException) when calling the GetPublicKey operation (reached max retries: 0)",
        "unknown",
      ],
      ["aws: [ERROR]: An error occurred (AccessDeniedException) when calling the Sign operation (unexpected suffix)", "unknown"],
      [
        "An error occurred (InternalException) when calling the Sign operation: An error occurred (AccessDeniedException) when calling the Sign operation",
        "unknown",
      ],
      ["An error occurred (DisabledException) when calling the Sign operation", "disabled"],
      ["An error occurred (KMSInvalidStateException) when calling the Sign operation", "invalid-state"],
      ["transport failed", "unknown"],
    ] as const) {
      vi.stubEnv("ASG_FIXTURE_FAILURE", message);
      const failure = await api.sign(input).catch((e: unknown) => e);
      expect(failure).toBeInstanceOf(AwsKmsCliFailure);
      expect(failure).toMatchObject({ category, operation: "sign" });
      expect(String(failure)).not.toContain("untrusted-provider-detail");
    }
    vi.stubEnv(
      "ASG_FIXTURE_FAILURE",
      "aws: [ERROR]: An error occurred (AccessDeniedException) when calling the GetPublicKey operation (reached max retries: 0)",
    );
    await expect(api.getPublicKey({ KeyId: arn })).rejects.toMatchObject({ operation: "get-public-key", category: "access-denied" });
  } finally {
    vi.unstubAllEnvs();
    rmSync(dir, { recursive: true, force: true });
  }
});
