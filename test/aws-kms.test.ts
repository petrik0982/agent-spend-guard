import { createECDH, createPublicKey } from "node:crypto";
import { bytesToHex, recoverTypedDataAddress, hashTypedData } from "viem";
import { generatePrivateKey, privateKeyToAccount, sign } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { createAwsKmsAccount, type AwsKmsApi, DefinitelyNotSignedError } from "../src/signer/index.js";
import { request, typed } from "./specification/fixtures.js";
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
function fixture(highS = true) {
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
      expect(bytesToHex(args.Message)).toBe(hashTypedData(data));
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
