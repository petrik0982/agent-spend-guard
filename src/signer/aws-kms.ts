import { createPublicKey } from "node:crypto";
import { bytesToHex, hashTypedData, hexToBytes, recoverAddress, serializeSignature, type Hex } from "viem";
import { publicKeyToAddress } from "viem/accounts";
import { DefinitelyNotSignedError } from "../outcome.js";
import type { SignerAccount } from "./key-source.js";
import { parseTransferAuthorization } from "./typed-data.js";

/** Structural subset of the AWS SDK v3 KMS client (or a trusted equivalent). SDK stays outside the library runtime. */
export interface AwsKmsApi {
  getPublicKey(input: { KeyId: string }): Promise<{
    KeyId?: string;
    KeySpec?: string;
    KeyUsage?: string;
    SigningAlgorithms?: readonly string[];
    PublicKey?: Uint8Array;
  }>;
  sign(input: { KeyId: string; Message: Uint8Array; MessageType: "DIGEST"; SigningAlgorithm: "ECDSA_SHA_256" }): Promise<{
    KeyId?: string;
    SigningAlgorithm?: string;
    Signature?: Uint8Array;
  }>;
}

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ALGORITHM = "ECDSA_SHA_256" as const;

/** Decode only canonical DER for two positive secp256k1 scalars. Ethereum requires low-S signatures. */
function decodeDer(bytes: Uint8Array) {
  if (bytes.length < 8 || bytes.length > 72 || bytes[0] !== 0x30 || bytes[1] !== bytes.length - 2)
    throw new Error("invalid KMS DER sequence");
  let i = 2;
  const scalar = () => {
    if (bytes[i++] !== 2) throw new Error("invalid KMS DER integer");
    const n = bytes[i++] ?? 0;
    const part = bytes.subarray(i, i + n);
    i += n;
    if (n < 1 || n > 33 || part.length !== n || (part[0]! & 128) !== 0 || (n > 1 && part[0] === 0 && (part[1]! & 128) === 0))
      throw new Error("invalid KMS DER scalar");
    const value = BigInt(bytesToHex(part));
    if (value <= 0n || value >= N) throw new Error("KMS scalar out of range");
    return value;
  };
  const r = scalar(),
    s = scalar();
  if (i !== bytes.length) throw new Error("unexpected KMS DER tail");
  return { r, s: s > N / 2n ? N - s : s };
}

/** AWS KMS signs an already-computed EIP-712 digest. Pin an immutable key ARN, never an alias.
 * Once Sign is invoked every failure is unknown, including permission/transport errors and invalid response.
 * Configure the underlying SDK with maxAttempts: 1 and an independent transport timeout.
 */
export async function createAwsKmsAccount(client: AwsKmsApi, keyArn: string, expectedAddress?: Hex): Promise<SignerAccount> {
  if (!/^arn:aws(?:-[a-z0-9-]+)?:kms:[a-z0-9-]+:[0-9]{12}:key\/(?:[0-9a-f-]{36}|mrk-[0-9a-f]{32})$/.test(keyArn))
    throw new Error("AWS KMS requires an immutable key ARN");
  const key = await client.getPublicKey({ KeyId: keyArn });
  if (
    key.KeyId !== keyArn ||
    key.KeySpec !== "ECC_SECG_P256K1" ||
    key.KeyUsage !== "SIGN_VERIFY" ||
    !key.SigningAlgorithms?.includes(ALGORITHM) ||
    !key.PublicKey
  )
    throw new Error("KMS key metadata mismatch");
  const publicKey = createPublicKey({ key: Buffer.from(key.PublicKey), format: "der", type: "spki" });
  const jwk = publicKey.export({ format: "jwk" });
  if (jwk.kty !== "EC" || jwk.crv !== "secp256k1" || !jwk.x || !jwk.y) throw new Error("KMS public key is not secp256k1");
  const x = Buffer.from(jwk.x, "base64url"),
    y = Buffer.from(jwk.y, "base64url");
  if (x.length !== 32 || y.length !== 32) throw new Error("invalid KMS public key coordinates");
  const address = publicKeyToAddress(bytesToHex(Buffer.concat([Buffer.from([4]), x, y])));
  if (expectedAddress !== undefined && address.toLowerCase() !== expectedAddress.toLowerCase())
    throw new Error("KMS address differs from pinned wallet");
  const signTypedData: SignerAccount["signTypedData"] = async (data) => {
    let hash: Hex;
    try {
      const p = parseTransferAuthorization(data);
      if (p.from !== address.toLowerCase()) throw new Error("authorization belongs to a different wallet");
      hash = hashTypedData(p.typedData);
    } catch {
      throw new DefinitelyNotSignedError("KMS adapter rejected the typed data before invoking the key");
    }
    // Do not catch here and translate into DefinitelyNotSignedError; a request may already have signed.
    let result: Awaited<ReturnType<AwsKmsApi["sign"]>>;
    try {
      result = await client.sign({ KeyId: keyArn, Message: hexToBytes(hash), MessageType: "DIGEST", SigningAlgorithm: ALGORITHM });
    } catch {
      // Even a provider throwing our definitive-error class cannot prove it did not sign.
      throw new Error("KMS signing outcome unknown");
    }
    if (result.KeyId !== keyArn || result.SigningAlgorithm !== ALGORITHM || !result.Signature)
      throw new Error("KMS signing response mismatch");
    const { r, s } = decodeDer(result.Signature);
    const scalar = (v: bigint): Hex => `0x${v.toString(16).padStart(64, "0")}`;
    for (const yParity of [0, 1] as const) {
      const signature = serializeSignature({ r: scalar(r), s: scalar(s), yParity });
      if ((await recoverAddress({ hash, signature })).toLowerCase() === address.toLowerCase()) return signature;
    }
    throw new Error("KMS signature does not recover the pinned wallet");
  };
  return Object.freeze({ address, signTypedData });
}
