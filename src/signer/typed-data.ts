/**
 * Strict parsing of the one EIP-712 message the signer is willing to sign: EIP-3009 TransferWithAuthorization,
 * the message x402's "exact" EVM scheme signs. Everything else (Permit, Permit2, arbitrary typed data,
 * personal_sign, transactions) is refused, because a key that signs arbitrary typed data can be made to approve
 * unlimited spending with a single signature.
 */
export class SignerDenied extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 403,
  ) {
    super(message);
    this.name = "SignerDenied";
  }
}

export const MAX_UINT256 = (1n << 256n) - 1n;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;
const UINT_RE = /^(0|[1-9][0-9]{0,77})$/;

const EXPECTED_FIELDS = [
  { name: "from", type: "address" },
  { name: "to", type: "address" },
  { name: "value", type: "uint256" },
  { name: "validAfter", type: "uint256" },
  { name: "validBefore", type: "uint256" },
  { name: "nonce", type: "bytes32" },
] as const;
// The parser hands this canonical schema to the account adapter. A readonly TypeScript tuple is mutable at runtime;
// never let an adapter or a consumer of the parser alter the validator's schema for the next request.
for (const field of EXPECTED_FIELDS) Object.freeze(field);
Object.freeze(EXPECTED_FIELDS);

export interface ParsedAuthorization {
  chainId: number;
  network: string;
  asset: string;
  from: string;
  to: string;
  value: bigint;
  validAfter: bigint;
  validBefore: bigint;
  nonce: string;
  /** Exactly what gets signed, with bigint fields restored. */
  typedData: {
    domain: { name: string; version: string; chainId: number; verifyingContract: `0x${string}` };
    types: { TransferWithAuthorization: typeof EXPECTED_FIELDS };
    primaryType: "TransferWithAuthorization";
    message: { from: `0x${string}`; to: `0x${string}`; value: bigint; validAfter: bigint; validBefore: bigint; nonce: `0x${string}` };
  };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const sameKeys = (o: Record<string, unknown>, keys: readonly string[]) => {
  const k = Object.keys(o).sort();
  const e = [...keys].sort();
  return k.length === e.length && k.every((x, i) => x === e[i]);
};

function uint(v: unknown, field: string): bigint {
  // Direct SDK callers and the canonical signer-to-provider handoff use bigint. HTTP JSON still uses decimal strings.
  let n: bigint;
  if (typeof v === "bigint") n = v;
  else {
    const s = typeof v === "string" ? v : typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? String(v) : undefined;
    if (s === undefined || !UINT_RE.test(s)) throw new SignerDenied("BAD_TYPED_DATA", `${field} is not an unsigned integer`, 400);
    n = BigInt(s);
  }
  if (n < 0n) throw new SignerDenied("BAD_TYPED_DATA", `${field} is not an unsigned integer`, 400);
  if (n > MAX_UINT256) throw new SignerDenied("BAD_TYPED_DATA", `${field} overflows uint256`, 400);
  return n;
}

/** A value for an error message. String() throws on objects without a prototype and on symbols; an error path must not. */
function shown(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint" || v === null || v === undefined) return String(v);
  return `[${typeof v}]`; // objects (also without a prototype), functions and symbols: String() could throw on them
}

export function parseTransferAuthorization(td: unknown): ParsedAuthorization {
  if (!isObj(td)) throw new SignerDenied("BAD_TYPED_DATA", "typed data must be an object", 400);
  if (td.primaryType !== "TransferWithAuthorization") {
    throw new SignerDenied(
      "TYPE_NOT_ALLOWED",
      `only TransferWithAuthorization may be signed, not ${JSON.stringify(shown(td.primaryType)).slice(0, 60)}`,
    );
  }
  const types = td.types;
  if (!isObj(types) || !sameKeys(types, ["TransferWithAuthorization"])) {
    throw new SignerDenied("TYPE_NOT_ALLOWED", "typed data must define exactly the TransferWithAuthorization type");
  }
  const fields = types.TransferWithAuthorization;
  if (
    !Array.isArray(fields) ||
    fields.length !== EXPECTED_FIELDS.length ||
    !EXPECTED_FIELDS.every(
      (e, i) => isObj(fields[i]) && fields[i].name === e.name && fields[i].type === e.type && Object.keys(fields[i]).length === 2,
    )
  ) {
    throw new SignerDenied("TYPE_NOT_ALLOWED", "TransferWithAuthorization field layout differs from EIP-3009");
  }
  const d = td.domain;
  if (!isObj(d) || !sameKeys(d, ["name", "version", "chainId", "verifyingContract"])) {
    throw new SignerDenied("BAD_TYPED_DATA", "domain must have exactly name, version, chainId, verifyingContract", 400);
  }
  if (typeof d.name !== "string" || typeof d.version !== "string" || d.name.length > 64 || d.version.length > 16) {
    throw new SignerDenied("BAD_TYPED_DATA", "domain name/version invalid", 400);
  }
  if (typeof d.chainId !== "number" || !Number.isSafeInteger(d.chainId) || d.chainId <= 0)
    throw new SignerDenied("BAD_TYPED_DATA", "domain.chainId invalid", 400);
  if (typeof d.verifyingContract !== "string" || !ADDRESS_RE.test(d.verifyingContract))
    throw new SignerDenied("BAD_TYPED_DATA", "domain.verifyingContract invalid", 400);
  const m = td.message;
  if (
    !isObj(m) ||
    !sameKeys(
      m,
      EXPECTED_FIELDS.map((f) => f.name),
    )
  )
    throw new SignerDenied("BAD_TYPED_DATA", "message must have exactly the six EIP-3009 fields", 400);
  for (const k of ["from", "to"] as const)
    if (typeof m[k] !== "string" || !ADDRESS_RE.test(m[k])) throw new SignerDenied("BAD_TYPED_DATA", `${k} is not an address`, 400);
  if (typeof m.nonce !== "string" || !NONCE_RE.test(m.nonce)) throw new SignerDenied("BAD_TYPED_DATA", "nonce must be 32 bytes hex", 400);
  const value = uint(m.value, "value"),
    validAfter = uint(m.validAfter, "validAfter"),
    validBefore = uint(m.validBefore, "validBefore");
  return {
    chainId: d.chainId,
    network: `eip155:${d.chainId}`,
    asset: d.verifyingContract.toLowerCase(),
    from: (m.from as string).toLowerCase(),
    to: (m.to as string).toLowerCase(),
    value,
    validAfter,
    validBefore,
    nonce: m.nonce.toLowerCase(),
    typedData: {
      domain: { name: d.name, version: d.version, chainId: d.chainId, verifyingContract: d.verifyingContract as `0x${string}` },
      types: { TransferWithAuthorization: EXPECTED_FIELDS },
      primaryType: "TransferWithAuthorization",
      message: {
        from: m.from as `0x${string}`,
        to: m.to as `0x${string}`,
        value,
        validAfter,
        validBefore,
        nonce: m.nonce as `0x${string}`,
      },
    },
  };
}
