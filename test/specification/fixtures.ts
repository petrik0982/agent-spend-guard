// Public-input builders only; deliberately no imports from production code.
import type { Request } from "./signer-model.js";

const address = (digit: string): `0x${string}` => `0x${digit.repeat(40)}`;
export const payer = address("1");
export const payee = address("2");
export const assets = [address("3"), address("4"), address("5")] as const;
export const signature = `0x${"ab".repeat(65)}` as const;
export const request = (nonce: number, over: Partial<Request> = {}): Request => ({
  kind: "pay",
  agent: "b",
  asset: 0,
  amount: 2,
  nonce,
  recipient: true,
  payer: true,
  network: true,
  earliest: -10,
  latest: 60,
  providerFails: false,
  ...over,
});

export const typed = (r: Request, now: number) => ({
  domain: { name: "Mock token", version: "1", chainId: r.network ? 84532 : 11155111, verifyingContract: assets[r.asset] },
  primaryType: "TransferWithAuthorization",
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
  message: {
    from: r.payer ? payer : address("6"),
    to: r.recipient ? payee : address("7"),
    value: String(r.amount),
    validAfter: String(Math.floor(now / 1000) + r.earliest),
    validBefore: String(Math.floor(now / 1000) + r.latest),
    nonce: "0x" + r.nonce.toString(16).padStart(64, "0"),
  },
});

export function parameters() {
  const seed = Number(process.env.FC_SEED ?? "236711");
  const numRuns = Number(process.env.FC_RUNS ?? "160");
  if (!Number.isSafeInteger(seed) || seed < -2147483648 || seed > 2147483647 || !Number.isSafeInteger(numRuns) || numRuns < 1)
    throw new Error("FC_SEED must be a signed 32-bit integer and FC_RUNS must be positive");
  return { seed, numRuns, ...(process.env.FC_PATH !== undefined ? { path: process.env.FC_PATH } : {}) };
}
