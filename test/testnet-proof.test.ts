import { expect, it } from "vitest";
import { TESTNET_NETWORK, TESTNET_USDC, verifyTestnetSettlement, type SettlementEvidence } from "../examples/live/testnet-proof.js";
import type { Hex } from "viem";
const addr = (c: string) => `0x${c.repeat(40)}`;
const hash = (c: string): Hex => `0x${c.repeat(64)}`;
const payer = addr("a"),
  receiver = addr("b");
function fixture(): SettlementEvidence {
  const signed = ["1", "2"].map((id) => ({
    id,
    createdAt: 1,
    expiresAt: 2,
    state: "signed" as const,
    network: TESTNET_NETWORK,
    asset: TESTNET_USDC,
    amount: "1000",
    payTo: receiver,
    payer,
    scheme: "exact",
    host: "live",
    url: "agent:live",
    nonce: hash(id),
  }));
  const guard = signed.map((s, i) => ({ ...s, state: "settled" as const, txHash: hash(i ? "d" : "c") }));
  return {
    payer,
    receiver,
    before: { number: 10n, hash: hash("a"), payerBalance: 10_000n, receiverBalance: 5n },
    after: { number: 16n, hash: hash("b"), payerBalance: 8000n, receiverBalance: 2005n },
    beforeCanonical: true,
    afterCanonical: true,
    signed,
    guard,
    providerCalls: 2,
    receipts: guard.map((g) => ({
      tx: g.txHash,
      blockNumber: 11n,
      blockHash: hash("e"),
      success: true,
      canonical: true,
      used: [g.nonce],
      transfers: [{ from: payer, to: receiver, value: 1000n }],
    })),
    usedAtFinalizedBlock: signed.map((s) => s.nonce),
  };
}
it("accepts exact independent two-payment evidence and emits a JSON-safe report", () => {
  const report = verifyTestnetSettlement(fixture());
  expect(report.paidAtomic).toBe("2000");
  expect(report.payments).toHaveLength(2);
  expect(() => JSON.stringify(report)).not.toThrow();
});
const mutations: [string, (e: SettlementEvidence) => void, string][] = [
  [
    "payer delta",
    (e) => {
      e.after.payerBalance++;
    },
    "payer balance delta",
  ],
  [
    "receiver delta",
    (e) => {
      e.after.receiverBalance--;
    },
    "receiver balance delta",
  ],
  [
    "reorg",
    (e) => {
      e.beforeCanonical = false;
    },
    "canonical increasing snapshots",
  ],
  [
    "extra provider call",
    (e) => {
      e.providerCalls++;
    },
    "exact payment census",
  ],
  [
    "ambiguous signature",
    (e) => {
      e.signed[0]!.state = "ambiguous";
    },
    "signer row identity",
  ],
  [
    "wrong asset",
    (e) => {
      e.signed[0]!.asset = addr("c");
    },
    "signer row identity",
  ],
  [
    "wrong guard nonce",
    (e) => {
      e.guard[0]!.nonce = hash("9");
    },
    "exact guard correlation",
  ],
  [
    "same transaction reported twice",
    (e) => {
      e.guard[1]!.txHash = e.guard[0]!.txHash!;
    },
    "unique transaction",
  ],
  [
    "failed receipt",
    (e) => {
      e.receipts[0]!.success = false;
    },
    "successful finalized canonical receipt",
  ],
  [
    "unfinalized receipt",
    (e) => {
      e.receipts[0]!.blockNumber = 17n;
    },
    "successful finalized canonical receipt",
  ],
  [
    "reorged receipt",
    (e) => {
      e.receipts[0]!.canonical = false;
    },
    "successful finalized canonical receipt",
  ],
  [
    "other authorization",
    (e) => {
      e.receipts[0]!.used = [hash("9")];
    },
    "matching AuthorizationUsed event",
  ],
  [
    "other recipient",
    (e) => {
      e.receipts[0]!.transfers[0]!.to = addr("c");
    },
    "exact Transfer event",
  ],
  [
    "wrong transfer amount",
    (e) => {
      e.receipts[0]!.transfers[0]!.value = 999n;
    },
    "exact Transfer event",
  ],
  [
    "extra debit",
    (e) => {
      e.receipts[0]!.transfers.push({ from: payer, to: receiver, value: 1n });
    },
    "exact Transfer event",
  ],
  [
    "unspent nonce",
    (e) => {
      e.usedAtFinalizedBlock.pop();
    },
    "finalized nonce states",
  ],
];
it.each(mutations)("rejects %s without accepting the facilitator's claim", (_name, mutate, reason) => {
  const evidence = fixture();
  mutate(evidence);
  expect(() => verifyTestnetSettlement(evidence)).toThrow(reason);
});
