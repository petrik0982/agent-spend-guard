import { expect, it } from "vitest";
import {
  TESTNET_NETWORK,
  TESTNET_USDC,
  verifyTestnetSettlement,
  collectTestnetEvidence,
  type SettlementEvidence,
} from "../examples/live/testnet-proof.js";
import { encodeEventTopics, encodeAbiParameters, parseAbi, type Hex, type Address } from "viem";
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

it.each([false, true])("collects only native USDC logs and pinned historical reads (wrong token: %s)", async (wrongToken) => {
  const e = fixture();
  const abi = parseAbi([
    "event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce)",
    "event Transfer(address indexed from, address indexed to, uint256 value)",
  ]);
  const observed: bigint[] = [];
  const client = {
    getChainId: async () => 84532,
    getBlock: async (arg: { blockNumber?: bigint; blockTag?: string }) => {
      if (arg.blockTag === "finalized") return { number: e.after.number, hash: e.after.hash };
      if (arg.blockNumber === e.before.number) return e.before;
      if (arg.blockNumber === e.after.number) return e.after;
      return { number: 11n, hash: e.receipts[0]!.blockHash };
    },
    readContract: async (arg: { functionName: string; args: string[]; blockNumber: bigint }) => {
      observed.push(arg.blockNumber);
      if (arg.functionName === "authorizationState") return true;
      return arg.args[0] === payer ? e.after.payerBalance : e.after.receiverBalance;
    },
    waitForTransactionReceipt: async ({ hash: tx }: { hash: Hex }) => {
      const row = e.guard.find((g) => g.txHash === tx)!;
      return {
        transactionHash: tx,
        blockNumber: 11n,
        blockHash: e.receipts[0]!.blockHash,
        status: "success",
        logs: [
          {
            address: TESTNET_USDC,
            data: "0x",
            topics: encodeEventTopics({
              abi,
              eventName: "AuthorizationUsed",
              args: { authorizer: payer as Address, nonce: row.nonce as Hex },
            }),
          },
          {
            address: wrongToken ? addr("c") : TESTNET_USDC,
            data: encodeAbiParameters([{ type: "uint256" }], [1000n]),
            topics: encodeEventTopics({ abi, eventName: "Transfer", args: { from: payer as Address, to: receiver as Address } }),
          },
        ],
      };
    },
  } as unknown as Parameters<typeof collectTestnetEvidence>[0];
  const result = await collectTestnetEvidence(client, payer as Address, receiver as Address, e.before, e.signed, e.guard, 2, 60_000);
  expect(observed).toEqual([16n, 16n, 16n, 16n]);
  if (wrongToken) expect(() => verifyTestnetSettlement(result)).toThrow("exact Transfer event");
  else expect(verifyTestnetSettlement(result).paidAtomic).toBe("2000");
});
