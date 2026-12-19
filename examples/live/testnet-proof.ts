// Test-only independent receipt oracle. It accepts normalized chain observations, not facilitator claims.
import type { SpendRecord } from "../../src/types.js";
import { decodeEventLog, parseAbi, type Address, type Hex, type PublicClient, type Transport } from "viem";

import { baseSepolia } from "viem/chains";
type TestnetClient = PublicClient<Transport, typeof baseSepolia>;

export const TESTNET_NETWORK = "eip155:84532";
export const TESTNET_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const TESTNET_PAYMENT = 1000n;
export const TESTNET_CAP = 2n * TESTNET_PAYMENT;
const abi = parseAbi([
  "function balanceOf(address) view returns (uint256)",
  "function authorizationState(address, bytes32) view returns (bool)",
  "event Transfer(address indexed from, address indexed to, uint256 value)",
  "event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce)",
]);
const same = (a: string | undefined, b: string) => a?.toLowerCase() === b.toLowerCase();
const hash = (s: string | undefined): s is Hex => typeof s === "string" && /^0x[0-9a-fA-F]{64}$/.test(s);
function requireFact(ok: unknown, fact: string): asserts ok {
  if (!ok) throw new Error("testnet proof: " + fact);
}
export type Snapshot = {
  number: bigint;
  hash: Hex;
  payerBalance: bigint;
  receiverBalance: bigint;
};
export type ReceiptObservation = {
  tx: Hex;
  blockNumber: bigint;
  blockHash: Hex;
  success: boolean;
  canonical: boolean;
  used: string[];
  transfers: { from: string; to: string; value: bigint }[];
};
export interface SettlementEvidence {
  payer: string;
  receiver: string;
  before: Snapshot;
  after: Snapshot;
  beforeCanonical: boolean;
  afterCanonical: boolean;
  signed: SpendRecord[];
  guard: SpendRecord[];
  receipts: ReceiptObservation[];
  usedAtFinalizedBlock: string[];
  providerCalls: number;
}

/** Exactly two independent successful payments; no duplicate, stray or unresolved signed liability. */
export function verifyTestnetSettlement(e: SettlementEvidence) {
  requireFact(!same(e.payer, e.receiver), "payer and receiver must differ");
  requireFact(e.beforeCanonical && e.afterCanonical && e.after.number > e.before.number, "canonical increasing snapshots");
  requireFact(e.before.payerBalance - e.after.payerBalance === TESTNET_CAP, "payer balance delta");
  requireFact(e.after.receiverBalance - e.before.receiverBalance === TESTNET_CAP, "receiver balance delta");
  requireFact(e.providerCalls === 2 && e.signed.length === 2 && e.guard.length === 2 && e.receipts.length === 2, "exact payment census");
  const nonces = new Set<string>(),
    transactions = new Set<string>();
  for (const row of e.signed) {
    requireFact(
      row.state === "signed" &&
        row.network === TESTNET_NETWORK &&
        same(row.asset, TESTNET_USDC) &&
        same(row.payer, e.payer) &&
        same(row.payTo, e.receiver) &&
        row.amount === String(TESTNET_PAYMENT) &&
        hash(row.nonce),
      "signer row identity and amount",
    );
    const nonce = row.nonce.toLowerCase();
    requireFact(!nonces.has(nonce), "unique signer nonce");
    nonces.add(nonce);
    const matches = e.guard.filter((g) => same(g.nonce, nonce));
    const g = matches[0];
    requireFact(
      matches.length === 1 &&
        g &&
        g.state === "settled" &&
        same(g.payer, e.payer) &&
        same(g.payTo, e.receiver) &&
        same(g.asset, TESTNET_USDC) &&
        g.network === TESTNET_NETWORK &&
        g.amount === row.amount &&
        hash(g.txHash),
      "exact guard correlation",
    );
    const tx = g.txHash.toLowerCase();
    requireFact(!transactions.has(tx), "unique transaction");
    transactions.add(tx);
    const receipts = e.receipts.filter((r) => same(r.tx, tx));
    const r = receipts[0];
    requireFact(
      receipts.length === 1 && r && r.success && r.canonical && r.blockNumber > e.before.number && r.blockNumber <= e.after.number,
      "successful finalized canonical receipt",
    );
    requireFact(r.used.length === 1 && same(r.used[0], nonce), "matching AuthorizationUsed event");
    const fromPayer = r.transfers.filter((t) => same(t.from, e.payer));
    requireFact(
      fromPayer.length === 1 && same(fromPayer[0]?.to, e.receiver) && fromPayer[0]?.value === TESTNET_PAYMENT,
      "exact Transfer event",
    );
  }
  requireFact(
    e.usedAtFinalizedBlock.length === nonces.size &&
      new Set(e.usedAtFinalizedBlock.map((n) => n.toLowerCase())).size === nonces.size &&
      e.usedAtFinalizedBlock.every((n) => nonces.has(n.toLowerCase())),
    "finalized nonce states",
  );
  return {
    network: TESTNET_NETWORK,
    asset: TESTNET_USDC,
    payer: e.payer,
    receiver: e.receiver,
    paidAtomic: String(TESTNET_CAP),
    providerCalls: e.providerCalls,
    before: {
      block: String(e.before.number),
      hash: e.before.hash,
      payer: String(e.before.payerBalance),
      receiver: String(e.before.receiverBalance),
    },
    after: {
      block: String(e.after.number),
      hash: e.after.hash,
      payer: String(e.after.payerBalance),
      receiver: String(e.after.receiverBalance),
    },
    payments: e.guard.map((g) => ({ nonce: g.nonce, transaction: g.txHash, amount: g.amount })),
    receipts: e.receipts.map((r) => ({ transaction: r.tx, block: String(r.blockNumber), blockHash: r.blockHash })),
  };
}

export async function snapshot(client: TestnetClient, payer: Address, receiver: Address, tag: "latest" | "finalized"): Promise<Snapshot> {
  const block = await client.getBlock({ blockTag: tag });
  requireFact(block.number !== null && hash(block.hash), "block identity");
  const balance = (address: Address) =>
    client.readContract({
      address: TESTNET_USDC,
      abi,
      functionName: "balanceOf",
      args: [address],
      blockNumber: block.number,
    });
  const [payerBalance, receiverBalance] = await Promise.all([balance(payer), balance(receiver)]);
  return { number: block.number, hash: block.hash, payerBalance, receiverBalance };
}

export async function collectTestnetEvidence(
  client: TestnetClient,
  payer: Address,
  receiver: Address,
  before: Snapshot,
  signed: SpendRecord[],
  guard: SpendRecord[],
  providerCalls: number,
  timeoutMs: number,
): Promise<SettlementEvidence> {
  requireFact((await client.getChainId()) === 84532, "wrong chain");
  requireFact(guard.length === 2 && signed.length === 2, "expected two settlements before finality wait");
  const receipts = await Promise.all(
    guard.map(async (g) => {
      requireFact(hash(g.txHash), "missing transaction hash");
      return client.waitForTransactionReceipt({ hash: g.txHash, timeout: 120_000, retryCount: 3 });
    }),
  );
  const start = Date.now();
  const deadline = start + timeoutMs;
  const target = receipts.reduce((n, r) => (r.blockNumber > n ? r.blockNumber : n), 0n);
  let after: Snapshot;
  for (;;) {
    after = await snapshot(client, payer, receiver, "finalized");
    const remaining = target > after.number ? target - after.number : 0n;
    console.log(
      `Finality: target=${target} finalized=${after.number} remaining=${remaining} elapsed=${Math.floor((Date.now() - start) / 1000)}s`,
    );
    if (remaining === 0n) break;
    requireFact(Date.now() < deadline, "finality timeout (inconclusive; never retry payments)");
    await new Promise((resolve) => setTimeout(resolve, Math.min(12_000, Math.max(0, deadline - Date.now()))));
  }
  const canonical = async (number: bigint, expected: Hex) =>
    same((await client.getBlock({ blockNumber: number })).hash ?? undefined, expected);
  const observations = await Promise.all(
    receipts.map(async (r): Promise<ReceiptObservation> => {
      const used: string[] = [],
        transfers: ReceiptObservation["transfers"] = [];
      for (const log of r.logs) {
        if (!same(log.address, TESTNET_USDC)) continue;
        try {
          const event = decodeEventLog({ abi, data: log.data, topics: log.topics });
          if (event.eventName === "AuthorizationUsed" && same(event.args.authorizer, payer)) used.push(event.args.nonce);
          if (event.eventName === "Transfer") transfers.push(event.args);
        } catch {
          // Other contract events do not establish settlement; mandatory events are checked by the oracle.
        }
      }
      return {
        tx: r.transactionHash,
        blockNumber: r.blockNumber,
        blockHash: r.blockHash,
        success: r.status === "success",
        canonical: await canonical(r.blockNumber, r.blockHash),
        used,
        transfers,
      };
    }),
  );
  const usedAtFinalizedBlock: string[] = [];
  for (const r of signed) {
    requireFact(hash(r.nonce), "missing signer nonce");
    if (
      await client.readContract({
        address: TESTNET_USDC,
        abi,
        functionName: "authorizationState",
        args: [payer, r.nonce],
        blockNumber: after.number,
      })
    )
      usedAtFinalizedBlock.push(r.nonce);
  }
  return {
    payer,
    receiver,
    before,
    after,
    signed,
    guard,
    receipts: observations,
    providerCalls,
    usedAtFinalizedBlock,
    beforeCanonical: await canonical(before.number, before.hash),
    afterCanonical: await canonical(after.number, after.hash),
  };
}
