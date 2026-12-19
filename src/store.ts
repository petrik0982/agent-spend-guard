import type { SpendRecord } from "./types.js";
import { DAY_MS, inRollingDay } from "./policy.js";

export interface StoreTx {
  insert(r: SpendRecord): void;
  update(
    id: string,
    patch: Partial<Pick<SpendRecord, "state" | "txHash" | "amount" | "expiresAt" | "nonce" | "payer" | "validUntil">>,
  ): void;
  get(id: string): SpendRecord | undefined;
  /** All records created at or after `sinceMs`, oldest first. Pass 0 for everything. */
  since(sinceMs: number): SpendRecord[];
  /**
   * Everything ever settled for this network and asset, in atomic units, however old. Kept as a running total so that a
   * lifetime budget does not have to read the whole history on every payment, and so that old rows can be pruned.
   */
  settledTotal(network: string, asset: string): bigint;
  /**
   * Presume spent every signature (state signed or disputed) created at or before `cutoffMs` that nobody resolved: it leaves
   * the 24 h window, and a signature that was possibly spent must not simply vanish from the lifetime books. Returns how many.
   */
  presumeSpent(cutoffMs: number): number;
  /** True once any payment to this recipient has settled, however long ago. */
  isKnownPayee(payTo: string): boolean;
}

export interface SpendStore {
  /** Run `fn` as one atomic unit: no other writer may interleave between its reads and writes. */
  atomically<T>(fn: (tx: StoreTx) => T): T;
  getFlag(key: string): string | undefined;
  setFlag(key: string, value: string | undefined): void;
  close?(): void;
}

/** Dashboard reads keep store transaction semantics centralized without changing inclusive queries elsewhere. */
export const currentDailyRecords = (store: SpendStore, now: number) =>
  store.atomically((tx) => tx.since(now - DAY_MS).filter((r) => inRollingDay(r.createdAt, now)));

export class MemoryStore implements SpendStore {
  private rows = new Map<string, SpendRecord>();
  private totals = new Map<string, bigint>();
  private payees = new Set<string>();
  private settle(r: SpendRecord) {
    const k = `${r.network}|${r.asset.toLowerCase()}`;
    this.totals.set(k, (this.totals.get(k) ?? 0n) + BigInt(r.amount));
    this.payees.add(r.payTo.toLowerCase());
  }
  private flags = new Map<string, string>();
  atomically<T>(fn: (tx: StoreTx) => T): T {
    // Node runs this synchronously, so nothing can interleave.
    return fn({
      insert: (r) => {
        this.rows.set(r.id, { ...r });
        if (r.state === "settled") this.settle(r);
      },
      update: (id, patch) => {
        const r = this.rows.get(id);
        if (!r) return;
        const was = r.state;
        Object.assign(r, patch);
        if (was !== "settled" && r.state === "settled") this.settle(r); // counted once, at the moment it becomes settled
      },
      presumeSpent: (cutoffMs) => {
        let n = 0;
        for (const r of this.rows.values()) {
          if ((r.state === "signed" || r.state === "disputed") && r.createdAt <= cutoffMs) {
            r.state = "settled";
            this.settle(r);
            n++;
          }
        }
        return n;
      },
      settledTotal: (network, asset) => this.totals.get(`${network}|${asset.toLowerCase()}`) ?? 0n,
      isKnownPayee: (payTo) => this.payees.has(payTo.toLowerCase()),
      get: (id) => {
        const r = this.rows.get(id);
        return r ? { ...r } : undefined;
      },
      since: (ms) =>
        [...this.rows.values()]
          .filter((r) => r.createdAt >= ms)
          .sort((a, b) => a.createdAt - b.createdAt)
          .map((r) => ({ ...r })),
    });
  }
  getFlag(k: string) {
    return this.flags.get(k);
  }
  setFlag(k: string, v: string | undefined) {
    if (v === undefined) this.flags.delete(k);
    else this.flags.set(k, v);
  }
}
