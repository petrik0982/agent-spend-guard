import type { PaymentInput, SpendRecord } from "./types.js";
import { DAY_MS, inRollingDay, isOutstanding, type HistoryMetrics, type ResolvedPolicy } from "./policy.js";

export interface SignerExposure {
  signed: bigint;
  outstanding: bigint;
  daily: bigint;
  lifetime: bigint;
}

export interface StoreTx {
  /** Optional indexed signer-only read model; all methods must use the enclosing transaction snapshot. */
  signerMetrics?(policy: ResolvedPolicy, input: PaymentInput, now: number, agent?: string): HistoryMetrics;
  signerOutstandingAtLeast?(agent: string, limit: number): boolean;
  signerExposure?(network: string, asset: string, now: number, agent?: string): SignerExposure;
  insert(r: SpendRecord): void;
  update(
    id: string,
    patch: Partial<Pick<SpendRecord, "state" | "txHash" | "amount" | "expiresAt" | "nonce" | "payer" | "validUntil">>,
  ): void;
  get(id: string): SpendRecord | undefined;
  /** Unfinished key operations never expire merely because time passed. */
  outstanding?(): SpendRecord[];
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

export type StoreReadTx = Pick<StoreTx, "get" | "since" | "outstanding" | "settledTotal" | "isKnownPayee" | "signerExposure">;

export interface SpendStore {
  /** An adapter may declare durable crash-safe transactions. Memory stores must not. */
  readonly durable?: boolean;
  /** Run `fn` as one atomic unit: no other writer may interleave between its reads and writes. */
  atomically<T>(fn: (tx: StoreTx) => T): T;
  /** Optional non-blocking read snapshot (no write reservation). */
  snapshot?<T>(fn: (tx: StoreReadTx) => T): T;
  getFlag(key: string): string | undefined;
  setFlag(key: string, value: string | undefined): void;
  close?(): void;
}

/** Dashboard reads keep store transaction semantics centralized without changing inclusive queries elsewhere. */
export function decisionRecords(tx: StoreReadTx, since: number): SpendRecord[] {
  const recent = tx.since(since);
  const ids = new Set(recent.map((r) => r.id));
  return recent.concat((tx.outstanding?.() ?? tx.since(0).filter(isOutstanding)).filter((r) => !ids.has(r.id)));
}
export const currentDailyRecords = (store: SpendStore, now: number) => {
  const read = (tx: StoreReadTx) => decisionRecords(tx, now - DAY_MS).filter((r) => inRollingDay(r.createdAt, now) || isOutstanding(r));
  return store.snapshot ? store.snapshot(read) : store.atomically(read);
};

/** A transaction is synchronous and its handle is only valid inside the callback. */
export function runStoreTransaction<T>(fn: (tx: StoreTx) => T, tx: StoreTx): T {
  let active = true;
  const scoped = Object.fromEntries(
    Object.entries(tx).map(([key, method]) => [
      key,
      (...args: unknown[]) => {
        if (!active) throw new Error("store transaction is closed");
        const result = (method as (...args: unknown[]) => unknown)(...args);
        if (key === "signerMetrics") {
          return Object.fromEntries(
            Object.entries(result as HistoryMetrics).map(([name, read]) => [
              name,
              () => {
                if (!active) throw new Error("store transaction is closed");
                return (read as () => unknown)();
              },
            ]),
          );
        }
        return result;
      },
    ]),
  ) as unknown as StoreTx;
  try {
    const result = fn(scoped);
    if (result && typeof (result as { then?: unknown }).then === "function") {
      void Promise.resolve(result).catch(() => {});
      throw new Error("store transactions must be synchronous");
    }
    return result;
  } finally {
    active = false;
  }
}

/** Terminal decisions cannot be reopened by a late callback. Signed amounts are immutable. */
export function mayUpdate(r: SpendRecord, patch: Parameters<StoreTx["update"]>[1]): boolean {
  if (r.state === "settled" || r.state === "failed" || r.state === "expired") return false;
  if (patch.amount !== undefined && patch.amount !== r.amount && r.state !== "reserved") throw new Error("signed amount is immutable");
  return true;
}

export class MemoryStore implements SpendStore {
  private rows = new Map<string, SpendRecord>();
  private totals = new Map<string, bigint>();
  private payees = new Set<string>();
  private flags = new Map<string, string>();
  private undo: Array<() => void> | undefined;

  private put<K, V>(map: Map<K, V>, key: K, value: V | undefined) {
    const old = map.get(key);
    this.undo?.push(() => {
      if (old === undefined) map.delete(key);
      else map.set(key, old);
    });
    if (value === undefined) map.delete(key);
    else map.set(key, value);
  }
  private settle(r: SpendRecord) {
    const k = `${r.network}|${r.asset.toLowerCase()}`;
    this.put(this.totals, k, (this.totals.get(k) ?? 0n) + BigInt(r.amount));
    const payee = r.payTo.toLowerCase();
    if (!this.payees.has(payee)) {
      this.undo?.push(() => this.payees.delete(payee));
      this.payees.add(payee);
    }
  }
  atomically<T>(fn: (tx: StoreTx) => T): T {
    if (this.undo) throw new Error("nested store transaction");
    this.undo = [];
    try {
      return runStoreTransaction(fn, {
        insert: (r) => {
          if (this.rows.has(r.id)) throw new Error("duplicate spend id");
          this.put(this.rows, r.id, { ...r });
          if (r.state === "settled") this.settle(r);
        },
        update: (id, patch) => {
          const r = this.rows.get(id);
          if (!r || !mayUpdate(r, patch)) return;
          const next = { ...r, ...patch };
          this.put(this.rows, id, next);
          if (next.state === "settled") this.settle(next);
        },
        presumeSpent: (cutoffMs) => {
          let n = 0;
          for (const r of this.rows.values()) {
            if ((r.state === "signed" || r.state === "disputed") && r.createdAt <= cutoffMs) {
              const next = { ...r, state: "settled" as const };
              this.put(this.rows, r.id, next);
              this.settle(next);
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
        outstanding: () => [...this.rows.values()].filter(isOutstanding).map((r) => ({ ...r })),
      });
    } catch (error) {
      for (const revert of this.undo.reverse()) revert();
      throw error;
    } finally {
      this.undo = undefined;
    }
  }
  getFlag(k: string) {
    return this.flags.get(k);
  }
  setFlag(k: string, v: string | undefined) {
    this.put(this.flags, k, v);
  }
}
