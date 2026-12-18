import type { SpendRecord } from "./types.js";

export interface StoreTx {
  insert(r: SpendRecord): void;
  update(id: string, patch: Partial<Pick<SpendRecord, "state" | "txHash" | "amount" | "expiresAt">>): void;
  get(id: string): SpendRecord | undefined;
  /** All records created at or after `sinceMs`, oldest first. Pass 0 for everything. */
  since(sinceMs: number): SpendRecord[];
}

export interface SpendStore {
  /** Run `fn` as one atomic unit: no other writer may interleave between its reads and writes. */
  atomically<T>(fn: (tx: StoreTx) => T): T;
  getFlag(key: string): string | undefined;
  setFlag(key: string, value: string | undefined): void;
  close?(): void;
}

export class MemoryStore implements SpendStore {
  private rows = new Map<string, SpendRecord>();
  private flags = new Map<string, string>();
  atomically<T>(fn: (tx: StoreTx) => T): T {
    // Node runs this synchronously, so nothing can interleave.
    return fn({
      insert: (r) => void this.rows.set(r.id, { ...r }),
      update: (id, patch) => {
        const r = this.rows.get(id);
        if (r) Object.assign(r, patch);
      },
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
