import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { prepareSql } from "./sqlite-statement.js";

export interface FinancialEvent {
  seq: number;
  event: string;
  payload: string;
}
export interface FinancialBatch {
  stream: string;
  after: number;
  events: FinancialEvent[];
  digest: string;
}
export interface FinancialReceipt {
  stream: string;
  digest: string;
}

/** The collector must commit before acknowledging, with uniqueness on (stream, seq) and conflict detection. */
export type FinancialCollector = (batch: FinancialBatch) => Promise<FinancialReceipt>;

const digestOf = (stream: string, after: number, events: FinancialEvent[]) =>
  createHash("sha256")
    .update(JSON.stringify([stream, after, events]))
    .digest("hex");

// These triggers are part of the source transaction, including direct SQL lifecycle and prune mutations.
// No bearer token, raw signature, request URL, arbitrary flags or halt reason is copied into this stream.
export function migrateFinancialOutbox(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE financial_outbox_state (
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), stream TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE financial_outbox (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, payload TEXT NOT NULL
    );
  `);
  for (const [action, row] of [
    ["INSERT", "NEW"],
    ["UPDATE", "NEW"],
    ["DELETE", "OLD"],
  ] as const) {
    const oldState = action === "INSERT" ? "NULL" : "OLD.state";
    db.exec(`
      CREATE TRIGGER financial_spend_${action.toLowerCase()} AFTER ${action} ON spends
      WHEN EXISTS (SELECT 1 FROM financial_outbox_state)
      BEGIN
        INSERT INTO financial_outbox(event,payload) VALUES ('spend.${action.toLowerCase()}',
          json_object('id',${row}.id,'previousState',${oldState},'state',${row}.state,
          'amount',${row}.amount,'network',${row}.network,'asset',${row}.asset,
          'payer',${row}.payer,'payTo',${row}.pay_to,'nonce',${row}.nonce,'txHash',${row}.tx_hash,
          'createdAt',${row}.created_at,'expiresAt',${row}.expires_at,'validUntil',${row}.valid_until,'agent',${row}.host));
      END;
      CREATE TRIGGER financial_flag_${action.toLowerCase()} AFTER ${action} ON flags
      WHEN ${row}.key IN ('halted','haltEpoch') AND EXISTS (SELECT 1 FROM financial_outbox_state)
      BEGIN
        INSERT INTO financial_outbox(event,payload) VALUES ('flag.${action.toLowerCase()}',
          json_object('key',${row}.key,'epoch',CASE WHEN ${row}.key='haltEpoch' THEN ${row}.value ELSE NULL END));
      END;
    `);
  }
}

/** Opt-in journal of committed transitions. The existing synchronous keyed audit is still mandatory. */
export class FinancialOutbox {
  constructor(private readonly db: DatabaseSync) {}

  enable(): string {
    prepareSql(this.db, "INSERT OR IGNORE INTO financial_outbox_state(singleton,stream) VALUES (1,?)").run(randomUUID());
    return this.state().stream;
  }

  private state(): { stream: string; acknowledged: number } {
    const s = prepareSql(this.db, "SELECT stream,acknowledged FROM financial_outbox_state WHERE singleton=1").get() as
      { stream: string; acknowledged: number } | undefined;
    if (!s || !Number.isSafeInteger(s.acknowledged)) throw new Error("financial outbox not enabled or invalid cursor");
    return s;
  }

  private transaction<T>(write: boolean, fn: () => T): T {
    this.db.exec(write ? "BEGIN IMMEDIATE" : "BEGIN");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (e) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* FULL/IOERR can already roll back */
      }
      throw e;
    }
  }

  private read(limit: number): FinancialBatch {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw new Error("outbox batch limit must be 1..1000");
    const { stream, acknowledged: after } = this.state();
    const events = prepareSql(this.db, "SELECT seq,event,payload FROM financial_outbox WHERE seq>? ORDER BY seq LIMIT ?").all(
      after,
      limit,
    ) as unknown as FinancialEvent[];
    if (events.some((event) => !Number.isSafeInteger(event.seq))) throw new Error("outbox cursor overflow");
    return { stream, after, events, digest: digestOf(stream, after, events) };
  }

  peek(limit = 100): FinancialBatch {
    return this.transaction(false, () => this.read(limit));
  }

  /** Only after the external collector has durably committed this exact prefix. Stale or forged acknowledgments fail. */
  acknowledge(batch: FinancialBatch, receipt: FinancialReceipt): void {
    this.transaction(true, () => {
      const current = this.read(batch.events.length);
      if (
        batch.stream !== current.stream ||
        batch.after !== current.after ||
        batch.digest !== digestOf(batch.stream, batch.after, batch.events) ||
        batch.digest !== current.digest ||
        receipt.stream !== current.stream ||
        receipt.digest !== current.digest
      )
        throw new Error("outbox acknowledgement does not match pending prefix");
      const seq = current.events.at(-1)!.seq;
      prepareSql(this.db, "UPDATE financial_outbox_state SET acknowledged=? WHERE singleton=1").run(seq);
      prepareSql(this.db, "DELETE FROM financial_outbox WHERE seq<=?").run(seq);
    });
  }

  /** No transaction is held over network I/O. A lost response leaves the batch available for deduplicated retry. */
  async deliver(collector: FinancialCollector, limit = 100): Promise<number> {
    const batch = this.peek(limit);
    if (batch.events.length === 0) return 0;
    const receipt = await collector(batch);
    this.acknowledge(batch, receipt);
    return batch.events.length;
  }
}
