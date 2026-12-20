// Reference collector for a separately operated qualification service; not a runtime dependency.
import { createHash, sign, verify, type KeyObject } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import type { FinancialBatch, FinancialEvent, FinancialReceipt } from "../../src/financial-outbox.js";

export type SignedReceipt = FinancialReceipt & { after: number; through: number; signature: string };
const bytes = (r: Omit<SignedReceipt, "signature">) => Buffer.from(JSON.stringify([r.stream, r.after, r.through, r.digest]));
const digest = (b: FinancialBatch) =>
  createHash("sha256")
    .update(JSON.stringify([b.stream, b.after, b.events]))
    .digest("hex");

export function verifyReceipt(batch: FinancialBatch, receipt: SignedReceipt, key: KeyObject): FinancialReceipt {
  if (
    receipt.stream !== batch.stream ||
    receipt.digest !== batch.digest ||
    receipt.after !== batch.after ||
    receipt.through !== batch.events.at(-1)?.seq ||
    !verify(null, bytes(receipt), key, Buffer.from(receipt.signature, "base64"))
  )
    throw new Error("invalid independent collector receipt");
  return { stream: receipt.stream, digest: receipt.digest };
}

/** Pin the stream out of band. No auto-registration or resetting an existing stream. */
export class ReferenceCollector {
  private readonly db: DatabaseSync;
  constructor(
    path: string,
    private readonly stream: string,
    private readonly key: KeyObject,
  ) {
    this.db = new DatabaseSync(path);
    try {
      this.db.exec(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS identity (stream TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY,event TEXT NOT NULL,payload TEXT NOT NULL);",
      );
      this.db.exec("BEGIN IMMEDIATE");
      const identity = this.db.prepare("SELECT stream FROM identity").get();
      if (identity && identity.stream !== stream) throw new Error("collector stream mismatch");
      if (!identity) this.db.prepare("INSERT INTO identity VALUES (?)").run(stream);
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.close();
      throw e;
    }
  }
  close() {
    this.db.close();
  }
  get head(): number {
    return Number(this.db.prepare("SELECT coalesce(max(seq),0) AS head FROM events").get()!.head);
  }
  event(seq: number): FinancialEvent | undefined {
    return this.db.prepare("SELECT seq,event,payload FROM events WHERE seq=?").get(seq) as unknown as FinancialEvent | undefined;
  }
  commit(batch: FinancialBatch): SignedReceipt {
    if (
      batch.stream !== this.stream ||
      !Number.isSafeInteger(batch.after) ||
      batch.after < 0 ||
      !Array.isArray(batch.events) ||
      batch.events.length < 1 ||
      batch.events.length > 1000 ||
      digest(batch) !== batch.digest
    )
      throw new Error("invalid collector batch");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const head = this.head;
      if (batch.after > head) throw new Error("collector missing prefix");
      let seq = batch.after;
      for (const event of batch.events) {
        if (!Number.isSafeInteger(event.seq) || event.seq !== ++seq || typeof event.event !== "string" || typeof event.payload !== "string")
          throw new Error("collector sequence gap");
        const old = this.event(seq);
        if (old) {
          if (old.event !== event.event || old.payload !== event.payload) throw new Error("collector conflicting event");
        } else {
          if (seq <= head) throw new Error("collector missing history");
          this.db.prepare("INSERT INTO events VALUES (?,?,?)").run(seq, event.event, event.payload);
        }
      }
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
    const receipt = { stream: batch.stream, after: batch.after, through: batch.events.at(-1)!.seq, digest: batch.digest };
    return { ...receipt, signature: sign(null, bytes(receipt), this.key).toString("base64") };
  }

  /** Raw SQLite read, independent of the source adapter. Lost ack is acceptable only if the
   * entire collector-ahead prefix is still present and byte-identical in the local queue.
   * This observer must run while writers are quiesced; this is not a live atomic two-host snapshot.
   */
  inspectSource(path: string): "consistent" | "inconsistent" {
    const source = new DatabaseSync(path, { readOnly: true });
    try {
      const state = source.prepare("SELECT stream,acknowledged FROM financial_outbox_state WHERE singleton=1").get();
      const head = this.head;
      if (
        !state ||
        state.stream !== this.stream ||
        typeof state.acknowledged !== "number" ||
        !Number.isSafeInteger(state.acknowledged) ||
        state.acknowledged < 0 ||
        state.acknowledged > head
      )
        return "inconsistent";
      const fetch = source.prepare("SELECT seq,event,payload FROM financial_outbox WHERE seq=?");
      for (let seq = state.acknowledged + 1; seq <= head; seq++) {
        const a = fetch.get(seq),
          b = this.event(seq);
        if (!a || !b || a.event !== b.event || a.payload !== b.payload) return "inconsistent";
      }
      return "consistent";
    } finally {
      source.close();
    }
  }
}
