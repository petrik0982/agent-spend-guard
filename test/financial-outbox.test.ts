import { expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SqliteStore } from "../src/store-sqlite.js";
import type { SpendRecord } from "../src/types.js";
const record: SpendRecord = {
  id: "one",
  createdAt: 1,
  expiresAt: 2,
  state: "signing",
  network: "eip155:84532",
  asset: "asset",
  amount: "900719925474099312345",
  payTo: "recipient",
  scheme: "exact",
  host: "agent",
  url: "https://secret.invalid/token",
};

it("commits transitions and audit intent together, retries lost collector responses, and acknowledges only the exact pending prefix", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-outbox-"));
  const path = join(dir, "ledger.db");
  let store = new SqliteStore(path);
  try {
    let outbox = store.financialOutbox();
    expect(() => outbox.peek()).toThrow("not enabled");
    const stream = outbox.enable();
    expect(outbox.enable()).toBe(stream);
    expect(() =>
      store.atomically((tx) => {
        tx.insert(record);
        throw new Error("crash");
      }),
    ).toThrow("crash");
    expect(outbox.peek().events).toEqual([]);
    store.atomically((tx) => {
      tx.insert(record);
      tx.update(record.id, { state: "signed" });
      store.setFlag("haltEpoch", "1");
      store.setFlag("halted", "secret reason");
    });
    const first = outbox.peek(2);
    expect(first.events.map((e) => e.event)).toEqual(["spend.insert", "spend.update"]);
    expect(first.events[0]!.payload).toContain(record.amount);
    expect(JSON.stringify(outbox.peek())).not.toContain("secret");
    await expect(
      outbox.deliver(async () => {
        throw new Error("response lost");
      }, 2),
    ).rejects.toThrow("response lost");
    store.close();
    store = new SqliteStore(path);
    outbox = store.financialOutbox();
    expect(outbox.peek(2)).toEqual(first);
    expect(() => outbox.acknowledge(first, { stream, digest: "wrong" })).toThrow("pending prefix");
    expect(() => outbox.acknowledge({ ...first, after: 3 }, first)).toThrow("pending prefix");
    expect(await outbox.deliver(async (batch) => ({ stream: batch.stream, digest: batch.digest }), 2)).toBe(2);
    expect(() => outbox.acknowledge(first, first)).toThrow("pending prefix");
    expect(outbox.peek().events.map((e) => e.event)).toEqual(["flag.insert", "flag.insert"]);
    await outbox.deliver(async (batch) => batch);
    expect(outbox.peek().events).toEqual([]);
    store.setFlag("halted", undefined);
    expect(outbox.peek().events[0]!.seq).toBeGreaterThan(first.events[1]!.seq);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
