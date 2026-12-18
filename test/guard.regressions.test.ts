/**
 * Tests T1 to T5 of the independent audit (2026-12-18): behaviour of the guard that earlier tests left unpinned.
 *
 * How the gaps were found: the auditor broke the code by hand, one line at a time, and looked for changes that
 * no test noticed ("surviving mutants"). Each test below kills one of them. The comment above each test names the
 * line that was broken and what the test claims about the payment books. Every test asserts three things where it
 * makes sense: what the caller saw, what was signed, and what the books say afterwards.
 */
import { afterEach, describe, expect, it } from "vitest";
import { MemoryStore, usdc } from "../src/index.js";
import { policy, rig, type Rig } from "./helpers.js";

const open: Rig[] = [];
const make = async (...a: Parameters<typeof rig>) => {
  const r = await rig(...a);
  open.push(r);
  return r;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((r) => r.server.close()));
});

const records = (store: MemoryStore) => store.atomically((tx) => tx.since(0));
const events = (r: Rig, name: string) => r.guard.audit.entries.filter((e) => e.event === name);

// T1. Mutant: in afterSigned() the "not signed yet" filter was removed, so the first queued id was marked every time.
// Hypothesis: two identical payments in flight at once (same url, payee and amount, duplicate window off, slow server)
// are tracked separately: each gets its own "signed" event and each ends up settled with its own transaction.
describe("T1: identical payments in flight at the same time keep separate records", () => {
  it("two concurrent identical calls: two distinct signed ids, two settled records", async () => {
    const store = new MemoryStore();
    const r = await make({ "/slow": { price: usdc("0.10"), delayMs: 150 } }, policy({ duplicateWindowSeconds: 0 }), { store });
    const [a, b] = await Promise.all([r.pay(`${r.server.url}/slow`), r.pay(`${r.server.url}/slow`)]);
    expect([a.status, b.status]).toEqual([200, 200]);
    expect(r.scheme.signed).toHaveLength(2);
    const signedIds = events(r, "payment_signed").map((e) => e.data.id);
    expect(signedIds).toHaveLength(2);
    expect(new Set(signedIds).size).toBe(2); // the mutant reports the same id twice
    const rows = records(store);
    expect(rows.map((x) => x.state)).toEqual(["settled", "settled"]);
    expect(new Set(rows.map((x) => x.txHash)).size).toBe(2);
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0.2" });
  });
});

// T2 (rewritten after the audit of 2026-12-18; the original test pinned the opposite and so cemented a hole).
// Old hypothesis: "a settled amount below the reservation frees budget". That was wrong: the receipt comes from the resource
// server, which holds the signed authorization and can submit it itself, and with the exact scheme the amount is inside the
// signature. New hypothesis: whatever amount the receipt names (smaller, larger, zero, malformed), the books record exactly
// what was reserved and signed, and the audit log keeps the claim as evidence. The attack itself is test/untrusted-receipt.test.ts.
describe("T2: the receipt's amount never changes the books", () => {
  const price = usdc("0.10"); // 100000 atomic units
  const run = async (settleAmount: string) => {
    const store = new MemoryStore();
    const r = await make({ "/p": { price, settle: { amount: settleAmount } } }, policy(), { store });
    const res = await r.pay(`${r.server.url}/p`);
    expect(res.status).toBe(200);
    return { row: records(store)[0]!, r };
  };
  it("a larger claim is not recorded", async () => {
    expect((await run("999999999")).row.amount).toBe(price);
  });
  it("a smaller claim is not recorded and frees nothing", async () => {
    const { row, r } = await run("40000");
    expect(row.amount).toBe(price);
    expect(row.state).toBe("settled");
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0.1" });
  });
  it.each(["1e3", "-1", "0x10", "1.5", " 5", "", "0"])("claim %j is not recorded either", async (weird) => {
    expect((await run(weird)).row.amount).toBe(price);
  });
});

// T3. Mutant: `if (settle?.success)` became `if (settle)`.
// Hypothesis: a receipt that says success:false never counts as a completed payment. Whatever the SDK does with the
// HTTP response, the record must not end up "settled", and the audit log must carry the facilitator's reason.
describe("T3: a failed settlement is not recorded as paid", () => {
  it("success:false leaves no settled record and logs the reason", async () => {
    const store = new MemoryStore();
    const r = await make({ "/f": { price: usdc("0.10"), settle: { success: false, errorReason: "insufficient_funds" } } }, policy(), {
      store,
    });
    await r.pay(`${r.server.url}/f`).catch(() => undefined);
    const rows = records(store);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.state).toBe("disputed"); // not "failed": the server may still hold a spendable authorization
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0.1" });
    const failed = events(r, "payment_settlement_failed");
    expect(failed).toHaveLength(1);
    expect(String(failed[0]!.data.reason)).toContain("insufficient_funds");
    expect(events(r, "payment_settled")).toHaveLength(0);
  });
});

// T4. Mutant: release() no longer moved the record to "failed".
// Hypothesis: if signing throws, nothing was signed, the reservation is released, the audit log says so, and the very
// same payment can be made right afterwards (the duplicate check ignores failed attempts).
describe("T4: a failed signing attempt gives the budget back", () => {
  it("releases the reservation and allows an immediate retry", async () => {
    const store = new MemoryStore();
    const r = await make({ "/s": { price: usdc("0.10") } }, policy(), { store });
    r.scheme.failNext = 1;
    await r.pay(`${r.server.url}/s`).catch(() => undefined);
    expect(r.scheme.signed).toHaveLength(0);
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0" });
    expect(records(store).map((x) => x.state)).toEqual(["failed"]);
    expect(events(r, "payment_failed_before_signing")).toHaveLength(1);
    const again = await r.pay(`${r.server.url}/s`);
    expect(again.status).toBe(200);
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0.1" });
  });
});

// T5 (rewritten after the audit of 2026-12-18). Old hypothesis: a payment without a receipt stops counting when its authorization
// has expired (+60 s grace). That released budget for a signature the server may have spent without telling us, so the books
// forgot real money. New hypothesis: once a signature exists, a payment whose outcome we cannot confirm counts for the full
// 24 h window (the signer's rule), and not a second longer. Checked with an injected clock on both sides of the line.
describe("T5: an unconfirmed payment counts for 24 hours", () => {
  it("counts at +24 h minus 1 s, even long after the authorization expired, and is released at +24 h", async () => {
    let now = 1_800_000_000_000;
    const r = await make({ "/n": { price: usdc("1"), behavior: "no-receipt" } }, policy(), { now: () => now });
    const t0 = now;
    expect((await r.pay(`${r.server.url}/n`)).status).toBe(200);
    expect(events(r, "payment_unconfirmed")).toHaveLength(1);
    now = t0 + 60_000 + 61_000; // validity and grace are over: the old rule released it here
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1" });
    now = t0 + 86_400_000 - 1_000;
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "1" });
    now = t0 + 86_400_000 + 1_000;
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0" });
  });
});
