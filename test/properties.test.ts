/**
 * Property and model tests: an attacker we have not met, doing things we have not thought of.
 *
 * The hand-written tests check behaviours we already know about. These generate thousands of random histories (prices, clock
 * jumps of minutes to days, receipts that are honest, lying, missing or late, payments racing each other, parallel guards on
 * one database) and check statements that must hold for EVERY history. The oracle never looks inside the guard: it keeps its
 * own list of what the guard allowed and recomputes the totals from that.
 *
 * Invariants (numbering as in docs/THREAT_MODEL.md)
 *  I1  In any 24-hour window the sum of allowed payments is at most the daily budget, whatever the server answers.
 *  I2  Nothing a server says (receipt amount 0, success:false, no receipt, a receipt for another nonce) frees budget.
 *  I3  The sum of everything ever allowed is at most the lifetime budget, also across a restart (new guard, same database)
 *      and after old rows were pruned.
 *  I4  Two guards on one database never allow more together than the budget (parallel processes).
 *  I5  Once halted (kill switch) nothing is allowed until it is lifted, whatever came before.
 *  I6  A guard that is told nothing never allows more than one that is told everything: honest and hostile servers give the
 *      same allow/deny sequence (the books do not depend on receipts at all).
 * A failure prints the seed and the shrunk counter-example; set FC_SEED to replay.
 */
import fc from "fast-check";
import { mkdtempSync, rmSync, writeFileSync, existsSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterAll, describe, expect, it } from "vitest";
import { MemoryStore, SpendGuard, usdc } from "../src/index.js";
import type { SpendStore } from "../src/index.js";
import { SqliteStore } from "../src/store-sqlite.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 5, 1, 12);
const URL_ = "https://api.example.com/x";
const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "prop-"));
  dirs.push(d);
  return d;
};
const NUM_RUNS = Number(process.env.FC_RUNS ?? 150);
const seed = process.env.FC_SEED ? Number(process.env.FC_SEED) : undefined;
const params = { numRuns: NUM_RUNS, ...(seed !== undefined ? { seed } : {}) };

type Hook = (ctx: never) => Promise<unknown>;
const reqsFor = (amount: string) => ({
  scheme: "exact",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount,
  payTo: PAY_TO,
  maxTimeoutSeconds: 60,
  extra: {},
});
const payloadFor = (amount: string, nonce: string) => ({
  x402Version: 2,
  accepted: reqsFor(amount),
  payload: { authorization: { nonce, from: "0x" + "ab".repeat(20), validBefore: String(Math.floor(T0 / 1000) + 3600) } },
  resource: { url: URL_ },
});

/** A guard on a clock the test moves, with hooks driven by hand (a real server cannot be told to lie on schedule). */
function rig(
  opts: { store?: SpendStore; daily: string; total?: string; extra?: Record<string, unknown>; killSwitchFile?: string } = {
    daily: usdc("5"),
  },
) {
  let now = T0;
  const guard = new SpendGuard({
    policy: policy(
      { duplicateWindowSeconds: 0, requireResourceHostMatch: false, maxPaymentsPerMinute: 100_000, ...(opts.extra ?? {}) },
      { dailyBudget: opts.daily, maxPerPayment: usdc("100"), ...(opts.total ? { totalBudget: opts.total } : {}) },
    ),
    allowAnyHost: true,
    allowAnyPayee: true,
    store: opts.store ?? new MemoryStore(),
    now: () => now,
    ...(opts.killSwitchFile ? { killSwitchFile: opts.killSwitchFile } : {}),
  });
  const h: Record<string, Hook> = {};
  const client: Record<string, unknown> = { registerPolicy: () => client };
  for (const [n, k] of [
    ["onBeforePaymentCreation", "before"],
    ["onAfterPaymentCreation", "after"],
    ["onPaymentCreationFailure", "failure"],
    ["onPaymentResponse", "response"],
  ] as const)
    client[n] = (fn: Hook) => ((h[k] = fn), client);
  guard.attach(client as never);
  return {
    guard,
    setNow: (t: number) => void (now = t),
    advance: (ms: number) => void (now += ms),
    now: () => now,
    /** true if the guard allowed the payment */
    ask: async (amount: string) =>
      (await h.before!({ paymentRequired: { resource: { url: URL_ }, accepts: [] }, selectedRequirements: reqsFor(amount) } as never)) ===
      undefined,
    signed: (amount: string, nonce: string) =>
      h.after!({
        paymentRequired: { resource: { url: URL_ } },
        selectedRequirements: reqsFor(amount),
        paymentPayload: payloadFor(amount, nonce),
      } as never),
    respond: (amount: string, nonce: string, settle: unknown) =>
      h.response!({ paymentPayload: payloadFor(amount, nonce), requirements: reqsFor(amount), settleResponse: settle } as never),
    failed: (amount: string) =>
      h.failure!({
        paymentRequired: { resource: { url: URL_ } },
        selectedRequirements: reqsFor(amount),
        error: new Error("sign failed"),
      } as never),
  };
}

// ---- generators ------------------------------------------------------------------------------------------------------
const price = fc.constantFrom("0.01", "0.10", "0.50", "1", "2.5", "5", "7").map((p) => usdc(p));
const receipt = fc.constantFrom("honest", "zero", "fail", "none", "smaller", "wrong-nonce");
const step: fc.Arbitrary<Step> = fc.oneof(
  {
    weight: 6,
    arbitrary: fc.record({ k: fc.constant("pay" as const), amount: price, rcpt: receipt, signIt: fc.boolean(), late: fc.boolean() }),
  },
  {
    weight: 2,
    arbitrary: fc.record({
      k: fc.constant("wait" as const),
      ms: fc.oneof(fc.integer({ min: 1, max: 90_000 }), fc.integer({ min: 60_000, max: 3 * DAY })),
    }),
  },
  { weight: 1, arbitrary: fc.record({ k: fc.constant("back" as const), ms: fc.integer({ min: 1, max: 2 * 3_600_000 }) }) }, // the clock goes BACKWARDS (NTP step, VM restore)
);
type Step =
  | { k: "pay"; amount: string; rcpt: "honest" | "zero" | "fail" | "none" | "smaller" | "wrong-nonce"; signIt: boolean; late: boolean }
  | { k: "wait"; ms: number }
  | { k: "back"; ms: number };

/** Run a script against a guard; the oracle is the list of (time, amount) the guard allowed. */
async function play(r: ReturnType<typeof rig>, script: Step[], hostile: boolean) {
  const allowed: Array<{ t: number; a: bigint }> = [];
  const decisions: boolean[] = [];
  for (const [i, s] of script.entries()) {
    if (s.k === "wait") r.advance(s.ms);
    else if (s.k === "back") r.setNow(Math.max(T0, r.now() - s.ms));
    else {
      const ok = await r.ask(s.amount);
      decisions.push(ok);
      if (!ok) continue;
      allowed.push({ t: r.now(), a: BigInt(s.amount) });
      if (!s.signIt) {
        await r.failed(s.amount); // the signer refused or crashed before any signature existed: the reservation is given back
        allowed.pop(); // ... and so the oracle forgets it too: nothing was ever signed
        continue;
      }
      const nonce = "0x" + randomBytes(32).toString("hex") + "";
      await r.signed(s.amount, nonce);
      if (s.late) r.advance(5 * 60_000);
      const answer = hostile ? s.rcpt : "honest";
      if (answer === "honest") await r.respond(s.amount, nonce, { success: true, transaction: `0x${i}` });
      else if (answer === "zero") await r.respond(s.amount, nonce, { success: true, transaction: `0x${i}`, amount: "0" });
      else if (answer === "smaller") await r.respond(s.amount, nonce, { success: true, transaction: `0x${i}`, amount: "1" });
      else if (answer === "fail") await r.respond(s.amount, nonce, { success: false, transaction: "", errorReason: "nope" });
      else if (answer === "wrong-nonce") await r.respond(s.amount, "0x" + "ee".repeat(32), { success: false, transaction: "" });
      // "none": no receipt at all
    }
  }
  return { allowed, decisions };
}

/** Largest sum of allowed payments inside any 24 h window, from the oracle's own list. The clock may have gone back, so
 *  the window is taken over the times the guard saw, not over their order. */
function worstWindow(allowed: Array<{ t: number; a: bigint }>): bigint {
  let worst = 0n;
  for (const x of allowed) {
    const sum = allowed.filter((y) => y.t > x.t - DAY && y.t <= x.t).reduce((s, y) => s + y.a, 0n);
    if (sum > worst) worst = sum;
  }
  return worst;
}

describe("I1 + I2: the daily budget holds against any server and any clock", () => {
  it("random histories with lying, missing and late receipts and a clock that jumps", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 60 }), async (script) => {
        const r = rig({ daily: usdc("5") });
        const { allowed } = await play(r, script, true);
        // forward-moving clock only for the strict statement: with a backward jump the guard sees an older "now" and the
        // window is measured on the clock it has, which is what worstWindow does with the recorded times
        expect(worstWindow(allowed) <= BigInt(usdc("5"))).toBe(true);
      }),
      params,
    );
  }, 300_000);
});

describe("I6: the books do not depend on what the server says", () => {
  it("honest and hostile servers give the same sequence of allow/deny decisions", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 50 }), async (script) => {
        const a = await play(rig({ daily: usdc("5") }), script, false);
        const b = await play(rig({ daily: usdc("5") }), script, true);
        // A receipt, honest or not, never changes the books (I2), so the two runs must make exactly the same decisions.
        expect(b.decisions).toEqual(a.decisions);
        expect(worstWindow(b.allowed) <= BigInt(usdc("5"))).toBe(true);
      }),
      params,
    );
  }, 300_000);
});

describe("I3: the lifetime budget survives restarts and pruning", () => {
  // Payments spread over days (so the 24 h window forgets them), restarts and pruning in between. The budget over all
  // time is 12; the daily budget is far above it, so only the lifetime rule can stop the spending.
  const lifeStep = fc.record({
    amount: price,
    gapMs: fc.oneof(fc.constant(0), fc.integer({ min: 1, max: 3 * 3_600_000 }), fc.integer({ min: DAY, max: 2 * DAY })),
    op: fc.constantFrom("keep", "keep", "restart", "prune"),
    signIt: fc.boolean(),
  });
  it("sum of everything ever signed stays under the lifetime budget with new guards on the same file and old rows pruned", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(lifeStep, { minLength: 1, maxLength: 40 }), async (script) => {
        const file = join(tmp(), "s.db");
        const total = usdc("12");
        let store = new SqliteStore(file);
        let r = rig({ store, daily: usdc("1000"), total });
        let signedSum = 0n;
        let clock = T0;
        for (const s of script) {
          clock += s.gapMs;
          if (s.op === "restart") {
            store.close();
            store = new SqliteStore(file);
            r = rig({ store, daily: usdc("1000"), total });
          }
          r.setNow(clock);
          if (s.op === "prune") store.prune(3 * DAY, clock);
          if (!(await r.ask(s.amount))) continue;
          if (s.signIt) {
            await r.signed(s.amount, "0x" + randomBytes(32).toString("hex"));
            signedSum += BigInt(s.amount);
          } else await r.failed(s.amount);
        }
        store.close();
        expect(signedSum <= BigInt(total)).toBe(true);
      }),
      { ...params, numRuns: Math.min(NUM_RUNS, 80) },
    );
  }, 300_000);
});

describe("I4: parallel guards on one database", () => {
  it("N guards racing for the same budget never allow more together than the budget", async () => {
    await fc.assert(
      fc.asyncProperty(fc.integer({ min: 2, max: 6 }), fc.array(price, { minLength: 4, maxLength: 24 }), async (guards, prices) => {
        const dir = tmp();
        const file = join(dir, "s.db");
        const rigs = Array.from({ length: guards }, () => rig({ store: new SqliteStore(file), daily: usdc("5") }));
        const results = await Promise.all(prices.map((p, i) => rigs[i % guards]!.ask(p).then((ok) => (ok ? BigInt(p) : 0n))));
        expect(results.reduce((a, b) => a + b, 0n) <= BigInt(usdc("5"))).toBe(true);
      }),
      { ...params, numRuns: Math.min(NUM_RUNS, 60) },
    );
  }, 300_000);
});

describe("I5: a kill switch stops everything, always", () => {
  it("while the file exists nothing is allowed, at any point of any history; after removal payments work again", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 30 }), fc.nat(29), async (script, at) => {
        const dir = tmp();
        const ks = join(dir, "STOP");
        const r = rig({ daily: usdc("1000"), killSwitchFile: ks });
        const cut = Math.min(at, script.length - 1);
        await play(r, script.slice(0, cut), true);
        writeFileSync(ks, "stop");
        const allowedWhileStopped = await Promise.all(["0.01", "1"].map((p) => r.ask(usdc(p))));
        expect(allowedWhileStopped).toEqual([false, false]);
        if (existsSync(ks)) unlinkSync(ks);
        // the file is gone: the guard may pay again (it is not latched by accident), within its budget
        expect(await r.ask(usdc("0.01"))).toBe(true);
      }),
      { ...params, numRuns: Math.min(NUM_RUNS, 60) },
    );
  }, 300_000);
});
