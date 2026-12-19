import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { SignerService, sha256Hex } from "../../src/signer/index.js";
import { MemoryStore } from "../../src/store.js";
import { START } from "./signer-model.js";

import { assets, payer, payee, signature as sig, request, typed, parameters } from "./fixtures.js";
const asset = assets[0];

type Command =
  | { kind: "start"; nonce: number }
  | { kind: "finish"; slot: number; fail: boolean }
  | { kind: "halt" }
  | { kind: "resume" }
  | { kind: "restart" };
type Pending = { resolve: (s: `0x${string}`) => void; reject: (e: Error) => void; result?: Promise<boolean> };

async function exercise(commands: Command[]) {
  // Independent model: every started key call holds one unit until a definitive failure.
  // Admission and completion are separate transitions. A halt fences every earlier key operation.
  const charged = new Set<number>();
  const seen = new Set<number>();
  const active: number[] = [];
  const provider = new Map<number, Pending>();
  let keyCalls = 0;
  let halted = false;
  let epoch = 0;
  const admitted = new Map<number, number>();
  const store = new MemoryStore();
  let invokingNonce = -1;
  const build = () =>
    new SignerService({
      store,
      now: () => START,
      account: {
        address: payer,
        signTypedData: () => {
          keyCalls++;
          return new Promise((resolve, reject) => {
            if (provider.has(invokingNonce)) throw new Error("unexpected duplicate provider invocation");
            provider.set(invokingNonce, { resolve, reject });
          });
        },
      },
      adminTokenSha256: sha256Hex("schedule-admin"),
      agents: {
        a: {
          tokenSha256: sha256Hex("schedule-agent"),
          policy: {
            assets: [{ network: "eip155:84532", asset, symbol: "UNIT", decimals: 0, maxPerPayment: "1", dailyBudget: "3" }],
            allowedPayTo: [payee],
            duplicateWindowSeconds: 0,
            maxPaymentsPerMinute: 100,
          },
        },
      },
    });
  let signer = build();
  const finish = async (slot: number, fail: boolean) => {
    if (active.length === 0) return;
    const pos = slot % active.length;
    const n = active[pos]!;
    active.splice(pos, 1);
    const pending = provider.get(n)!;
    if (fail) {
      charged.delete(n);
      pending.reject(new Error("definite pre-sign failure"));
    } else pending.resolve(sig);
    expect(await pending.result).toBe(!fail && !halted && admitted.get(n) === epoch);
    provider.delete(n);
  };
  try {
    for (const [index, cmd] of commands.entries()) {
      const context = JSON.stringify(commands.slice(0, index + 1));
      if (cmd.kind === "start") {
        const expected = !halted && !seen.has(cmd.nonce) && charged.size < 3;
        invokingNonce = cmd.nonce;
        const before = keyCalls;
        const result = signer.signTypedData("a", typed(request(cmd.nonce, { agent: "a", amount: 1 }), START)).then(
          (s) => {
            expect(s).toBe(sig);
            return true;
          },
          (error: unknown) => {
            expect(error).toHaveProperty("name", "SignerDenied");
            return false;
          },
        );
        // No unresolved promises are awaited until the generated finish event.
        expect(keyCalls - before, context).toBe(expected ? 1 : 0);
        if (expected) {
          active.push(cmd.nonce);
          admitted.set(cmd.nonce, epoch);
          charged.add(cmd.nonce);
          seen.add(cmd.nonce);
          provider.get(cmd.nonce)!.result = result;
        } else expect(await result, context).toBe(false);
      } else if (cmd.kind === "finish") await finish(cmd.slot, cmd.fail);
      else if (cmd.kind === "halt") {
        halted = true;
        epoch++;
        signer.halt("test stop");
      } else if (cmd.kind === "resume") {
        halted = false;
        signer.resume();
      } else signer = build(); // shared ledger, older provider callbacks remain in flight
      expect(signer.stats("a").agents[0]!.assets[0]!.signed24h, context).toBe(String(charged.size));
      expect(Boolean(signer.haltedReason()), context).toBe(halted);
    }
    while (active.length) await finish(active.length - 1, false);
    expect(provider.size).toBe(0);
  } finally {
    // If a property fails, never leave synthetic key promises dangling across shrink/replay.
    for (const pending of provider.values()) pending.reject(new Error("scheduler cleanup"));
    await Promise.allSettled([...provider.values()].flatMap((p) => (p.result ? [p.result] : [])));
  }
}

const commands: fc.Arbitrary<Command> = fc.oneof(
  { weight: 5, arbitrary: fc.record({ kind: fc.constant("start"), nonce: fc.integer({ min: 0, max: 12 }) }) },
  { weight: 4, arbitrary: fc.record({ kind: fc.constant("finish"), slot: fc.nat(15), fail: fc.boolean() }) },
  { weight: 1, arbitrary: fc.constantFrom({ kind: "halt" } as const, { kind: "resume" } as const, { kind: "restart" } as const) },
);

describe("generated asynchronous provider schedules", () => {
  it("reserves before provider completion, supports out-of-order results and never exceeds the configured cap", async () => {
    await exercise([
      { kind: "start", nonce: 1 },
      { kind: "start", nonce: 2 },
      { kind: "start", nonce: 3 },
      { kind: "start", nonce: 4 },
      { kind: "finish", slot: 1, fail: true },
      { kind: "start", nonce: 2 },
      { kind: "restart" },
      { kind: "start", nonce: 4 },
      { kind: "halt" },
      { kind: "finish", slot: 2, fail: false },
      { kind: "resume" },
      { kind: "finish", slot: 0, fail: false },
    ]);
  });
  it("compares unknown interleavings against the reservation and stop model", async () => {
    await fc.assert(fc.asyncProperty(fc.array(commands, { minLength: 4, maxLength: 70 }), exercise), parameters());
  }, 60_000);
});
