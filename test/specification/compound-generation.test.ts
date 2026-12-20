import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { expect, it } from "vitest";
import { SignerService, sha256Hex } from "../../src/signer/index.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { assets, payer, payee, request, typed, signature, parameters } from "./fixtures.js";
import { START } from "./signer-model.js";

const policy = {
  assets: [{ network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "1", dailyBudget: "3" }],
  allowedPayTo: [payee],
};

it("composed generated ledger histories preserve authorization, revocation, ambiguous liability and usefulness", async () => {
  const opts = parameters();
  await fc.assert(
    fc.asyncProperty(
      fc.array(
        fc.oneof(
          fc.constantFrom("halt", "resume", "rotate", "restart", "stale"),
          fc.record({ nonce: fc.integer({ min: 1, max: 6 }), fail: fc.boolean() }),
        ),
        { minLength: 1, maxLength: 24 },
      ),
      async (steps) => {
        const dir = mkdtempSync(join(tmpdir(), "asg-composed-"));
        const store = new SqliteStore(join(dir, "db"));
        let generation = 1,
          halted = false,
          calls = 0,
          expectedCalls = 0,
          fails = false;
        const rows = new Map<number, string>();
        const make = () =>
          new SignerService({
            store,
            now: () => START,
            policyGeneration: generation,
            keyProtection: "external",
            account: {
              address: payer,
              signTypedData: async () => {
                calls++;
                if (fails) throw new Error("unknown provider result");
                return signature;
              },
            },
            agents: { a: { policy, tokenSha256: sha256Hex("agent-" + generation) } },
            adminTokenSha256: sha256Hex("admin-" + generation),
          });
        try {
          let current = make(),
            previous: SignerService | undefined;
          for (const step of steps) {
            if (step === "halt") {
              current.halt();
              halted = true;
            } else if (step === "resume") {
              current.resume();
              halted = false;
            } else if (step === "rotate") {
              if (halted) {
                previous = current;
                generation++;
                current = make();
              }
            } else if (step === "restart") current = make();
            else if (step === "stale") {
              if (previous) {
                expect(previous.adminRole("admin-" + (generation - 1))).toBeUndefined();
                expect(() => previous!.resume()).toThrow("stale");
                await expect(previous.signTypedData("a", typed(request(99, { amount: 1 }), START))).rejects.toMatchObject({
                  code: "HALTED",
                });
              }
            } else {
              fails = step.fail;
              const code = halted ? "HALTED" : rows.has(step.nonce) ? "NONCE_REUSED" : rows.size === 3 ? "OVER_DAILY_BUDGET" : undefined;
              const operation = current.signTypedData("a", typed(request(step.nonce, { amount: 1 }), START));
              if (code) await expect(operation).rejects.toMatchObject({ code });
              else {
                expectedCalls++;
                rows.set(step.nonce, fails ? "ambiguous" : "signed");
                if (fails) await expect(operation).rejects.toMatchObject({ code: "SIGN_ERROR" });
                else await expect(operation).resolves.toBe(signature);
              }
            }
            expect(calls).toBe(expectedCalls);
            expect(current.authenticateAgent("agent-" + generation)).toBe("a");
            expect(
              store.atomically((tx) =>
                tx
                  .since(0)
                  .map((r) => r.state)
                  .sort(),
              ),
            ).toEqual([...rows.values()].sort());
          }
        } finally {
          store.close();
          rmSync(dir, { recursive: true, force: true });
        }
      },
    ),
    { ...opts, numRuns: Math.min(opts.numRuns, 160) },
  );
});
