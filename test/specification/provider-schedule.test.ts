import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { DefinitelyNotSignedError, SignerService, sha256Hex } from "../../src/signer/index.js";
import { MemoryStore } from "../../src/store.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { START } from "./signer-model.js";
import { assets, payer, payee, signature as sig, request, typed, parameters } from "./fixtures.js";

type Agent = "a" | "b";
type Outcome = "signed" | "definite" | "unknown";
type Command =
  | { kind: "start"; nonce: number; agent?: Agent; amount?: number }
  | { kind: "finish"; slot: number; outcome: Outcome }
  | { kind: "advance"; ms: number }
  | { kind: "halt" | "resume" | "restart" };
type Pending = { resolve: (s: `0x${string}`) => void; reject: (e: Error) => void; result?: Promise<string> };
type Row = { agent: Agent; amount: number; at: number; epoch: number; state: "pending" | "signed" | "unknown" | "definite" };

async function exercise(commands: Command[], kind: "memory" | "sqlite") {
  // Independent financial oracle: the history is a set of obligations, not production store rows.
  // Admissions and outcomes are distinct transitions. Time never discharges a pending/unknown operation.
  const obligations = new Map<number, Row>();
  const active: number[] = [];
  const provider = new Map<number, Pending>();
  let keyCalls = 0;
  let halted = false;
  let epoch = 0;
  let now = START;
  const store = kind === "memory" ? new MemoryStore() : new SqliteStore(":memory:");
  let invokingNonce = -1;
  const cap = (dailyBudget: string, totalBudget: string) => ({
    assets: [{ network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "2", dailyBudget, totalBudget }],
    allowedPayTo: [payee],
    duplicateWindowSeconds: 0,
    maxPaymentsPerMinute: 1000,
  });
  const build = () =>
    new SignerService({
      store,
      now: () => now,
      keyProtection: "external",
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
        a: { tokenSha256: sha256Hex("schedule-agent-a"), policy: cap("3", "5") },
        b: { tokenSha256: sha256Hex("schedule-agent-b"), policy: cap("3", "5") },
      },
      walletPolicy: cap("4", "7"),
    });
  const sum = (agent?: Agent, window = false, unresolvedOnly = false) =>
    [...obligations.values()]
      .filter((r) => {
        const unresolved = r.state === "pending" || r.state === "unknown";
        return (
          (!agent || r.agent === agent) &&
          r.state !== "definite" &&
          (!window || unresolved || now - r.at < 86_400_000) &&
          (!unresolvedOnly || unresolved)
        );
      })
      .reduce((n, r) => n + r.amount, 0);
  let signer = build();
  const finish = async (slot: number, outcome: Outcome) => {
    if (!active.length) return;
    const n = active.splice(slot % active.length, 1)[0]!;
    const pending = provider.get(n)!;
    const row = obligations.get(n)!;
    if (outcome === "definite") {
      row.state = "definite";
      pending.reject(new DefinitelyNotSignedError("proved not signed"));
    } else if (outcome === "unknown") {
      row.state = "unknown";
      pending.reject(new Error("provider reply lost"));
    } else {
      row.state = now - row.at >= 86_400_000 ? "unknown" : "signed";
      pending.resolve(sig);
    }
    expect(await pending.result).toBe(outcome !== "signed" ? "SIGN_ERROR" : halted || row.epoch !== epoch ? "HALTED" : "SIGNED");
    provider.delete(n);
  };
  try {
    for (const [index, cmd] of commands.entries()) {
      const context = JSON.stringify(commands.slice(0, index + 1));
      if (cmd.kind === "start") {
        const agent = cmd.agent ?? "a";
        const amount = cmd.amount ?? 1;
        const expected = halted
          ? "HALTED"
          : obligations.has(cmd.nonce)
            ? "NONCE_REUSED"
            : sum(agent, true) + amount > 3
              ? "OVER_DAILY_BUDGET"
              : sum(agent) + amount > 5
                ? "OVER_TOTAL_BUDGET"
                : sum(undefined, true) + amount > 4 || sum() + amount > 7
                  ? "OVER_WALLET_BUDGET"
                  : "SIGNED";
        invokingNonce = cmd.nonce;
        const before = keyCalls;
        const result = signer.signTypedData(agent, typed(request(cmd.nonce, { agent, amount }), now)).then(
          (s) => {
            expect(s).toBe(sig);
            return "SIGNED";
          },
          (error: unknown) => {
            expect(error).toHaveProperty("name", "SignerDenied");
            return (error as { code: string }).code;
          },
        );
        // No unresolved promises are awaited until the generated finish event.
        expect(keyCalls - before, context).toBe(expected === "SIGNED" ? 1 : 0);
        if (expected === "SIGNED") {
          active.push(cmd.nonce);
          obligations.set(cmd.nonce, { agent, amount, at: now, epoch, state: "pending" });
          provider.get(cmd.nonce)!.result = result;
        } else expect(await result, context).toBe(expected);
      } else if (cmd.kind === "finish") await finish(cmd.slot, cmd.outcome);
      else if (cmd.kind === "advance") now += cmd.ms;
      else if (cmd.kind === "halt") {
        halted = true;
        epoch++;
        signer.halt("test stop");
      } else if (cmd.kind === "resume") {
        halted = false;
        signer.resume();
      } else signer = build(); // shared ledger, older provider callbacks remain in flight
      const stats = signer.stats();
      expect(stats.wallet?.assets[0]?.signed24h, context).toBe(String(sum(undefined, true)));
      expect(stats.wallet?.assets[0]?.outstanding, context).toBe(String(sum(undefined, true, true)));
      for (const a of stats.agents) expect(a.assets[0]?.signed24h, context).toBe(String(sum(a.agent as Agent, true)));
      expect(Boolean(signer.haltedReason()), context).toBe(halted);
    }
    while (active.length) await finish(active.length - 1, "signed");
    expect(provider.size).toBe(0);
  } finally {
    for (const pending of provider.values()) pending.reject(new Error("scheduler cleanup"));
    await Promise.allSettled([...provider.values()].flatMap((p) => (p.result ? [p.result] : [])));
    if (store instanceof SqliteStore) store.close();
  }
}

const commands: fc.Arbitrary<Command> = fc.oneof(
  {
    weight: 5,
    arbitrary: fc.record({
      kind: fc.constant("start"),
      nonce: fc.integer({ min: 0, max: 12 }),
      agent: fc.constantFrom("a" as const, "b" as const),
      amount: fc.integer({ min: 1, max: 2 }),
    }),
  },
  {
    weight: 4,
    arbitrary: fc.record({
      kind: fc.constant("finish"),
      slot: fc.nat(15),
      outcome: fc.constantFrom("signed" as const, "definite" as const, "unknown" as const),
    }),
  },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant("advance"), ms: fc.constantFrom(1000, 86_399_999, 86_400_000, 172_800_000) }) },
  { weight: 1, arbitrary: fc.constantFrom({ kind: "halt" } as const, { kind: "resume" } as const, { kind: "restart" } as const) },
);

describe.each(["memory", "sqlite"] as const)("generated asynchronous provider schedules (%s)", (kind) => {
  it("reserves before provider completion, supports out-of-order results and never exceeds the configured cap", async () => {
    await exercise(
      [
        { kind: "start", nonce: 1, amount: 2 },
        { kind: "start", nonce: 2 },
        { kind: "start", nonce: 3, agent: "b" },
        { kind: "start", nonce: 4, agent: "b" },
        { kind: "finish", slot: 1, outcome: "definite" },
        { kind: "start", nonce: 2 },
        { kind: "restart" },
        { kind: "start", nonce: 4, agent: "b" },
        { kind: "finish", slot: 1, outcome: "unknown" },
        { kind: "advance", ms: 86_400_000 },
        { kind: "halt" },
        { kind: "resume" },
        { kind: "finish", slot: 0, outcome: "signed" },
        { kind: "start", nonce: 5, agent: "b", amount: 2 },
        { kind: "finish", slot: 0, outcome: "signed" },
      ],
      kind,
    );
  });
  it("compares unknown interleavings against the independent wallet exposure and stop model", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(commands, { minLength: 4, maxLength: 70 }), (history) => exercise(history, kind)),
      parameters(),
    );
  }, 60_000);
});
