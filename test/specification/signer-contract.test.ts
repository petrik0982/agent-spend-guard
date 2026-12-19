import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { SignerDenied, SignerService, sha256Hex, type SignerPolicy } from "../../src/signer/index.js";
import { MemoryStore, type SpendStore } from "../../src/store.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { SpendGuard } from "../../src/index.js";
import { DAY, ProductModel, RULES, START, type Action, type Request } from "./signer-model.js";

const address = (digit: string): `0x${string}` => `0x${digit.repeat(40)}`;
const payer = address("1");
const payee = address("2");
const assets = [address("3"), address("4"), address("5")] as const;
const signature = `0x${"ab".repeat(65)}` as const;
const makePolicy = (lifetime: boolean, duplicateSeconds = 5): SignerPolicy => ({
  assets: RULES.map((r, i) => ({
    network: "eip155:84532",
    asset: assets[i]!,
    symbol: "asset" + i,
    decimals: r.decimals,
    maxPerPayment: String(r.payment),
    dailyBudget: String(r.daily),
    ...(lifetime ? { totalBudget: String(r.lifetime) } : {}),
    approvalAbove: String(r.approval),
    usdPegged: true,
  })),
  allowedPayTo: [payee],
  globalDailyBudgetUsd: "9",
  maxPaymentsPerMinute: 3,
  duplicateWindowSeconds: duplicateSeconds,
  maxTimeoutSeconds: 120,
});

const request = (nonce: number, over: Partial<Request> = {}): Request => ({
  kind: "pay",
  agent: "b",
  asset: 0,
  amount: 2,
  nonce,
  recipient: true,
  payer: true,
  network: true,
  earliest: -10,
  latest: 60,
  providerFails: false,
  ...over,
});

const typed = (r: Request, now: number) => ({
  domain: { name: "Mock token", version: "1", chainId: r.network ? 84532 : 11155111, verifyingContract: assets[r.asset] },
  primaryType: "TransferWithAuthorization",
  types: {
    TransferWithAuthorization: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
    ],
  },
  message: {
    from: r.payer ? payer : address("6"),
    to: r.recipient ? payee : address("7"),
    value: String(r.amount),
    validAfter: String(Math.floor(now / 1000) + r.earliest),
    validBefore: String(Math.floor(now / 1000) + r.latest),
    nonce: "0x" + r.nonce.toString(16).padStart(64, "0"),
  },
});

const decimal = (n: number, decimals: number) => (n / 10 ** decimals).toFixed(decimals).replace(/\.?0+$/, "");

type Observations = { histories: number; steps: number; outcomes: Map<string, number>; adjacent: Set<string> };

async function runHistory(actions: Action[], backend: "memory" | "sqlite", duplicateSeconds = 5, observations?: Observations) {
  if (observations) observations.histories++;
  let previous = "initial";
  const model = new ProductModel(duplicateSeconds * 1000);
  const dir = backend === "sqlite" ? mkdtempSync(join(tmpdir(), "asg-spec-")) : undefined;
  const open = () => (dir ? new SqliteStore(join(dir, "ledger.db")) : new MemoryStore());
  let store: SpendStore = open();
  let actualTime = START;
  let keyCalls = 0;
  let failProvider = false;
  const build = () =>
    new SignerService({
      account: {
        address: payer,
        signTypedData: async () => {
          keyCalls++;
          if (failProvider) throw new Error("synthetic definitive pre-sign failure");
          return signature;
        },
      },
      now: () => actualTime,
      store,
      agents: {
        a: { tokenSha256: sha256Hex("spec-agent-a"), policy: makePolicy(true, duplicateSeconds) },
        b: { tokenSha256: sha256Hex("spec-agent-b"), policy: makePolicy(false, duplicateSeconds) },
      },
      adminTokenSha256: sha256Hex("spec-admin"),
    });
  let signer = build();
  try {
    for (const [index, action] of actions.entries()) {
      const context = `backend=${backend}, step=${index}, prefix=${JSON.stringify(actions.slice(0, index + 1))}`;
      let outcome: string = action.kind;
      if (action.kind === "pay") {
        const expected = model.pay(action);
        failProvider = action.providerFails;
        const before = keyCalls;
        const result = await signer.signTypedData(action.agent, typed(action, actualTime)).then(
          (value) => {
            expect(value, context).toBe(signature);
            outcome = "SIGNED";
            return true;
          },
          (error: unknown) => {
            // Unexpected exceptions are not equivalent to an intentional policy refusal.
            if (!(error instanceof SignerDenied)) throw new Error(context, { cause: error });
            outcome = error.code;
            return false;
          },
        );
        expect({ delivered: result, keyCalled: keyCalls === before + 1 }, context).toEqual(expected);
        expect(keyCalls - before, context).toBe(expected.keyCalled ? 1 : 0);
      } else {
        model.control(action);
        if (action.kind === "advance") actualTime += action.ms;
        if (action.kind === "halt") signer.halt("test-stop");
        if (action.kind === "resume") signer.resume();
        if (action.kind === "restart") {
          // SQLite is actually closed/reopened; MemoryStore only restarts the service over its existing store.
          if (dir) {
            store.close?.();
            store = open();
          }
          signer = build();
        }
      }
      if (observations) {
        observations.steps++;
        observations.outcomes.set(outcome, (observations.outcomes.get(outcome) ?? 0) + 1);
        observations.adjacent.add(previous + " -> " + outcome);
      }
      previous = outcome;
      const stats = signer.stats();
      expect(Boolean(stats.halted), context).toBe(model.stopped);
      for (const [i, agent] of (["a", "b"] as const).entries()) {
        for (const asset of [0, 1] as const) {
          const used = model.used(agent, asset);
          const limit = RULES[asset];
          expect(stats.agents[i]!.assets[asset], context).toMatchObject({
            signed24h: decimal(used, limit.decimals),
            remaining24h: decimal(limit.daily - used, limit.decimals),
          });
        }
      }
    }
  } finally {
    store.close?.();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
}

const yesMostly = fc.constantFrom(true, true, true, true, false);
const payment: fc.Arbitrary<Request> = fc.record({
  kind: fc.constant("pay"),
  agent: fc.constantFrom("a", "a", "b", "b", "unknown"),
  asset: fc.constantFrom(0, 0, 1, 1, 2),
  amount: fc.constantFrom(0, 1, 2, 3, 4, 5, 99, 100, 101, 200, 350, 351, 400, 701),
  nonce: fc.integer({ min: 0, max: 30 }),
  recipient: yesMostly,
  payer: yesMostly,
  network: yesMostly,
  earliest: fc.constantFrom(-10, -10, 0, 30, 60, 61),
  latest: fc.constantFrom(0, 9, 10, 60, 60, 120, 121),
  providerFails: fc.constantFrom(false, false, false, true),
});
// Add an eligible-heavy population to reach deep state rather than mostly rejecting malformed requests.
const eligible = fc
  .record({
    nonce: fc.integer({ min: 0, max: 40 }),
    agent: fc.constantFrom("a", "b"),
    asset: fc.constantFrom(0, 1),
    amount: fc.constantFrom(1, 2, 3, 100, 101, 350),
    providerFails: fc.constantFrom(false, false, false, true),
  })
  .map(({ nonce, ...r }) => request(nonce, r));
const actions: fc.Arbitrary<Action> = fc.oneof(
  { weight: 2, arbitrary: payment },
  { weight: 6, arbitrary: eligible },
  {
    weight: 3,
    arbitrary: fc.record({ kind: fc.constant("advance"), ms: fc.constantFrom(0, 1, 4_999, 5_000, 59_999, 60_000, DAY - 1, DAY, DAY + 1) }),
  },
  { weight: 1, arbitrary: fc.constantFrom({ kind: "halt" } as const, { kind: "resume" } as const, { kind: "restart" } as const) },
);

function parameters() {
  const seed = Number(process.env.FC_SEED ?? "236711");
  const numRuns = Number(process.env.FC_RUNS ?? "160");
  if (!Number.isSafeInteger(seed) || seed < -2147483648 || seed > 2147483647 || !Number.isSafeInteger(numRuns) || numRuns < 1)
    throw new Error("FC_SEED must be a signed 32-bit integer and FC_RUNS must be positive");
  return { seed, numRuns, ...(process.env.FC_PATH !== undefined ? { path: process.env.FC_PATH } : {}) };
}

describe("independent signer product contract", () => {
  it("refuses equal-amount loops with different nonces inside the explicitly enabled duplicate window", async () => {
    await runHistory([request(1), request(2), { kind: "advance", ms: 5_000 }, request(3)], "memory");
  });
  it("honors explicitly configured signer duplicate windows longer than the daily window", async () => {
    await runHistory(
      [request(1), { kind: "advance", ms: DAY + 1 }, request(2), { kind: "restart" }, { kind: "advance", ms: DAY - 1 }, request(3)],
      "sqlite",
      (2 * DAY) / 1000,
    );
  });
  it("charges each fractional microdollar conservatively when checking the combined limit", async () => {
    await runHistory(
      [
        request(1, { asset: 1, amount: 101 }),
        request(2, { asset: 1, amount: 350 }),
        request(3, { amount: 3 }),
        { kind: "advance", ms: 60_000 },
        request(4, { amount: 1 }),
      ],
      "sqlite",
    );
  });
  it("does not present a stale budget at the exact end of a rolling day", async () => {
    await runHistory([request(1), { kind: "advance", ms: DAY }, request(2)], "memory");
  });
  it("does not invoke the key on a mathematically empty authorization interval", async () => {
    await runHistory([request(1, { earliest: 60, latest: 60 }), request(1)], "memory");
  });
  it("guard honors long duplicate windows over retained settlement history", async () => {
    const store = new MemoryStore();
    const policy = { ...makePolicy(false, (2 * DAY) / 1000), requireResourceHostMatch: false };
    const url = "https://example.invalid/";
    store.atomically((tx) =>
      tx.insert({
        id: "old-payment",
        state: "settled",
        createdAt: START,
        expiresAt: START + 60_000,
        network: "eip155:84532",
        asset: assets[0],
        amount: "2",
        payTo: payee,
        host: "example.invalid",
        url,
        scheme: "exact",
      }),
    );
    let now = START + DAY + 1;
    const guard = new SpendGuard({ policy, store, now: () => now, allowAnyHost: true, allowAnyPayee: true });
    const hook: { before?: (c: never) => Promise<unknown> } = {};
    const client = {
      registerPolicy: () => client,
      onBeforePaymentCreation: (cb: (c: never) => Promise<unknown>) => {
        hook.before = cb;
        return client;
      },
      onAfterPaymentCreation: () => client,
      onPaymentCreationFailure: () => client,
      onPaymentResponse: () => client,
    };
    guard.attach(client as never);
    const pay = () =>
      hook.before!({
        paymentRequired: { resource: { url } },
        selectedRequirements: {
          network: "eip155:84532",
          asset: assets[0],
          amount: "2",
          payTo: payee,
          scheme: "exact",
          maxTimeoutSeconds: 60,
        },
      } as never);
    expect(await pay()).toMatchObject({ abort: true, reason: expect.stringContaining("DUPLICATE") });
    expect(guard.stats().assets[0]!.used24h).toBe("0");
    now = START + 2 * DAY;
    expect(await pay()).toBeUndefined();
  });
  it("preserves the lifetime cap across successive daily windows", async () => {
    await runHistory(
      [
        request(1, { agent: "a", amount: 3 }),
        { kind: "advance", ms: DAY },
        request(2, { agent: "a", amount: 3 }),
        { kind: "advance", ms: DAY },
        request(3, { agent: "a", amount: 3 }),
        { kind: "advance", ms: DAY },
        request(4, { agent: "a", amount: 3 }),
        { kind: "restart" },
        { kind: "advance", ms: DAY },
        request(5, { agent: "a", amount: 2 }),
        request(6, { agent: "a", amount: 1 }),
      ],
      "sqlite",
    );
  });
  it("guard stats use the same strict rolling boundary as payment admission", () => {
    const store = new MemoryStore();
    const policy = makePolicy(false);
    store.atomically((tx) =>
      tx.insert({
        id: "settled",
        state: "settled",
        createdAt: START,
        expiresAt: START + 60_000,
        network: "eip155:84532",
        asset: assets[0],
        amount: "2",
        payTo: payee,
        host: "example.invalid",
        url: "https://example.invalid/",
        scheme: "exact",
      }),
    );
    const guard = new SpendGuard({ policy, store, now: () => START + DAY, allowAnyHost: true, allowAnyPayee: true });
    expect(guard.stats().assets[0]).toMatchObject({ used24h: "0", remaining24h: "0.000008" });
  });
  for (const backend of ["memory", "sqlite"] as const) {
    it(`generated mixed histories predict admission, provider calls and dashboard balances (${backend})`, async () => {
      const observations: Observations = { histories: 0, steps: 0, outcomes: new Map(), adjacent: new Set() };
      const params = parameters();
      await fc.assert(
        fc.asyncProperty(fc.array(actions, { minLength: 5, maxLength: 65 }), async (history) => {
          await runHistory(history, backend, 5, observations);
        }),
        params,
      );
      console.info(
        JSON.stringify({
          campaign: backend,
          seed: params.seed,
          histories: observations.histories,
          steps: observations.steps,
          observedOutcomes: Object.fromEntries([...observations.outcomes.entries()].sort()),
          distinctAdjacentOutcomes: observations.adjacent.size,
        }),
      );
    }, 60_000);
  }
});
