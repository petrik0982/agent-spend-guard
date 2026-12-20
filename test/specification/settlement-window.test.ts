import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import fc from "fast-check";
import { SignerService, sha256Hex } from "../../src/signer/index.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { settlementWindowExposure } from "../../src/signer/exposure.js";
import { MemoryStore } from "../../src/store.js";
import { assets, payer, payee, request, typed, signature } from "./fixtures.js";
import { parameters } from "./fixtures.js";
import { START } from "./signer-model.js";

const DAY = 86_400_000;
const policy = {
  assets: [
    { network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "1", dailyBudget: "1", totalBudget: "10" },
  ],
  allowedPayTo: [payee],
};

it("retains the possible debit across a rolling admission boundary, then permits legitimate use", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-exposure-"));
  const store = new SqliteStore(join(dir, "db"));
  let now = START;
  const opts = {
    store,
    account: { address: payer, signTypedData: () => Promise.resolve(signature) },
    agents: { a: { policy, tokenSha256: sha256Hex("a") } },
    walletPolicy: policy,
    adminTokenSha256: sha256Hex("admin"),
    now: () => now,
    conservativeSettlementWindow: true,
  };
  try {
    const signer = new SignerService(opts);
    await signer.signTypedData("a", typed(request(1, { amount: 1 }), now));
    now += DAY;
    await expect(signer.signTypedData("a", typed(request(2, { amount: 1 }), now))).rejects.toMatchObject({ code: "OVER_WALLET_BUDGET" });
    expect(() => new SignerService({ ...opts, conservativeSettlementWindow: false })).toThrow("downgrade");
    now += 60_000;
    await expect(new SignerService(opts).signTypedData("a", typed(request(3, { amount: 1 }), now))).resolves.toBe(signature);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("independent generated realized transfers never outweigh their possible settlement exposure", () => {
  fc.assert(
    fc.property(
      fc.array(
        fc.record({
          age: fc.integer({ min: 0, max: DAY + 120_000 }),
          duration: fc.integer({ min: 1, max: 120_000 }),
          amount: fc.integer({ min: 1, max: 100 }),
          seed: fc.nat(),
        }),
        { maxLength: 50 },
      ),
      (rows) => {
        const store = new MemoryStore();
        let realized = 0n;
        store.atomically((tx) => {
          rows.forEach((r, i) => {
            const createdAt = START - r.age,
              validUntil = createdAt + r.duration;
            const settledAt = createdAt + (r.seed % r.duration);
            if (settledAt <= START && settledAt > START - DAY) realized += BigInt(r.amount);
            tx.insert({
              id: String(i),
              createdAt,
              expiresAt: validUntil,
              validUntil,
              state: "signed",
              amount: String(r.amount),
              network: "eip155:84532",
              asset: assets[0],
              payTo: payee,
              scheme: "exact",
              host: "a",
              url: "agent:a",
            });
          });
          expect(
            settlementWindowExposure(
              tx,
              { url: "", network: "eip155:84532", asset: assets[0], payTo: payee, amount: "1", scheme: "exact", maxTimeoutSeconds: 60 },
              START,
            ),
          ).toBeGreaterThanOrEqual(realized);
        });
      },
    ),
    parameters(),
  );
});

it("exact possible exposure retains every unresolved or missing-validity row but excludes other assets, chains and impossible debits", () => {
  const store = new MemoryStore();
  const cutoff = START - DAY;
  const base = {
    id: "unused",
    createdAt: cutoff - 60000,
    expiresAt: cutoff,
    network: "eip155:84532",
    asset: assets[0],
    amount: "1",
    scheme: "exact",
    payTo: payee,
    host: "a",
    url: "agent:a",
  };
  type Row = Parameters<import("../../src/store.js").StoreTx["insert"]>[0];
  const cases: { row: Partial<Row> & Pick<Row, "state">; expected: bigint }[] = [
    { row: { state: "signed", validUntil: cutoff }, expected: 0n },
    { row: { state: "signed", validUntil: cutoff + 1 }, expected: 1n },
    { row: { state: "settled", validUntil: cutoff }, expected: 0n },
    { row: { state: "settled", validUntil: cutoff + 1 }, expected: 1n },
    { row: { state: "settled" }, expected: 1n },
    { row: { state: "signed" }, expected: 1n },
    { row: { state: "signed", validUntil: Number.NaN }, expected: 1n },
    { row: { state: "ambiguous", validUntil: cutoff }, expected: 1n },
    { row: { state: "signing", validUntil: cutoff }, expected: 1n },
    { row: { state: "disputed", validUntil: cutoff }, expected: 1n },
    { row: { state: "reserved", validUntil: cutoff }, expected: 1n },
    { row: { state: "failed", validUntil: cutoff + 1 }, expected: 0n },
    { row: { state: "expired", validUntil: cutoff + 1 }, expected: 0n },
    { row: { state: "signed", network: "eip155:1" }, expected: 0n },
    { row: { state: "signed", asset: assets[1] }, expected: 0n },
  ];
  const input = { url: "", network: base.network, asset: base.asset, payTo: payee, amount: "1", scheme: "exact", maxTimeoutSeconds: 60 };
  store.atomically((tx) => {
    let expected = 0n;
    cases.forEach(({ row, expected: count }, i) => {
      // Distinct weights expose even offsetting over- and under-counts.
      const weight = 2n ** BigInt(i);
      tx.insert({ ...base, ...row, id: String(i), amount: String(weight) });
      expected += weight * count;
      expect(settlementWindowExposure(tx, input, START), JSON.stringify(row)).toBe(expected);
    });
  });
});
