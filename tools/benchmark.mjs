// Offline, deterministic signer admission benchmark. No network, real keys, or signatures.
// Run after npm run build. Each invocation uses disposable data, never a supplied operator DB.
import { mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir, cpus, platform, arch } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import { MemoryStore } from "../dist/index.js";
import { SqliteStore } from "../dist/store-sqlite.js";
import { SignerService, sha256Hex } from "../dist/signer/index.js";

function bound(name, fallback, high) {
  const n = Number(process.env[name] ?? fallback);
  if (!Number.isSafeInteger(n) || n < 1 || n > high) throw new Error(`${name} must be an integer from 1 to ${high}`);
  return n;
}
const rows = bound("ASG_BENCH_ROWS", 1000, 1_000_000);
const agents = bound("ASG_BENCH_AGENTS", 10, 100);
const concurrency = bound("ASG_BENCH_CONCURRENCY", 10, 100);
const runs = bound("ASG_BENCH_RUNS", 100, 10_000);
const storeKinds = (process.env.ASG_BENCH_STORES ?? "memory,sqlite").split(",");
if (storeKinds.some((s) => s !== "memory" && s !== "sqlite")) throw new Error("ASG_BENCH_STORES must contain only memory,sqlite");
const profile = process.env.ASG_BENCH_PROFILE ?? "baseline";
if (!["baseline", "distributed", "boundary", "mixed"].includes(profile)) throw new Error("invalid ASG_BENCH_PROFILE");
const audit = process.env.ASG_BENCH_AUDIT === "1";
const mixed = profile === "mixed";
const pendingEvery = process.env.ASG_BENCH_PENDING_EVERY === undefined ? 0 : bound("ASG_BENCH_PENDING_EVERY", 1, 1_000_000);
const seededPending = (i) => pendingEvery > 0 && i < rows && i % pendingEvery === 0;
if (pendingEvery && !mixed) throw new Error("pending seed requires mixed profile");
const providerMs = mixed ? bound("ASG_BENCH_PROVIDER_MS", 3, 1000) : 0;
// High-cardinality decimal TEXT amounts, including values above Number.MAX_SAFE_INTEGER.
const amountAt = (i) => (mixed ? 9007199254740993n + 17n * BigInt(i) : 1n);
const total = (n) => (BigInt(n) * (amountAt(0) + amountAt(n - 1))) / 2n;
const expectedLifetime = total(rows + runs);
const fails = (i) => mixed && i % 7 === 0;
const now = 1_800_000_000_000;
const day = 86_400_000;
function timestamp(i) {
  if (profile === "baseline") return now - (i % 2 ? day * 2 : 120_000);
  if (i % 2) return now - day * 2 - ((i * 7919) % (day * 180));
  if (profile === "boundary" || (mixed && i % 4 === 0)) return now - day + 1;
  return now - 120_000 - ((i * 7919) % (day - 120_000));
}
const addr = (ch) => "0x" + ch.repeat(40);
const payer = addr("1");
const payee = addr("2");
const asset = addr("3");
const nonce = (i) => "0x" + i.toString(16).padStart(64, "0");
const signature = "0x" + "ab".repeat(65);
const policy = {
  assets: [
    {
      network: "eip155:84532",
      asset,
      symbol: "UNIT",
      decimals: 0,
      maxPerPayment: String(amountAt(rows + runs)),
      dailyBudget: String(mixed ? expectedLifetime + amountAt(rows + runs) : BigInt(rows + runs + 1)),
      totalBudget: String(mixed ? expectedLifetime : BigInt(rows + runs + 1)),
    },
  ],
  allowedPayTo: [payee],
  maxPaymentsPerMinute: rows + runs + 1,
  duplicateWindowSeconds: 0,
};
const field = (name, type) => ({ name, type });
const typed = (i) => ({
  domain: { name: "Mock token", version: "1", chainId: 84532, verifyingContract: asset },
  types: {
    TransferWithAuthorization: [
      field("from", "address"),
      field("to", "address"),
      field("value", "uint256"),
      field("validAfter", "uint256"),
      field("validBefore", "uint256"),
      field("nonce", "bytes32"),
    ],
  },
  primaryType: "TransferWithAuthorization",
  message: {
    from: payer,
    to: payee,
    value: String(amountAt(i)),
    validAfter: String(now / 1000 - 1),
    validBefore: String(now / 1000 + 60),
    nonce: nonce(i),
  },
});
const round = (n) => Number(n.toFixed(3));
for (const kind of storeKinds) {
  const dir = mkdtempSync(join(tmpdir(), "asg-bench-"));
  const path = join(dir, "ledger.db");
  const t0 = performance.now();
  const store = kind === "memory" ? new MemoryStore() : new SqliteStore(path);
  const openMs = performance.now() - t0;
  try {
    const seedStart = performance.now();
    // Batches limit the undo log and WAL burst. Old signed rows still affect lifetime caps.
    for (let base = 0; base < rows; base += 1000)
      store.atomically((tx) => {
        for (let i = base; i < Math.min(base + 1000, rows); i++) {
          const createdAt = timestamp(i);
          tx.insert({
            id: nonce(i),
            createdAt,
            expiresAt: createdAt + 60_000,
            state: seededPending(i) ? "ambiguous" : "signed",
            network: "eip155:84532",
            asset,
            amount: String(amountAt(i)),
            payTo: payee,
            scheme: "exact",
            host: "a" + (i % agents),
            url: "agent:a" + (i % agents),
            payer,
            nonce: nonce(i),
          });
        }
      });
    const seedMs = performance.now() - seedStart;
    const serviceStart = performance.now();
    let providerCalls = 0;
    const serviceOptions = {
      ...(mixed ? { keyProtection: "external" } : {}),
      account: {
        address: payer,
        signTypedData: async (data) => {
          providerCalls++;
          if (providerMs) await new Promise((resolve) => setTimeout(resolve, providerMs));
          const index = Number(BigInt(data.message.nonce)) - rows;
          if (fails(index)) throw new Error("synthetic ambiguous response");
          return signature;
        },
      },
      now: () => now,
      store,
      adminTokenSha256: sha256Hex("benchmark-admin"),
      agents: Object.fromEntries(
        Array.from({ length: agents }, (_, i) => ["a" + i, { tokenSha256: sha256Hex("benchmark-agent-" + i), policy }]),
      ),
      walletPolicy: policy,
      ...(pendingEvery ? { maxOutstandingPerAgent: rows + runs + 1 } : {}),
      ...(audit ? { auditPath: join(dir, "audit.jsonl"), auditKey: "benchmark-only".repeat(3) } : {}),
    };
    const service = new SignerService(serviceOptions);
    const startMs = performance.now() - serviceStart;
    const timings = [];
    const outcomes = { signed: 0, ambiguous: 0 };
    const cpuStart = process.cpuUsage();
    const before = performance.now();
    for (let base = 0; base < runs; base += concurrency) {
      await Promise.all(
        Array.from({ length: Math.min(concurrency, runs - base) }, async (_, offset) => {
          const i = base + offset;
          const start = performance.now();
          try {
            await service.signTypedData("a" + (i % agents), typed(rows + i));
            if (fails(i)) throw new Error("expected ambiguous failure");
            outcomes.signed++;
          } catch (e) {
            if (!fails(i) || e?.code !== "SIGN_ERROR") throw e;
            outcomes.ambiguous++;
          }
          timings.push(performance.now() - start);
        }),
      );
    }
    const elapsed = performance.now() - before;
    const cpu = process.cpuUsage(cpuStart);
    timings.sort((a, b) => a - b);
    const p = (n) => round(timings[Math.max(0, Math.ceil(timings.length * n) - 1)]);
    // Compare directly against source rows without using online projections or SQL SUM(TEXT).
    let count = 0,
      lifetime = 0n,
      daily = 0n,
      outstanding = 0n;
    const observe = (r) => {
      const amount = BigInt(r.amount);
      const ambiguous = r.state === "ambiguous";
      if (r.state !== "signed" && !ambiguous) throw new Error("unexpected source ledger state");
      count++;
      lifetime += amount;
      if (ambiguous) outstanding += amount;
      if (ambiguous || Number(r.createdAt) > now - day) daily += amount;
    };
    if (kind === "sqlite") {
      const reader = new DatabaseSync(path, { readOnly: true });
      try {
        for (const r of reader.prepare("SELECT amount, state, created_at AS createdAt FROM spends").iterate()) observe(r);
      } finally {
        reader.close();
      }
    } else for (const r of store.atomically((tx) => tx.since(0))) observe(r);
    let expectedDaily = 0n,
      expectedOutstanding = 0n,
      expectedFailures = 0;
    for (let i = 0; i < rows + runs; i++) {
      if (i >= rows || seededPending(i) || timestamp(i) > now - day) expectedDaily += amountAt(i);
      if (seededPending(i)) expectedOutstanding += amountAt(i);
      if (i >= rows && fails(i - rows)) {
        expectedOutstanding += amountAt(i);
        expectedFailures++;
      }
    }
    if (
      count !== rows + runs ||
      lifetime !== expectedLifetime ||
      daily !== expectedDaily ||
      outstanding !== expectedOutstanding ||
      outcomes.ambiguous !== expectedFailures ||
      outcomes.signed !== runs - expectedFailures ||
      providerCalls !== runs
    )
      throw new Error("benchmark source-ledger conservation failed");
    const diskBytes = readdirSync(dir).reduce((s, name) => s + statSync(join(dir, name)).size, 0);
    const snapshotStart = performance.now();
    const stats = service.stats();
    const snapshotMs = performance.now() - snapshotStart;
    if (stats.wallet.assets[0].signed24h !== String(expectedDaily) || stats.wallet.assets[0].outstanding !== String(expectedOutstanding))
      throw new Error("benchmark stats mismatch");
    if (mixed) {
      // Lifetime, not the deliberately non-binding daily limit, must stop the next fresh nonce.
      try {
        await service.signTypedData("a0", typed(rows + runs));
        throw new Error("exhausted lifetime budget admitted another signature");
      } catch (e) {
        if (!["OVER_TOTAL_BUDGET", "OVER_WALLET_BUDGET"].includes(e?.code) || providerCalls !== runs) throw e;
      }
    }
    console.log(
      JSON.stringify({
        store: kind,
        candidate: process.env.ASG_CANDIDATE_SHA ?? "local",
        node: process.version,
        platform: platform(),
        arch: arch(),
        logicalCpus: cpus().length,
        historyRows: rows,
        pendingEvery,
        profile,
        audit,
        providerMs,
        providerCalls,
        outcomes,
        expectedLifetimeAtomic: String(expectedLifetime),
        expectedOutstandingAtomic: String(expectedOutstanding),
        agents,
        concurrency,
        samples: timings.length,
        openMs: round(openMs),
        seedMs: round(seedMs),
        startMs: round(startMs),
        p50Ms: p(0.5),
        p95Ms: p(0.95),
        p99Ms: p(0.99),
        maxMs: p(1),
        admissionsPerSec: round(runs / (elapsed / 1000)),
        cpuMs: round((cpu.user + cpu.system) / 1000),
        rssBytes: process.memoryUsage().rss,
        diskBytes,
        statsMs: round(snapshotMs),
      }),
    );
  } finally {
    store.close?.();
    rmSync(dir, { recursive: true, force: true });
  }
}
