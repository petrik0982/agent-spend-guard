import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateQualification } from "./qualification-check.mjs";

const sha = "a".repeat(40);
const hex = (c, n) => "0x" + c.repeat(n);
function evidence() {
  const runs = ["ci", "codeql", "secrets", "container security scan", "specification exploration", "mutation", "scale qualification"].map(
    (workflowName, i) => ({ workflowName, headSha: sha, status: "completed", conclusion: "success", databaseId: i + 1 }),
  );
  const e = {
    sha,
    runs,
    mutation: {
      ...runs[5],
      jobs: [
        "policy",
        "guard",
        "money-audit-store",
        "signer-service",
        "signer-parsing",
        "signer-server",
        "signer-projection",
        "signer-kms-recovery",
        "financial-outbox",
      ].map((group) => ({ name: "stryker (" + group + ")", status: "completed", conclusion: "success" })),
    },
    stress: {
      candidate: sha,
      store: "sqlite",
      profile: "mixed",
      audit: true,
      historyRows: 1_000_000,
      agents: 100,
      concurrency: 10,
      samples: 1000,
      providerCalls: 1000,
      outcomes: { ambiguous: 143, signed: 857 },
      expectedLifetimeAtomic: "9008099983168158683450",
      expectedOutstandingAtomic: "135107989076127390",
      p50Ms: 1,
      p95Ms: 2,
      p99Ms: 3,
      maxMs: 4,
      admissionsPerSec: 100,
      diskBytes: 500,
      rssBytes: 200,
    },
    recovery: {
      candidate: sha,
      historyRows: 1_000_000,
      restoredRows: 1_000_001,
      restoredAtomic: "1000001",
      providerCalls: 1,
      staleRestoreRejected: true,
      haltedReplayAndBudgetVerified: true,
      missingRowsAtPinnedCheckpoint: 0,
      backupMs: 10,
      restoreMs: 10,
      haltedRecoveryMs: 20,
      backupBytes: 100,
    },
    testnet: {
      candidate: sha,
      network: "eip155:84532",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      finality: "finalized",
      keyArnSha256: "c".repeat(64),
      paidAtomic: "2000",
      providerCalls: 2,
      auditVerified: true,
      halted: true,
      payer: hex("a", 40),
      receiver: hex("b", 40),
      started: "2026-12-19T00:00:00Z",
      finished: "2026-12-19T00:30:00Z",
      before: { block: "1", hash: hex("1", 64), payer: "3000", receiver: "0" },
      after: { block: "5", hash: hex("2", 64), payer: "1000", receiver: "2000" },
      payments: [
        { nonce: hex("1", 64), transaction: hex("3", 64), amount: "1000" },
        { nonce: hex("2", 64), transaction: hex("4", 64), amount: "1000" },
      ],
      receipts: [
        { transaction: hex("3", 64), block: "2", blockHash: hex("5", 64) },
        { transaction: hex("4", 64), block: "3", blockHash: hex("6", 64) },
      ],
      refusedChecks: [
        "NONCE_REUSED",
        "PAYEE_NOT_ALLOWED",
        "OVER_PER_PAYMENT",
        "DOMAIN_MISMATCH",
        "EXPIRED",
        "HALTED",
        "NONCE_REUSED",
        "OVER_DAILY_BUDGET",
      ],
    },
  };
  return { ...e, pendingStress: { ...e.stress, pendingEvery: 2, expectedOutstandingAtomic: "4500000000000000000000" } };
}
test("complete synthetic technical evidence never self-authorizes release", () => {
  const result = evaluateQualification(evidence());
  assert.equal(result.technicalEvidence, "structurally-consistent");
  assert.equal(result.releaseAuthorized, false);
  assert.equal(Object.keys(result.runIds).length, 7);
});
const corruptions = [
  ["missing workflow", (e) => e.runs.pop(), /missing\/invalid run/],
  ["newer unsuccessful workflow", (e) => e.runs.push({ ...e.runs[0], databaseId: 99, conclusion: "failure" }), /workflow not successful/],
  ["wrong mutation run", (e) => e.mutation.databaseId++, /wrong mutation run/],
  ["missing mutation job", (e) => e.mutation.jobs.pop(), /incomplete mutation matrix/],
  ["failed mutation job", (e) => (e.mutation.jobs[2].conclusion = "failure"), /mutation group not successful/],
  ["stale stress", (e) => (e.stress.candidate = "b".repeat(40)), /incomplete mixed scale/],
  ["unaccounted ambiguity", (e) => e.stress.outcomes.ambiguous--, /mixed exposure/],
  ["missing pending stress", (e) => delete e.pendingStress, /unresolved-heavy scale/],
  ["wrong pending census", (e) => (e.pendingStress.expectedLifetimeAtomic = "1"), /unresolved-heavy scale/],
  ["lost history", (e) => e.recovery.restoredRows--, /incomplete anchored recovery/],
  ["wrong testnet commit", (e) => (e.testnet.candidate = "b".repeat(40)), /incomplete real testnet/],
  ["same transaction twice", (e) => (e.testnet.payments[1].transaction = e.testnet.payments[0].transaction), /invalid payment inventory/],
  ["not finalized", (e) => (e.testnet.receipts[1].block = "6"), /invalid receipt inventory/],
  ["missing refusal", (e) => e.testnet.refusedChecks.pop(), /missing signer refusal/],
];
for (const [name, corrupt, reason] of corruptions) {
  test("refuses " + name, () => {
    const e = evidence();
    corrupt(e);
    assert.throws(() => evaluateQualification(e), reason);
  });
}
