// Offline evidence consistency gate. It cannot authenticate an operator's files or replace independent review.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const requiredWorkflows = [
  "ci",
  "codeql",
  "secrets",
  "container security scan",
  "specification exploration",
  "mutation",
  "scale qualification",
];
const groups = [
  "policy",
  "guard",
  "money-audit-store",
  "signer-service",
  "signer-parsing",
  "signer-server",
  "signer-projection",
  "signer-kms-recovery",
  "financial-outbox",
];
const hex = (v, n) => typeof v === "string" && new RegExp("^0x[0-9a-fA-F]{" + n + "}$").test(v);
const atomic = (v) => typeof v === "string" && /^(0|[1-9][0-9]*)$/.test(v);
const positive = (v) => Number.isFinite(v) && v > 0;
const ok = (run, sha) => run?.headSha === sha && run.status === "completed" && run.conclusion === "success";
const need = (condition, message) => {
  if (!condition) throw new Error("qualification: " + message);
};

export function evaluateQualification({ sha, runs, mutation, stress, pendingStress, recovery, testnet }) {
  need(typeof sha === "string" && /^[a-f0-9]{40}$/.test(sha), "invalid candidate SHA");
  need(Array.isArray(runs), "missing GitHub runs");
  const runIds = {};
  for (const workflow of requiredWorkflows) {
    // Require the newest observed run for this SHA; a stale passing run cannot hide a newer failed one.
    const found = runs.filter((r) => r.workflowName === workflow && r.headSha === sha);
    need(found.length && found.every((r) => Number.isSafeInteger(r.databaseId) && r.databaseId > 0), "missing/invalid run: " + workflow);
    const latest = found.reduce((a, b) => (a.databaseId > b.databaseId ? a : b));
    need(ok(latest, sha), "workflow not successful: " + workflow);
    runIds[workflow] = latest.databaseId;
  }
  need(ok(mutation, sha) && mutation.databaseId === runIds.mutation && Array.isArray(mutation.jobs), "wrong mutation run detail");
  need(mutation.jobs.length === groups.length, "incomplete mutation matrix");
  for (const group of groups) {
    const jobs = mutation.jobs.filter((j) => j.name === "stryker (" + group + ")");
    need(
      jobs.length === 1 && jobs[0].status === "completed" && jobs[0].conclusion === "success",
      "mutation group not successful: " + group,
    );
  }
  need(
    stress?.candidate === sha &&
      stress.store === "sqlite" &&
      stress.profile === "mixed" &&
      stress.audit === true &&
      stress.historyRows === 1_000_000 &&
      stress.agents === 100 &&
      stress.concurrency === 10 &&
      stress.samples >= 1000 &&
      Number.isSafeInteger(stress.samples) &&
      stress.providerCalls === stress.samples,
    "incomplete mixed scale report",
  );
  const failures = Math.ceil(stress.samples / 7);
  need(
    stress.outcomes?.ambiguous === failures &&
      stress.outcomes.signed === stress.samples - failures &&
      atomic(stress.expectedLifetimeAtomic) &&
      BigInt(stress.expectedLifetimeAtomic) > 0n &&
      atomic(stress.expectedOutstandingAtomic) &&
      BigInt(stress.expectedOutstandingAtomic) > 0n,
    "mixed exposure/outcome evidence",
  );
  need(
    [stress.p50Ms, stress.p95Ms, stress.p99Ms, stress.maxMs, stress.admissionsPerSec, stress.diskBytes, stress.rssBytes].every(positive) &&
      stress.p50Ms <= stress.p95Ms &&
      stress.p95Ms <= stress.p99Ms &&
      stress.p99Ms <= stress.maxMs,
    "invalid scale metrics",
  );
  need(
    pendingStress?.candidate === sha &&
      pendingStress.store === "sqlite" &&
      pendingStress.profile === "mixed" &&
      pendingStress.audit === true &&
      pendingStress.historyRows === stress.historyRows &&
      pendingStress.agents === stress.agents &&
      pendingStress.concurrency === stress.concurrency &&
      pendingStress.samples === stress.samples &&
      pendingStress.providerCalls === stress.providerCalls &&
      pendingStress.pendingEvery === 2 &&
      pendingStress.outcomes?.ambiguous === failures &&
      pendingStress.outcomes?.signed === stress.samples - failures &&
      pendingStress.expectedLifetimeAtomic === stress.expectedLifetimeAtomic &&
      atomic(pendingStress.expectedOutstandingAtomic) &&
      BigInt(pendingStress.expectedOutstandingAtomic) > BigInt(stress.expectedOutstandingAtomic) &&
      [
        pendingStress.p50Ms,
        pendingStress.p95Ms,
        pendingStress.p99Ms,
        pendingStress.maxMs,
        pendingStress.admissionsPerSec,
        pendingStress.diskBytes,
        pendingStress.rssBytes,
      ].every(positive) &&
      pendingStress.p50Ms <= pendingStress.p95Ms &&
      pendingStress.p95Ms <= pendingStress.p99Ms &&
      pendingStress.p99Ms <= pendingStress.maxMs,
    "incomplete unresolved-heavy scale evidence",
  );
  need(
    recovery?.candidate === sha &&
      recovery.historyRows === 1_000_000 &&
      recovery.restoredRows === recovery.historyRows + 1 &&
      recovery.restoredAtomic === String(recovery.restoredRows) &&
      recovery.providerCalls === 1 &&
      recovery.staleRestoreRejected === true &&
      recovery.haltedReplayAndBudgetVerified === true &&
      recovery.missingRowsAtPinnedCheckpoint === 0,
    "incomplete anchored recovery report",
  );
  need(
    [recovery.backupMs, recovery.restoreMs, recovery.haltedRecoveryMs, recovery.backupBytes].every(positive) &&
      recovery.haltedRecoveryMs >= recovery.restoreMs,
    "invalid recovery metrics",
  );
  need(
    testnet?.candidate === sha &&
      testnet.network === "eip155:84532" &&
      testnet.asset?.toLowerCase() === "0x036cbd53842c5426634e7929541ec2318f3dcf7e" &&
      testnet.finality === "finalized" &&
      typeof testnet.keyArnSha256 === "string" &&
      /^[a-f0-9]{64}$/.test(testnet.keyArnSha256) &&
      testnet.paidAtomic === "2000" &&
      testnet.providerCalls === 2 &&
      testnet.auditVerified === true &&
      testnet.halted === true &&
      hex(testnet.payer, 40) &&
      hex(testnet.receiver, 40) &&
      testnet.payer.toLowerCase() !== testnet.receiver.toLowerCase(),
    "incomplete real testnet report",
  );
  need(
    Number.isFinite(Date.parse(testnet.started)) && Date.parse(testnet.finished) >= Date.parse(testnet.started),
    "invalid testnet timing",
  );
  const before = testnet.before,
    after = testnet.after;
  need(
    before &&
      after &&
      [before.block, after.block, before.payer, after.payer, before.receiver, after.receiver].every(atomic) &&
      hex(before.hash, 64) &&
      hex(after.hash, 64) &&
      BigInt(after.block) > BigInt(before.block) &&
      BigInt(before.payer) - BigInt(after.payer) === 2000n &&
      BigInt(after.receiver) - BigInt(before.receiver) === 2000n,
    "inconsistent testnet balances",
  );
  need(
    Array.isArray(testnet.payments) &&
      testnet.payments.length === 2 &&
      testnet.payments.every((p) => p.amount === "1000" && hex(p.nonce, 64) && hex(p.transaction, 64)) &&
      new Set(testnet.payments.map((p) => p.nonce.toLowerCase())).size === 2 &&
      new Set(testnet.payments.map((p) => p.transaction.toLowerCase())).size === 2,
    "invalid payment inventory",
  );
  need(
    Array.isArray(testnet.receipts) &&
      testnet.receipts.length === 2 &&
      testnet.payments.every(
        (p) =>
          testnet.receipts.filter(
            (r) =>
              hex(r.transaction, 64) &&
              r.transaction.toLowerCase() === p.transaction.toLowerCase() &&
              hex(r.blockHash, 64) &&
              atomic(r.block) &&
              BigInt(r.block) > BigInt(before.block) &&
              BigInt(r.block) <= BigInt(after.block),
          ).length === 1,
      ),
    "invalid receipt inventory",
  );
  const refusals = [
    "NONCE_REUSED",
    "PAYEE_NOT_ALLOWED",
    "OVER_PER_PAYMENT",
    "DOMAIN_MISMATCH",
    "EXPIRED",
    "HALTED",
    "NONCE_REUSED",
    "OVER_DAILY_BUDGET",
  ];
  need(
    Array.isArray(testnet.refusedChecks) &&
      refusals.length === testnet.refusedChecks.length &&
      refusals.every((code, i) => testnet.refusedChecks[i] === code),
    "missing signer refusal evidence",
  );
  return {
    candidate: sha,
    technicalEvidence: "structurally-consistent",
    runIds,
    paidAtomic: testnet.paidAtomic,
    stressP99Ms: stress.p99Ms,
    unresolvedHeavyP99Ms: pendingStress.p99Ms,
    haltedRecoveryMs: recovery.haltedRecoveryMs,
    releaseAuthorized: false,
    manualGates: [
      "independently inspect CloudTrail and actual chain receipts",
      "review raw mutation artifacts and scan",
      "target staging SLO/storage and external checkpoint qualification",
      "independent RPC and separate-host KMS/mTLS, PKI revocation and external outbox collector qualification",
      "independent reviewer findings/sign-off",
    ],
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [sha, dir] = process.argv.slice(2);
  if (!sha || !dir) throw new Error("usage: node tools/qualification-check.mjs CANDIDATE_SHA EVIDENCE_DIR");
  const read = (name) => JSON.parse(readFileSync(join(dir, name), "utf8"));
  const lines = readFileSync(join(dir, "stress.jsonl"), "utf8").trim().split(/\r?\n/);
  need(lines.length === 1, "expected one exact large SQLite stress record");
  console.log(
    JSON.stringify(
      evaluateQualification({
        sha,
        runs: read("runs.json"),
        mutation: read("mutation.json"),
        stress: JSON.parse(lines[0]),
        pendingStress: read("stress-pending.jsonl"),
        recovery: read("recovery.json"),
        testnet: read("testnet.json"),
      }),
      null,
      2,
    ),
  );
}
