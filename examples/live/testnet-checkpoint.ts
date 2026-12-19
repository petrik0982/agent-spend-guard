// A completed scenario checkpoint is evidence, not permission to sign again.
// This module and the resume entry point have no provider or signer dependency.
import assert from "node:assert/strict";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { closeSync, fsyncSync, linkSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Address } from "viem";
import { AuditLog } from "../../src/audit.js";
import type { SpendRecord } from "../../src/types.js";
import { collectTestnetEvidence, verifyTestnetSettlement, type Snapshot } from "./testnet-proof.js";

type Head = { seq: number; hash: string };
type Facts = {
  candidate: string;
  started: string;
  keyArnSha256: string;
  payer: Address;
  receiver: Address;
  before: Snapshot;
  signed: SpendRecord[];
  guard: SpendRecord[];
  providerCalls: number;
  refusedChecks: string[];
  signerHead: Head;
  guardHead: Head;
};
type Saved = Omit<Facts, "before"> & {
  before: { number: string; hash: Snapshot["hash"]; payerBalance: string; receiverBalance: string };
  stateDigest: string;
};
const requiredRefusals = [
  "NONCE_REUSED",
  "PAYEE_NOT_ALLOWED",
  "OVER_PER_PAYMENT",
  "DOMAIN_MISMATCH",
  "EXPIRED",
  "HALTED",
  "NONCE_REUSED",
  "OVER_DAILY_BUDGET",
];

export function writeOnce(dir: string, name: string, data: string) {
  const tmp = join(dir, ".checkpoint-" + randomUUID());
  const fd = openSync(tmp, "wx", 0o600);
  try {
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    linkSync(tmp, join(dir, name)); // never replace a completed report
    const d = openSync(dir, "r");
    try {
      fsyncSync(d);
    } finally {
      closeSync(d);
    }
  } finally {
    unlinkSync(tmp);
  }
}

function stateDigest(dir: string, key: string, facts: Pick<Facts, "signerHead" | "guardHead" | "signed" | "guard">) {
  const digest = createHash("sha256");
  for (const [dbName, logName, head] of [
    ["ledger.db", "signer-audit.jsonl", facts.signerHead],
    ["guard.db", "guard-audit.jsonl", facts.guardHead],
  ] as const) {
    const log = join(dir, logName);
    assert.ok(AuditLog.verifyRotated(log, { key, head }).ok, "checkpoint audit verification failed");
    const bytes = readFileSync(log, "utf8");
    const last = JSON.parse(bytes.trimEnd().split("\n").at(-1)!) as Head;
    assert.equal(last.hash, head.hash, "audit moved after scenario checkpoint");
    assert.equal(last.seq, head.seq);
    digest.update(JSON.stringify([logName, bytes]));
    const db = new DatabaseSync(join(dir, dbName), { readOnly: true });
    try {
      db.exec("BEGIN");
      const rows = db.prepare("SELECT * FROM spends ORDER BY id").all();
      const flags = db.prepare("SELECT * FROM flags ORDER BY key").all();
      assert.ok(
        flags.some((f) => f.key === "halted" && typeof f.value === "string"),
        "controller must remain halted",
      );
      if (dbName === "ledger.db") {
        assert.equal(flags.find((f) => f.key === "auditCheckpoint")?.value, JSON.stringify(head));
      }
      // Independently correlate the facts in the checkpoint with the actual source ledger, not just its digest.
      const actual = rows
        .filter((r) => dbName === "ledger.db" || r.state !== "failed")
        .map((r) => [
          r.id,
          r.state,
          r.network,
          r.asset,
          r.amount,
          r.payer,
          r.pay_to,
          r.nonce,
          r.tx_hash,
          r.created_at,
          r.expires_at,
          r.valid_until,
        ]);
      const expected = (dbName === "ledger.db" ? facts.signed : facts.guard)
        .map((r) => [
          r.id,
          r.state,
          r.network,
          r.asset,
          r.amount,
          r.payer ?? null,
          r.payTo,
          r.nonce ?? null,
          r.txHash ?? null,
          r.createdAt,
          r.expiresAt,
          r.validUntil ?? null,
        ])
        .sort((a, b) => (String(a[0]) < String(b[0]) ? -1 : String(a[0]) > String(b[0]) ? 1 : 0));
      assert.deepEqual(actual, expected, "scenario state changed: source ledger differs from checkpoint facts");
      digest.update(JSON.stringify([dbName, rows, flags]));
    } finally {
      db.close();
    }
  }
  return digest.digest("hex");
}

const keyAt = (dir: string) => readFileSync(join(dir, "audit-key"), "utf8");
const mac = (key: string, payload: string) => createHmac("sha256", key).update("asg-testnet-v1\n").update(payload).digest("hex");

export function saveScenario(dir: string, facts: Facts) {
  assert.deepEqual(facts.refusedChecks, requiredRefusals);
  assert.equal(facts.providerCalls, 2);
  assert.equal(facts.signed.length, 2);
  assert.equal(facts.guard.length, 2);
  const key = keyAt(dir);
  const payload = JSON.stringify({
    ...facts,
    before: {
      number: String(facts.before.number),
      hash: facts.before.hash,
      payerBalance: String(facts.before.payerBalance),
      receiverBalance: String(facts.before.receiverBalance),
    },
    stateDigest: stateDigest(dir, key, facts),
  } satisfies Saved);
  writeOnce(dir, "scenario-complete.json", JSON.stringify({ payload, mac: mac(key, payload) }) + "\n");
}

export function loadScenario(dir: string, candidate: string): Facts {
  const key = keyAt(dir);
  const envelope = JSON.parse(readFileSync(join(dir, "scenario-complete.json"), "utf8")) as { payload: string; mac: string };
  assert.match(envelope.mac, /^[0-9a-f]{64}$/);
  assert.ok(
    timingSafeEqual(Buffer.from(envelope.mac, "hex"), Buffer.from(mac(key, envelope.payload), "hex")),
    "checkpoint authentication failed",
  );
  const saved = JSON.parse(envelope.payload) as Saved;
  assert.equal(saved.candidate, candidate, "checkpoint belongs to another candidate");
  assert.deepEqual(saved.refusedChecks, requiredRefusals);
  assert.equal(stateDigest(dir, key, saved), saved.stateDigest, "scenario state changed");
  const { stateDigest: _digest, before, ...facts } = saved;
  return {
    ...facts,
    before: {
      number: BigInt(before.number),
      hash: before.hash,
      payerBalance: BigInt(before.payerBalance),
      receiverBalance: BigInt(before.receiverBalance),
    },
  };
}

export async function finishScenario(
  dir: string,
  candidate: string,
  client: Parameters<typeof collectTestnetEvidence>[0],
  timeoutMs: number,
) {
  const f = loadScenario(dir, candidate);
  const evidence = await collectTestnetEvidence(client, f.payer, f.receiver, f.before, f.signed, f.guard, f.providerCalls, timeoutMs);
  const proof = verifyTestnetSettlement(evidence);
  loadScenario(dir, candidate); // refuse a changed ledger or audit while waiting
  const report = {
    candidate,
    started: f.started,
    finished: new Date().toISOString(),
    finality: "finalized",
    keyArnSha256: f.keyArnSha256,
    ...proof,
    refusedChecks: f.refusedChecks,
    auditVerified: true,
    halted: true,
  };
  writeOnce(dir, "qualification.json", JSON.stringify(report, null, 2) + "\n");
  return report;
}
