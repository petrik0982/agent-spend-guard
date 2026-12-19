// Disposable, offline scale/recovery acceptance. Never accepts a supplied ledger, key or wallet.
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { randomBytes } from "node:crypto";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { DatabaseSync } from "node:sqlite";
import { SqliteStore } from "../dist/store-sqlite.js";
import { SignerService, sha256Hex } from "../dist/signer/index.js";
import { createSignerBackup, restoreSignerBackup } from "../dist/signer/recovery.js";

const rows = Number(process.env.ASG_RECOVERY_ROWS ?? 1000);
assert.ok(Number.isSafeInteger(rows) && rows >= 1 && rows <= 1_000_000, "ASG_RECOVERY_ROWS out of range");
const dir = mkdtempSync(join(tmpdir(), "asg-recovery-drill-"));
const source = join(dir, "source"),
  pinned = join(dir, "old"),
  backup = join(dir, "backup"),
  restored = join(dir, "restored");
mkdirSync(source, { mode: 0o700 });
const db = join(source, "ledger.db"),
  audit = join(source, "audit.jsonl");
const account = privateKeyToAccount(generatePrivateKey()); // local cryptographic fixture, no external key
const asset = "0x" + "3".repeat(40),
  recipient = "0x" + "2".repeat(40),
  network = "eip155:84532";
const now = 1_800_000_000_000;
const nonce = (i) => "0x" + i.toString(16).padStart(64, "0");
const rule = {
  network,
  asset,
  symbol: "UNIT",
  decimals: 0,
  maxPerPayment: "1",
  dailyBudget: "100",
  domainName: "Recovery drill",
  domainVersion: "1",
};
const policy = { assets: [rule], allowedPayTo: [recipient], duplicateWindowSeconds: 0 };
const auditKey = randomBytes(32).toString("hex");
const fields = [
  { name: "from", type: "address" },
  { name: "to", type: "address" },
  { name: "value", type: "uint256" },
  { name: "validAfter", type: "uint256" },
  { name: "validBefore", type: "uint256" },
  { name: "nonce", type: "bytes32" },
];
const auth = (i) => ({
  domain: { name: "Recovery drill", version: "1", chainId: 84532, verifyingContract: asset },
  types: { TransferWithAuthorization: fields },
  primaryType: "TransferWithAuthorization",
  message: {
    from: account.address,
    to: recipient,
    value: 1n,
    validAfter: BigInt(now / 1000 - 1),
    validBefore: BigInt(now / 1000 + 60),
    nonce: nonce(i),
  },
});
let calls = 0;
const opts = {
  account: {
    address: account.address,
    signTypedData: (data) => {
      calls++;
      return account.signTypedData(data);
    },
  },
  // The strict profile is exercised with a disposable cryptographic fixture, not an actual HSM.
  production: true,
  keyProtection: "external",
  now: () => now,
  walletPolicy: { ...policy, assets: [{ ...rule, totalBudget: String(rows + 1) }] },
  agents: { live: { policy, tokenSha256: sha256Hex("recovery-fixture-agent") } },
  adminTokenSha256: sha256Hex("recovery-fixture-admin"),
  auditKey,
  auditMaxBytes: 4096,
};
let store;
const elapsed = (start) => Math.round((performance.now() - start) * 1000) / 1000;
try {
  const start = performance.now();
  store = new SqliteStore(db);
  for (let base = 0; base < rows; base += 1000) {
    store.atomically((tx) => {
      for (let i = base; i < Math.min(rows, base + 1000); i++)
        tx.insert({
          id: nonce(i),
          nonce: nonce(i),
          payer: account.address.toLowerCase(),
          asset,
          network,
          amount: "1",
          payTo: recipient,
          createdAt: now - 2 * 86_400_000 - i,
          expiresAt: now - 2 * 86_400_000 - i + 60_000,
          state: "signed",
          scheme: "exact",
          host: "history",
          url: "agent:history",
        });
    });
  }
  const seedMs = elapsed(start);
  let signer = new SignerService({ ...opts, store, auditPath: audit });
  signer.halt("old checkpoint");
  store.close();
  store = undefined;
  const staleAnchor = createSignerBackup(db, audit, pinned, auditKey);
  store = new SqliteStore(db);
  signer = new SignerService({ ...opts, store, auditPath: audit, auditCheckpoint: staleAnchor.head });
  signer.resume();
  await signer.signTypedData("live", auth(rows));
  for (let i = 0; i < 12; i++) {
    signer.halt("rotation drill");
    signer.resume();
  }
  signer.halt("latest checkpoint");
  const latest = signer.audit.head; // independently held in the operator process, not reread from backup
  store.close();
  store = undefined;
  assert.throws(() => restoreSignerBackup(pinned, join(dir, "stale-restore"), staleAnchor, latest, auditKey), /roll back/);
  const b0 = performance.now();
  const anchor = createSignerBackup(db, audit, backup, auditKey);
  const backupMs = elapsed(b0);
  assert.deepEqual(anchor.head, latest);
  const backupBytes = readdirSync(backup).reduce((n, f) => n + statSync(join(backup, f)).size, 0);

  // Complete loss of the disposable active directory, including WAL and rotated audit segments.
  const incident = performance.now();
  rmSync(source, { recursive: true, force: true });
  const r0 = performance.now();
  restoreSignerBackup(backup, restored, anchor, latest, auditKey);
  const restoreMs = elapsed(r0);
  const restoredDb = join(restored, "ledger.db");
  const reader = new DatabaseSync(restoredDb, { readOnly: true });
  let count = 0,
    sum = 0n;
  try {
    for (const row of reader.prepare("SELECT state, amount FROM spends").iterate()) {
      assert.equal(row.state, "signed");
      count++;
      sum += BigInt(row.amount);
    }
  } finally {
    reader.close();
  }
  assert.equal(count, rows + 1);
  assert.equal(sum, BigInt(rows + 1));
  store = new SqliteStore(restoredDb);
  signer = new SignerService({ ...opts, store, auditPath: join(restored, "audit.jsonl"), auditCheckpoint: latest });
  assert.equal(signer.haltedReason(), "latest checkpoint");
  await assert.rejects(signer.signTypedData("live", auth(rows + 1)), { code: "HALTED" });
  const haltedRecoveryMs = elapsed(incident);
  signer.resume();
  await assert.rejects(signer.signTypedData("live", auth(rows)), { code: "NONCE_REUSED" });
  await assert.rejects(signer.signTypedData("live", auth(rows + 1)), { code: "OVER_WALLET_BUDGET" });
  assert.equal(calls, 1);
  signer.halt("drill complete");
  console.log(
    JSON.stringify({
      candidate: process.env.ASG_CANDIDATE_SHA ?? "local",
      node: process.version,
      historyRows: rows,
      restoredRows: count,
      seedMs,
      backupMs,
      restoreMs,
      haltedRecoveryMs,
      backupBytes,
      restoredAtomic: String(sum),
      providerCalls: calls,
      staleRestoreRejected: true,
      haltedReplayAndBudgetVerified: true,
      missingRowsAtPinnedCheckpoint: rows + 1 - count,
      scope: "disposable local filesystem; no physical disk or power failure; no post-checkpoint RPO claim",
    }),
  );
} finally {
  store?.close();
  rmSync(dir, { recursive: true, force: true });
}
