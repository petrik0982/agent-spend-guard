/*
 * Targeted, reproducible security mutations. The source tree is never changed: each deliberate regression runs in a
 * disposable copy on local dependencies. A mutant is killed only if the named assertion fails, not just if the
 * process crashes or the compiler rejects it. Complement (do not replace) Stryker's measured mutation score.
 * Run after npm ci: node tools/security-mutations.mjs
 */
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const mutations = [
  {
    id: "M-POLICY-GENERATION",
    file: "src/signer/policy-generation.ts",
    before: "return this.store.getFlag(FLAG) === this.value;",
    after: "return true;",
    test: "test/policy-generation.test.ts",
    expected: "fences stale agent and admin credentials",
  },
  {
    id: "M-SETTLEMENT-WINDOW",
    file: "src/signer/service.ts",
    before: "settlementWindowExposure(tx, input, nowMs) + BigInt(input.amount) > BigInt(asset.dailyBudget)",
    after: "false",
    test: "test/specification/settlement-window.test.ts",
    expected: "retains the possible debit",
  },
  {
    id: "M-APPROVAL-EPOCH",
    file: "src/guard.ts",
    before: "this.epoch() !== epoch || this.haltedReason() !== undefined",
    after: "this.haltedReason() !== undefined",
    test: "test/audit2-regressions.test.ts",
    expected: "halt and resume during human approval",
  },
  {
    id: "M-OUTBOX-ACK",
    file: "src/financial-outbox.ts",
    before: "receipt.digest !== current.digest",
    after: "false",
    test: "test/financial-outbox.test.ts",
    expected: "acknowledges only the exact pending prefix",
  },
  {
    id: "M-RPC-DISAGREE",
    file: "src/chain.ts",
    before: "usedA !== usedB",
    after: "false",
    test: "test/independent-rpc.test.ts",
    expected: "refuses disagreement at same canonical block",
  },
  {
    id: "M-CERTIFICATE-BINDING",
    file: "src/signer/server.ts",
    before: "!pins[principal]?.includes(fingerprint)",
    after: "false",
    test: "test/tls-and-keysource.test.ts",
    expected: "binds a trusted leaf",
  },
  {
    id: "M-TESTNET-CHECKPOINT-MAC",
    file: "examples/live/testnet-checkpoint.ts",
    before: 'timingSafeEqual(Buffer.from(envelope.mac, "hex"), Buffer.from(mac(key, envelope.payload), "hex"))',
    after: "true",
    test: "test/testnet-checkpoint.test.ts",
    expected: "pins a completed scenario",
  },
  {
    id: "M-UNRESOLVED-PROJECTION",
    file: "src/signer-ledger.ts",
    before: `const outstanding = totals("bucket=?", FOREVER, "('signing','ambiguous')").settled;`,
    after: "const outstanding = 0n;",
    test: "test/signer-projection.test.ts",
    expected: "migrates a v5 ledger",
  },
  {
    id: "M-TESTNET-FINALITY",
    file: "examples/live/testnet-proof.ts",
    before: " && r.blockNumber <= e.after.number",
    after: "",
    test: "test/testnet-proof.test.ts",
    expected: "rejects unfinalized receipt",
  },
  {
    id: "M-TESTNET-TRANSFER",
    file: "examples/live/testnet-proof.ts",
    before: " && fromPayer[0]?.value === TESTNET_PAYMENT",
    after: "",
    test: "test/testnet-proof.test.ts",
    expected: "rejects wrong transfer amount",
  },
  {
    id: "M-TESTNET-NONCE",
    file: "examples/live/testnet-proof.ts",
    before: "r.used.length === 1 && same(r.used[0], nonce)",
    after: "r.used.length === 1",
    test: "test/testnet-proof.test.ts",
    expected: "rejects other authorization",
  },
  {
    id: "M-SQLITE-EMPTY-STATEMENT",
    file: "src/sqlite-statement.ts",
    before: 'if (!sql.trim()) throw new Error("empty SQLite statement");',
    after: 'if (false) throw new Error("empty SQLite statement");',
    test: "test/sqlite-migrations.test.ts",
    expected: "rejects blank SQL before native prepare",
  },
  {
    id: "M-PROJECTION-LIFETIME",
    file: "src/signer-ledger.ts",
    before: "lifetime: forever.signed + forever.settled + outstanding + expiringTotal",
    after: "lifetime: forever.signed + forever.settled + expiringTotal",
    test: "test/signer-projection.test.ts",
    expected: "rebuilds from a v3 ledger",
  },
  {
    id: "M-PROJECTION-BOUNDARY",
    file: "src/signer-ledger.ts",
    before: "created_at>=? AND created_at<=?",
    after: "created_at>=? AND created_at<?",
    test: "test/signer-projection.test.ts",
    expected: "rebuilds from a v3 ledger",
  },
  {
    id: "M-PROJECTION-DUPLICATE-HORIZON",
    file: "src/signer-ledger.ts",
    before: "now - policy.duplicateWindowSeconds * 1000",
    after: "now - Math.min(DAY_MS, policy.duplicateWindowSeconds * 1000)",
    test: "test/specification/signer-contract.test.ts",
    expected: "duplicate windows longer than the daily window (sqlite)",
  },
  {
    id: "M-PROJECTION-GROUP-COUNT",
    file: "src/signer-ledger.ts",
    before: "BigInt(r.n ?? 1)",
    after: "1n",
    test: "test/signer-projection.test.ts",
    expected: "rebuilds from a v3 ledger",
  },
  {
    id: "M-KMS-CANONICAL-INTEGERS",
    file: "src/signer/typed-data.ts",
    before: 'if (typeof v === "bigint") n = v;',
    after: 'if (typeof v === "bigint" && v === 0n) n = v;',
    test: "test/aws-kms.test.ts",
    expected: "passes canonical EIP-712 integers through SignerService to KMS",
  },
  {
    id: "M-KMS-UNKNOWN",
    file: "src/signer/aws-kms.ts",
    before: 'throw new Error("KMS signing outcome unknown");',
    after: 'throw new DefinitelyNotSignedError("unsafe provider refund");',
    test: "test/aws-kms.test.ts",
    expected: ["does not refund a timeout", "does not refund a provider claims definitive"],
  },
  {
    id: "M-RECOVERY-MANIFEST-DIGEST",
    file: "src/signer/recovery.ts",
    before: "digest(path).sha256 !== anchor.manifestSha256",
    after: "false",
    test: "test/recovery-bundle.test.ts",
    expected: "rejects rollback, tampered or truncated backup bytes",
  },
  {
    id: "M-PRODUCTION-MTLS",
    file: "src/signer/server.ts",
    before: 'if (svc.production && !opts.tls?.clientCa) throw new Error("production signer requires mutual TLS");',
    after: "",
    test: "test/production-profile.test.ts",
    expected: "requires an external provider",
  },
  {
    id: "M-CLOCK-ELAPSED",
    file: "src/signer/service.ts",
    before: "Math.abs(nowMs - this.wallStart - elapsed) > skewLimit",
    after: "false",
    test: "test/production-profile.test.ts",
    expected: "rejects clock jumps",
  },
  {
    id: "M-QUOTA",
    file: "src/signer/service.ts",
    before: ">= maxOutstanding",
    after: "> maxOutstanding",
    test: "test/production-profile.test.ts",
    expected: "retains unknown provider outcomes",
  },
  {
    id: "M-AUDIT-EXACT-HEAD",
    file: "src/audit.ts",
    before: "headSeen = at.hash === opts.head.hash;",
    after: "headSeen = true;",
    test: "test/audit2-regressions.test.ts",
    expected: "entire HMAC history",
  },
  {
    id: "M-OUTSTANDING",
    file: "src/policy.ts",
    before: 'if (r.state === "settled" || isOutstanding(r)) return true;',
    after: 'if (r.state === "settled") return true;',
    test: "test/audit2-regressions.test.ts",
    expected: "real SDK call keeps the reservation",
  },
  {
    id: "M-TERMINAL",
    file: "src/store.ts",
    before: 'if (r.state === "settled" || r.state === "failed" || r.state === "expired") return false;',
    after: 'if (r.state === "failed" || r.state === "expired") return false;',
    test: "test/audit2-regressions.test.ts",
    expected: "terminal totals cannot reopen",
  },
  {
    id: "M-WALLET-CAP",
    file: "src/signer/service.ts",
    before: 'if (cap.action !== "allow")',
    after: "if (false)",
    test: "test/audit2-regressions.test.ts",
    expected: "wallet-wide limit includes ambiguous",
  },
  {
    id: "M-AMBIGUOUS-REFUND",
    file: "src/signer/service.ts",
    before: 'state: ambiguous ? "ambiguous" : "failed"',
    after: 'state: "failed"',
    test: "test/audit2-regressions.test.ts",
    expected: "wallet-wide limit includes ambiguous",
  },

  {
    id: "M-DUPLICATE-HORIZON",
    file: "src/policy.ts",
    before: "now - Math.max(DAY_MS, duplicateSeconds * 1000)",
    after: "now - DAY_MS",
    test: "test/specification/signer-contract.test.ts",
    expected: ["guard honors long duplicate windows", "duplicate windows longer than the daily window (memory)"],
  },
  {
    id: "M-STATS-BOUNDARY",
    file: "src/store.ts",
    before: "decisionRecords(tx, now - DAY_MS).filter((r) => inRollingDay(r.createdAt, now) || isOutstanding(r))",
    after: "decisionRecords(tx, now - DAY_MS)",
    test: "test/specification/signer-contract.test.ts",
    expected: ["guard stats use the same strict rolling boundary", "does not present a stale budget"],
  },
  {
    id: "M-SIGNER-DUPLICATE",
    file: "src/signer/service.ts",
    before: "...r, url: input.url,",
    after: "...r,",
    test: "test/specification/signer-contract.test.ts",
    expected: "refuses equal-amount loops",
  },
  {
    id: "M-SIGNER-EMPTY-INTERVAL",
    file: "src/signer/service.ts",
    before: 'if (p.validAfter >= p.validBefore) throw new SignerDenied("TIMEOUT_INVALID", "authorization validity interval is empty");',
    after: "",
    test: "test/specification/signer-contract.test.ts",
    expected: "mathematically empty authorization interval",
  },
  {
    id: "M-GLOBAL-ROUND-DOWN",
    file: "src/policy.ts",
    before: "(amount + d - 1n) / d",
    after: "amount / d",
    test: "test/specification/signer-contract.test.ts",
    expected: "charges each fractional microdollar",
  },

  {
    id: "M-POLICY-BOOL",
    file: "src/policy.ts",
    before: 'if (p[key] !== undefined && typeof p[key] !== "boolean")',
    after: "if (false)",
    test: "test/policy-runtime.test.ts",
    expected: "rejects non-boolean",
  },
  {
    id: "M-POLICY-SNAPSHOT",
    file: "src/policy.ts",
    before: 'schemes: p.schemes === undefined ? ["exact"] : [...p.schemes],',
    after: 'schemes: p.schemes ?? ["exact"],',
    test: "test/policy-runtime.test.ts",
    expected: "does not alias the caller",
  },
  {
    id: "M-RECEIPT-NONCE",
    file: "src/guard.ts",
    before: "nonce !== undefined ? this.takeByNonce(nonce) : this.takeWithoutNonce(url, r)",
    after: "this.takeByNonce(nonce ?? '') ?? this.takeWithoutNonce(url, r) ?? this.takeByNonce([...this.byNonce.keys()][0] ?? '')",
    test: "test/nonce-matching.test.ts",
    expected: "a nonce is used once",
  },
  {
    id: "M-PRUNE",
    file: "src/store-sqlite.ts",
    before: " AND state NOT IN ('signed','disputed','signing','ambiguous')",
    after: "",
    test: "test/store-v2.test.ts",
    expected: "pruning before the next payment",
  },
  {
    id: "M-HALT-EMPTY",
    file: "src/signer/service.ts",
    before: "if (f !== undefined) return f;",
    after: "if (f) return f;",
    test: "test/operator-controls.test.ts",
    expected: "an empty halt reason",
  },
  {
    id: "M-RESUME-ORDER",
    file: "src/signer/service.ts",
    before:
      'const epoch = this.epoch();\n    this.appendAudit("resumed", { ...ctx });\n    this.store.atomically(() => {\n      if (this.epoch() === epoch && this.generation.current()) this.store.setFlag("halted", undefined);\n    });',
    after: 'this.store.setFlag("halted", undefined);\n    this.appendAudit("resumed", { ...ctx });',
    test: "test/operator-controls.test.ts",
    expected: "failed resume audit leaves signer halted",
  },
  {
    id: "M-SCHEMA",
    file: "src/signer/typed-data.ts",
    before: "for (const field of EXPECTED_FIELDS) Object.freeze(field);",
    after: "",
    test: "test/signer.regressions.test.ts",
    expected: "a consumer of the parser cannot alter",
  },
  {
    id: "M-READY",
    file: "src/signer/server.ts",
    before: "ready = svc.haltedReason() === undefined;",
    after: "ready = true;",
    test: "test/signer-ops.test.ts",
    expected: "liveness stays up during maintenance",
  },
];
const workspace = mkdtempSync(join(tmpdir(), "asg-mutants-"));
let count = 0;
try {
  for (const path of ["src", "test", "examples", "package.json", "tsconfig.json", "tsconfig.build.json", "vitest.config.ts"]) {
    cpSync(join(root, path), join(workspace, path), { recursive: true });
  }
  symlinkSync(join(root, "node_modules"), join(workspace, "node_modules"), "junction");
  for (const m of mutations) {
    const file = join(workspace, m.file);
    const original = readFileSync(file, "utf8");
    if (original.split(m.before).length !== 2) throw new Error(`${m.id}: mutation anchor missing or ambiguous; review deliberately`);
    const reportPath = join(workspace, "result.json");
    // Verify the same focused test passes on the restored copy before mutating it.
    const args = [join(root, "node_modules/vitest/vitest.mjs"), "run", m.test, "--reporter=json", "--outputFile", reportPath];
    const baseline = spawnSync(process.execPath, args, { cwd: workspace, encoding: "utf8", timeout: 60_000 });
    if (baseline.status !== 0) throw new Error(`${m.id}: clean test failed: ${baseline.stderr}\n${baseline.stdout}`);
    const expected = Array.isArray(m.expected) ? m.expected : [m.expected];
    const baselineReport = JSON.parse(readFileSync(reportPath, "utf8"));
    const targetNames = baselineReport.testResults
      .flatMap((r) => r.assertionResults)
      .filter((r) => r.status === "passed" && expected.some((name) => r.fullName.includes(name)))
      .map((r) => r.fullName);
    if (!expected.every((name) => targetNames.some((fullName) => fullName.includes(name))))
      throw new Error(`${m.id}: missing baseline assertion`);
    rmSync(reportPath, { force: true });
    writeFileSync(file, original.replace(m.before, m.after));
    let result;
    try {
      result = spawnSync(process.execPath, args, { cwd: workspace, encoding: "utf8", timeout: 60_000 });
    } finally {
      writeFileSync(file, original);
    }
    if (!existsSync(reportPath) || result.status !== 1) throw new Error(`${m.id}: survived or invalid run (exit ${result.status})`);
    const report = JSON.parse(readFileSync(reportPath, "utf8"));
    const assertions = report.testResults.flatMap((r) => r.assertionResults);
    const failed = targetNames.every((name) =>
      assertions.some(
        (r) =>
          r.status === "failed" &&
          r.fullName === name &&
          r.failureMessages.some(
            (message) =>
              /AssertionError|__VITEST_REJECTS__|__VITEST_RESOLVES__/.test(message) && !/Test timed out|Unhandled Rejection/.test(message),
          ),
      ),
    );
    if (!failed) throw new Error(`${m.id}: not killed by the named assertion; check the report`);
    console.log(`${m.id}: KILLED (${m.expected})`);
    count++;
  }
  console.log(`${count}/${mutations.length} targeted mutants killed (not a Stryker score)`);
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
