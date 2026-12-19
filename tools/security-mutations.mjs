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
    id: "M-GUARD-DUPLICATE-HORIZON",
    file: "src/guard.ts",
    before: "now - Math.max(DAY_MS, this.policy.duplicateWindowSeconds * 1000)",
    after: "now - DAY_MS",
    test: "test/specification/signer-contract.test.ts",
    expected: "guard honors long duplicate windows",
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
    id: "M-SIGNER-DUPLICATE-HORIZON",
    file: "src/signer/service.ts",
    before: "nowMs - Math.max(DAY_MS, pol.duplicateWindowSeconds * 1000)",
    after: "nowMs - DAY_MS",
    test: "test/specification/signer-contract.test.ts",
    expected: "duplicate windows longer than the daily window",
  },
  {
    id: "M-SIGNER-STATS-BOUNDARY",
    file: "src/signer/service.ts",
    before: "tx.since(now - DAY_MS).filter((r) => r.createdAt > now - DAY_MS)",
    after: "tx.since(now - DAY_MS)",
    test: "test/specification/signer-contract.test.ts",
    expected: "does not present a stale budget",
  },
  {
    id: "M-GUARD-STATS-BOUNDARY",
    file: "src/guard.ts",
    before: "tx.since(now - DAY_MS).filter((r) => r.createdAt > now - DAY_MS)",
    after: "tx.since(now - DAY_MS)",
    test: "test/specification/signer-contract.test.ts",
    expected: "guard stats use the same strict rolling boundary",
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
    before: " AND state NOT IN ('signed','disputed')",
    after: "",
    test: "test/store-v2.test.ts",
    expected: "pruning before the next payment",
  },
  {
    id: "M-HALT-EMPTY",
    file: "src/signer/service.ts",
    before: 'if (halted !== undefined) throw new SignerDenied("HALTED",',
    after: 'if (halted) throw new SignerDenied("HALTED",',
    test: "test/operator-controls.test.ts",
    expected: "an empty halt reason",
  },
  {
    id: "M-RESUME-ORDER",
    file: "src/signer/service.ts",
    before: 'this.audit.append("resumed", { ...ctx });\n    this.store.setFlag("halted", undefined);',
    after: 'this.store.setFlag("halted", undefined);\n    this.audit.append("resumed", { ...ctx });',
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
    const failed = report.testResults
      .flatMap((r) => r.assertionResults)
      .some((r) => r.status === "failed" && r.fullName.includes(m.expected));
    if (!failed) throw new Error(`${m.id}: not killed by the named assertion; check the report`);
    console.log(`${m.id}: KILLED (${m.expected})`);
    count++;
  }
  console.log(`${count}/${mutations.length} targeted mutants killed (not a Stryker score)`);
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
