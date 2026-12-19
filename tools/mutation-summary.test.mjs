import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateMutationReport } from "./mutation-summary.mjs";

const baseline = JSON.parse(readFileSync(new URL("./mutation-baseline.json", import.meta.url), "utf8"));
const makeMutants = (counts) =>
  Object.entries(counts)
    .flatMap(([status, count]) => Array.from({ length: count }, () => ({ status })))
    .map((m, i) => ({ ...m, id: String(i) }));
const policyReport = () => ({
  schemaVersion: "1.0",
  files: { "src/policy.ts": { source: "fixture", mutants: makeMutants(baseline.groups.policy.counts) } },
});
const gate = (report) => evaluateMutationReport(report, "policy", () => "fixture");

test("accepts measured baseline, detects improvement and rejects score regression", () => {
  const report = policyReport();
  assert.equal(gate(report).passed, true);
  const survivor = report.files["src/policy.ts"].mutants.find((m) => m.status === "Survived");
  survivor.status = "Killed";
  assert.equal(gate(report).passed, true);
  survivor.status = "NoCoverage";
  const result = gate(report);
  assert.equal(result.passed, false);
  assert.ok(result.errors.includes("uncovered fraction above baseline"));
  const killed = report.files["src/policy.ts"].mutants.find((m) => m.status === "Killed");
  killed.status = "Survived";
  assert.ok(gate(report).errors.includes("detected score below baseline"));
});

test("timeouts are never permitted to hide a drop in actual assertion kills", () => {
  const report = policyReport();
  report.files["src/policy.ts"].mutants.find((m) => m.status === "Killed").status = "Timeout";
  const result = gate(report);
  assert.equal(result.score, "94.04");
  assert.ok(result.errors.includes("assertion-killed score below baseline"));
});

test("refuses absent, partial, stale, duplicate, ignored or otherwise malformed evidence", () => {
  assert.throws(() => gate({}), /invalid/);
  assert.throws(() => gate({ schemaVersion: "1.0", files: {} }), /empty/);
  assert.throws(() => gate({ schemaVersion: "1.0", files: { "unknown.ts": policyReport().files["src/policy.ts"] } }), /missing/);
  assert.throws(() => evaluateMutationReport(policyReport(), "policy", () => "different bytes"), /stale/);
  const report = policyReport(),
    mutants = report.files["src/policy.ts"].mutants;
  mutants.pop();
  assert.ok(gate(report).errors.includes("mutation inventory shrank: src/policy.ts"));
  mutants[0].status = "Ignored";
  assert.throws(() => gate(report), /invalid/);
  mutants[0].status = "Killed";
  mutants[0].id = mutants[1].id;
  assert.throws(() => gate(report), /duplicate/);
});

test("runtime errors are visible and block acceptance", () => {
  const report = policyReport(),
    mutant = report.files["src/policy.ts"].mutants[0];
  mutant.status = "RuntimeError";
  mutant.location = { start: { line: 1, column: 1 }, end: { line: 1, column: 2 } };
  const result = gate(report);
  assert.equal(result.passed, false);
  assert.ok(result.errors.some((e) => e.startsWith("runtime error")));
});

test("requires SQLite statement boundary coverage and rejects previously recognized native errors", () => {
  const group = "money-audit-store",
    { counts, files, minMutantsByFile } = baseline.groups[group];
  // Synthetic positive control: keep the full baseline inventory, replace the two historical runtime errors
  // with assertion kills and add one killed mutant for the new boundary. No score floor is weakened.
  const mutants = makeMutants({ ...counts, Killed: counts.Killed + counts.RuntimeError, RuntimeError: 0 });
  const report = {
    schemaVersion: "1.0",
    files: Object.fromEntries(files.map((file) => [file, { source: "fixture", mutants: mutants.splice(0, minMutantsByFile[file] ?? 0) }])),
  };
  assert.equal(mutants.length, 0);
  report.files["src/sqlite-statement.ts"].mutants.push({ id: "boundary", status: "Killed" });
  const evaluate = () => evaluateMutationReport(report, group, (file) => report.files[file].source);
  assert.equal(evaluate().passed, true);
  const source = '"DELETE FROM flags WHERE key=?"';
  const flagFile = report.files["src/store-sqlite.ts"];
  flagFile.source = source;
  const killed = flagFile.mutants.find((m) => m.status === "Killed");
  Object.assign(killed, {
    status: "RuntimeError",
    mutatorName: "StringLiteral",
    replacement: '""',
    location: { start: { line: 1, column: 1 }, end: { line: 1, column: source.length + 1 } },
    statusReason: "Child process exited with SIGSEGV",
  });
  assert.deepEqual(evaluate().errors, ["runtime error: src/store-sqlite.ts#" + killed.id]);
  delete report.files["src/sqlite-statement.ts"];
  assert.throws(evaluate, /missing source file/);
});

test("new financial outbox has its own measured source baseline and rejects regression", () => {
  const group = "financial-outbox",
    entry = baseline.groups[group],
    file = entry.files[0],
    report = {
      schemaVersion: "1.0",
      files: { [file]: { source: "fixture", mutants: makeMutants(entry.counts) } },
    };
  const evaluate = () => evaluateMutationReport(report, group, () => "fixture");
  assert.equal(evaluate().baselineSha, entry.sha);
  assert.equal(evaluate().score, "63.64");
  assert.equal(evaluate().passed, true);
  report.files[file].mutants.find((m) => m.status === "Killed").status = "Survived";
  assert.equal(evaluate().passed, false);
});
