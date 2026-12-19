// Report the actual fresh Stryker outcomes. The checked-in baseline is measured, not an aspirational target.
import { readFileSync, appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const baseline = JSON.parse(readFileSync(new URL("./mutation-baseline.json", import.meta.url), "utf8"));
const statuses = new Set(["Killed", "Timeout", "Survived", "NoCoverage", "CompileError", "RuntimeError"]);
const n = (counts, status) => counts[status] ?? 0;
const valid = (c) => n(c, "Killed") + n(c, "Timeout") + n(c, "Survived") + n(c, "NoCoverage");
const detected = (c) => n(c, "Killed") + n(c, "Timeout");
const percent = (a, b) => ((100 * a) / b).toFixed(2);

// Empty SQL is now rejected at the native boundary. Runtime errors are never accepted by the gate.
export function evaluateMutationReport(report, group, sourceReader = (file) => readFileSync(file, "utf8")) {
  const expected = group === undefined ? undefined : baseline.groups[group];
  if (group !== undefined && !expected) throw new Error("unknown mutation group: " + group);
  if (!report || report.schemaVersion !== "1.0" || !report.files || typeof report.files !== "object" || Array.isArray(report.files))
    throw new Error("invalid or missing Stryker report");
  const files = Object.keys(report.files);
  if (!files.length) throw new Error("empty mutation inventory");
  if (
    expected &&
    (expected.files.some((file) => !files.includes(file)) ||
      files.some((file) => ![...expected.files, ...(expected.optionalFiles ?? [])].includes(file)))
  )
    throw new Error("unexpected or missing source file in mutation inventory");
  const counts = {},
    errors = [];
  for (const [file, { source, mutants }] of Object.entries(report.files)) {
    if (typeof source !== "string" || !Array.isArray(mutants) || !mutants.length) throw new Error("invalid or empty mutants for " + file);
    if (expected && mutants.length < (expected.minMutantsByFile[file] ?? 0)) errors.push("mutation inventory shrank: " + file);
    if (expected && sourceReader(file) !== source) throw new Error("stale or substituted mutation source: " + file);
    const ids = new Set();
    for (const mutant of mutants) {
      const { status, id } = mutant;
      if (typeof id !== "string" || ids.has(id) || !statuses.has(status))
        throw new Error("invalid, duplicate or unreported mutant in " + file);
      ids.add(id);
      counts[status] = n(counts, status) + 1;
      if (status === "RuntimeError" && expected) errors.push("runtime error: " + file + "#" + id);
    }
  }
  const denominator = valid(counts);
  if (!denominator) throw new Error("no valid executable mutants");
  if (expected) {
    const before = expected.counts,
      baseValid = valid(before);
    if (denominator < baseValid) errors.push("valid mutant inventory shrank");
    // Exact integer comparisons; a displayed rounded score cannot conceal regression.
    if (detected(counts) * baseValid < detected(before) * denominator) errors.push("detected score below baseline");
    if (n(counts, "Killed") * baseValid < n(before, "Killed") * denominator) errors.push("assertion-killed score below baseline");
    if (n(counts, "NoCoverage") * baseValid > n(before, "NoCoverage") * denominator) errors.push("uncovered fraction above baseline");
  }
  return {
    sha: process.env.GITHUB_SHA ?? "local",
    group: group ?? "informational",
    baselineSha: expected?.sha ?? baseline.sha,
    counts,
    valid: denominator,
    score: percent(detected(counts), denominator),
    killedOnly: percent(n(counts, "Killed"), denominator),
    passed: errors.length === 0,
    errors,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === "--files") {
    const group = baseline.groups[process.argv[3]];
    if (!group) throw new Error("unknown mutation group");
    console.log([...group.files, ...(group.optionalFiles ?? [])].join(","));
  } else {
    const result = evaluateMutationReport(JSON.parse(readFileSync(process.argv[2], "utf8")), process.argv[3]);
    const summary = JSON.stringify(result);
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY)
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, "## Fresh mutation outcomes\n\n`" + summary + "`\n");
    if (!result.passed) process.exitCode = 1;
  }
}
