// Evaluate an operator-chosen SLO against measured local or staging evidence. No universal SLO is implied.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function evaluateScaleSlo(report, limits) {
  const finite = (value) => typeof value === "number" && Number.isFinite(value) && value > 0;
  const checks = [
    ["p99Ms", "maxP99Ms", (actual, limit) => actual <= limit],
    ["admissionsPerSec", "minAdmissionsPerSec", (actual, limit) => actual >= limit],
    ["diskBytes", "maxDiskBytes", (actual, limit) => actual <= limit],
    ["rssBytes", "maxRssBytes", (actual, limit) => actual <= limit],
    ["historyRows", "minHistoryRows", (actual, limit) => actual >= limit],
    ["samples", "minSamples", (actual, limit) => actual >= limit],
  ];
  if (report.store !== "sqlite" || report.profile !== "mixed" || report.audit !== true)
    throw new Error("SLO requires measured mixed SQLite workload with audit enabled");
  for (const [actual, limit] of checks) {
    if (!finite(report[actual]) || !finite(limits[limit])) throw new Error("missing or invalid SLO metric: " + actual + "/" + limit);
  }
  const failures = checks.filter(([actual, limit, compare]) => !compare(report[actual], limits[limit])).map(([actual]) => actual);
  return { candidate: report.candidate, passed: failures.length === 0, failures };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const report = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const limits = JSON.parse(readFileSync(process.argv[3], "utf8"));
  const result = evaluateScaleSlo(report, limits);
  console.log(JSON.stringify(result));
  if (!result.passed) process.exitCode = 1;
}
