// Report the raw outcome counts of a fresh Stryker run, not a targeted-mutant score.
import { readFileSync, appendFileSync } from "node:fs";
const report = JSON.parse(readFileSync(process.argv[2], "utf8"));
const counts = {};
for (const file of Object.values(report.files)) for (const mutant of file.mutants) counts[mutant.status] = (counts[mutant.status] ?? 0) + 1;
const summary = { sha: process.env.GITHUB_SHA ?? "local", counts };
console.log(JSON.stringify(summary));
if (process.env.GITHUB_STEP_SUMMARY)
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, "## Fresh mutation outcomes\n\n`" + JSON.stringify(summary) + "`\n");
