import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateScaleSlo } from "./scale-slo.mjs";
test("SLO gate checks measured configuration, each boundary and missing/invalid evidence", () => {
  const report = {
    candidate: "sha",
    store: "sqlite",
    profile: "mixed",
    audit: true,
    p99Ms: 50,
    admissionsPerSec: 80,
    diskBytes: 100,
    rssBytes: 10,
    historyRows: 1000,
    samples: 100,
  };
  const limits = { maxP99Ms: 50, minAdmissionsPerSec: 80, maxDiskBytes: 100, maxRssBytes: 10, minHistoryRows: 1000, minSamples: 100 };
  assert.equal(evaluateScaleSlo(report, limits).passed, true);
  for (const [metric, value] of Object.entries({
    p99Ms: 51,
    admissionsPerSec: 79,
    diskBytes: 101,
    rssBytes: 11,
    historyRows: 999,
    samples: 99,
  }))
    assert.deepEqual(evaluateScaleSlo({ ...report, [metric]: value }, limits).failures, [metric]);
  assert.throws(() => evaluateScaleSlo({ ...report, p99Ms: NaN }, limits), /invalid SLO/);
  assert.throws(() => evaluateScaleSlo({ ...report, audit: false }, limits), /audit enabled/);
  assert.throws(() => evaluateScaleSlo(report, {}), /invalid SLO/);
});
