// Exercise the actual stdin probe against the compiled store, without Docker or production data.
// Neither the probe nor these fixtures enter the final signer image.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { SqliteStore } from "../dist/store-sqlite.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const probe = readFileSync(new URL("./signer-container-probe.mjs", import.meta.url), "utf8");

function withDatabase(fn) {
  const dir = mkdtempSync(join(tmpdir(), "asg-container-schema-"));
  const path = join(dir, "ledger.db");
  try {
    new SqliteStore(path).close();
    fn(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function run(path) {
  const result = spawnSync(process.execPath, ["--input-type=module", "-", "schema", path], {
    cwd: root,
    input: probe,
    encoding: "utf8",
    timeout: 15000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function edit(path, sql) {
  const db = new DatabaseSync(path);
  try {
    db.exec(sql);
  } finally {
    db.close();
  }
}

test("the real container probe accepts a fresh database initialized by the compiled signer store", () =>
  withDatabase((path) => {
    const result = run(path);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /PASS: SQLite v6/);
  }));

test("the real container probe rejects old and future stamps without migrating them", () =>
  withDatabase((path) => {
    for (const version of [4, 5, 7]) {
      edit(path, "PRAGMA user_version=" + version);
      const result = run(path);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /expected SQLite schema v6/);
      const db = new DatabaseSync(path, { readOnly: true });
      try {
        assert.equal(db.prepare("PRAGMA user_version").get().user_version, version);
      } finally {
        db.close();
      }
    }
  }));

test("the real container probe rejects a v6 stamp when a new schema object is missing", () => {
  for (const [sql, object] of [
    ["DROP INDEX spends_unresolved_agent", "spends_unresolved_agent"],
    ["DROP TRIGGER financial_spend_update", "financial_spend_update"],
    ["DROP TABLE financial_outbox", "financial_outbox"],
  ])
    withDatabase((path) => {
      edit(path, sql);
      const result = run(path);
      assert.notEqual(result.status, 0);
      assert.ok(result.stderr.includes("missing SQLite") && result.stderr.includes(object), result.stderr);
    });
});
