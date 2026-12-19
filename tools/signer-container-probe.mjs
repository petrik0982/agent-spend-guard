// Execute inside the actual runtime image via stdin. This file is not part of the image or the npm package.
// Publicly known synthetic values, disposable key, isolated loopback only.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { lstatSync, statSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { userInfo } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { recoverTypedDataAddress } from "viem";
import { SignerService, sha256Hex } from "./dist/signer/index.js";
import { AuditLog } from "./dist/index.js";

const dir = "/app/signer-data";
const fixture = dir + "/smoke.json";
const config = dir + "/signer.config.json";
const ledger = dir + "/signer.db";
const audit = dir + "/audit.jsonl";
const phase = process.argv[2];
const randomToken = () => randomBytes(32).toString("base64url");
const address = (c) => "0x" + c.repeat(40);
const asset = address("3"),
  recipient = address("2");

// Independent release contract: a stale or future schema stamp is a failure, not a warning.
// The same read-only check is exercised against the compiled store before Docker acceptance.
function verifySchema(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(db.prepare("PRAGMA user_version").get().user_version, 6, "expected SQLite schema v6");
    const objects = [
      ["table", "signer_totals"],
      ["table", "financial_outbox_state"],
      ["table", "financial_outbox"],
      ["index", "spends_unresolved_agent"],
      ...["insert", "update", "delete"].flatMap((action) => [
        ["trigger", "financial_spend_" + action],
        ["trigger", "financial_flag_" + action],
      ]),
    ];
    const find = db.prepare("SELECT 1 AS present FROM sqlite_schema WHERE type=? AND name=?");
    for (const [type, name] of objects) assert.equal(find.get(type, name)?.present, 1, "missing SQLite " + type + " " + name);
  } finally {
    db.close();
  }
  console.log("PASS: SQLite v6 and required schema objects verified");
}

if (phase === "schema") {
  assert.ok(process.argv[3], "schema preflight requires a disposable database path");
  verifySchema(process.argv[3]);
} else if (phase === "init") {
  assert.equal(process.getuid(), 1000);
  assert.equal(process.getgid(), 1000);
  assert.equal(userInfo().username, "node");
  assert.equal(process.versions.node.split(".")[0], "22");
  assert.ok(Number(process.versions.node.split(".")[1]) >= 13);
  assert.equal(typeof SignerService, "function");
  console.log("Runtime", process.version, process.platform, process.arch);
  for (const path of ["/app", "/app/dist", "/app/node_modules", "/app/package.json"]) {
    const st = statSync(path);
    assert.equal(st.uid, 0, path + " must be root owned");
    assert.equal(st.mode & 0o022, 0, path + " must not be writable by group/others");
  }
  assert.equal(statSync(dir).uid, 1000);
  assert.equal(statSync(dir).gid, 1000);
  const absent = (path) => assert.throws(() => lstatSync(path), { code: "ENOENT" });
  for (const pkg of ["typescript", "vitest", "tsx", "@x402"]) absent("/app/node_modules/" + pkg);
  for (const pkg of ["npm", "corepack", "yarn"]) absent("/usr/local/lib/node_modules/" + pkg);
  assert.ok(!readdirSync("/").includes("opt") || !readdirSync("/opt").some((name) => name.startsWith("yarn")));
  const bins = new Set([...process.env.PATH.split(":"), "/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/sbin", "/busybox"]);
  for (const path of bins)
    for (const bin of ["sh", "bash", "busybox", "npm", "npx", "yarn", "yarnpkg", "corepack", "apt", "apt-get", "dpkg", "gcc", "make"])
      absent(path + "/" + bin);
  assert.throws(
    () => writeFileSync("/app/.smoke-root-write", "no"),
    (e) => ["EROFS", "EACCES"].includes(e.code),
  );
  // Database/audit paths and credentials only in a disposable volume. No env file, on-chain token or network access.
  const key = generatePrivateKey(),
    agent = randomToken(),
    admin = randomToken();
  writeFileSync(dir + "/smoke.key", key, { mode: 0o600, flag: "wx" });
  writeFileSync(fixture, JSON.stringify({ agent, payer: privateKeyToAccount(key).address }), { mode: 0o600, flag: "wx" });
  writeFileSync(
    config,
    JSON.stringify({
      listen: { host: "127.0.0.1", port: 4030 },
      dbPath: ledger,
      auditPath: audit,
      auditKeyEnv: "ASG_SMOKE_AUDIT_KEY",
      keyFile: dir + "/smoke.key",
      adminTokenSha256: sha256Hex(admin),
      agents: {
        smoke: {
          tokenSha256: sha256Hex(agent),
          policy: {
            assets: [
              { network: "eip155:84532", asset, symbol: "MOCK", decimals: 0, maxPerPayment: "1", dailyBudget: "10", totalBudget: "1" },
            ],
            allowedPayTo: [recipient],
          },
        },
      },
    }),
    { mode: 0o600, flag: "wx" },
  );
  console.log("PASS: actual image minimal, non-root, immutable app and writable fresh volume");
} else {
  assert.ok(phase === "first" || phase === "restart");
  const { agent, payer } = JSON.parse(readFileSync(fixture, "utf8"));
  const request = (nonce) => {
    const now = Math.floor(Date.now() / 1000);
    return {
      domain: { name: "Mock token", version: "1", chainId: 84532, verifyingContract: asset },
      primaryType: "TransferWithAuthorization",
      types: {
        TransferWithAuthorization: [
          "from:address",
          "to:address",
          "value:uint256",
          "validAfter:uint256",
          "validBefore:uint256",
          "nonce:bytes32",
        ].map((field) => {
          const [name, type] = field.split(":");
          return { name, type };
        }),
      },
      message: {
        from: payer,
        to: recipient,
        value: "1",
        validAfter: String(now - 1),
        validBefore: String(now + 60),
        nonce: "0x" + String(nonce).padStart(64, "0"),
      },
    };
  };
  const api = (path, opts = {}) => fetch("http://127.0.0.1:4030" + path, { ...opts, signal: AbortSignal.timeout(4000) });
  const sign = (data) =>
    api("/v1/sign-typed-data", {
      method: "POST",
      headers: { authorization: "Bearer " + agent, "content-type": "application/json" },
      body: JSON.stringify(data),
    });
  assert.equal((await api("/healthz")).status, 200);
  assert.equal((await api("/readyz")).status, 200);
  assert.equal((await api("/v1/address")).status, 401);
  if (phase === "first") {
    const data = request(1);
    const response = await sign(data);
    assert.equal(response.status, 200);
    const { signature } = await response.json();
    assert.equal((await recoverTypedDataAddress({ ...data, signature })).toLowerCase(), payer.toLowerCase());
    console.log("PASS: real CLI over loopback signs and recovers the synthetic test authorization");
  } else {
    for (const [nonce, code] of [
      [1, "NONCE_REUSED"],
      [2, "OVER_TOTAL_BUDGET"],
    ]) {
      const response = await sign(request(nonce));
      assert.ok(!response.ok);
      assert.equal((await response.json()).error.code, code);
    }
    console.log("PASS: restarted CLI refuses replay and preserves exhausted lifetime budget");
  }
  verifySchema(ledger);
  assert.ok(AuditLog.verifyRotated(audit, { key: process.env.ASG_SMOKE_AUDIT_KEY }).ok, "persisted keyed audit must verify");
  console.log("PASS: keyed audit verified inside runtime");
}
