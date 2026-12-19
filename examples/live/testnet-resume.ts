import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { createPublicClient, http } from "viem";
import { baseSepolia } from "viem/chains";
import { finishScenario } from "./testnet-checkpoint.js";

const dir = process.env.ASG_TESTNET_STATE_DIR;
const rpc = process.env.RPC_URL;
const timeout = Number(process.env.ASG_FINALITY_TIMEOUT_MS ?? 1_800_000);
assert.ok(dir && rpc && new URL(rpc).protocol === "https:", "require existing private state directory and HTTPS RPC");
assert.ok(Number.isSafeInteger(timeout) && timeout >= 60_000 && timeout <= 3_600_000, "finality timeout out of bounds");
assert.ok(!existsSync(join(dir, "qualification.json")), "report already exists; do not rerun");
const candidate = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
assert.equal(execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], { encoding: "utf8" }).trim(), "");
try {
  const report = await finishScenario(dir, candidate, createPublicClient({ chain: baseSepolia, transport: http(rpc) }), timeout);
  console.log(JSON.stringify(report, null, 2));
  console.log("PASS: read-only finality continuation (no provider calls or new payments)");
} catch {
  console.error("INCONCLUSIVE: preserve the original directory and inspect the checkpoint, audit and chain; never retry payments.");
  process.exitCode = 1;
}
