import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { SqliteStore } from "../src/store-sqlite.js";
import { request, typed, signature } from "./specification/fixtures.js";
import { START } from "./specification/signer-model.js";
import { recoverySigner } from "./support/recovery-fixture.js";

it.each([
  ["sign_authorized", "signing"],
  ["provider-entered", "signing"],
  ["signed", "signed"],
] as const)("retains wallet exposure after abrupt process death at %s", async (boundary, state) => {
  const dir = mkdtempSync(join(tmpdir(), "asg-recovery-"));
  const path = join(dir, "wallet.db");
  const child = spawn(process.execPath, ["--import", "tsx", join(process.cwd(), "test/support/signer-crash-worker.ts"), path, boundary], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  let errors = "";
  child.stderr.on("data", (data: Buffer) => {
    errors += data.toString();
  });
  child.stdout.on("data", (data: Buffer) => {
    output += data.toString();
    if (output.includes(boundary + "\n")) child.kill("SIGKILL");
  });
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
  try {
    expect((await exit).signal, errors).toBe("SIGKILL");
    expect(output, errors).toContain(boundary + "\n");
    const store = new SqliteStore(path);
    try {
      let calls = 0;
      const signer = recoverySigner(store, () => {
        calls++;
        return Promise.resolve(signature);
      });
      expect(store.atomically((tx) => tx.since(0)).map((r) => r.state)).toEqual([state]);
      expect(signer.stats().wallet?.assets[0]).toMatchObject({ outstanding: state === "signing" ? "1" : "0", remaining24h: "0" });
      await expect(signer.signTypedData("b", typed(request(2, { amount: 1 }), START))).rejects.toMatchObject({
        code: "OVER_WALLET_BUDGET",
      });
      await expect(signer.signTypedData("a", typed(request(1, { amount: 1 }), START))).rejects.toMatchObject({ code: "NONCE_REUSED" });
      expect(calls).toBe(0);
    } finally {
      store.close();
    }
  } finally {
    clearTimeout(timer);
    child.kill("SIGKILL");
    await exit.catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});
