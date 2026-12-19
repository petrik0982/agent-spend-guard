/**
 * T6 of the independent audit: the budget must hold when several PROCESSES share one SQLite file.
 *
 * Why a process test: node:sqlite is synchronous, so inside one process nothing can interleave and a missing
 * transaction guarantee would never show. The README promises that several processes sharing a database cannot
 * overspend together; only separate processes can break that promise. The mutant that motivated this test changed
 * BEGIN IMMEDIATE to BEGIN (a deferred transaction that reads first and takes the write lock later).
 *
 * Experiment: 8 workers start at the same millisecond and each asks for 30 signatures of 1 USDC against a daily
 * budget of 5 USDC. Hypothesis: exactly 5 are granted in total, the rest are refused, and no worker sees a database error.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

const dirs: string[] = [];
afterEach(() => {
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
});

interface Report {
  granted: number;
  refused: number;
  errors: number;
  errorSamples: string[];
}

function worker(db: string, attempts: number, startAt: number, key: string, extra: Record<string, string> = {}): Promise<Report> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ["--import", "tsx", join(process.cwd(), "test/support/spend-worker.ts"), db, String(attempts), String(startAt)],
      { env: { ...process.env, WORKER_KEY: key, ...extra, NODE_NO_WARNINGS: "1" }, stdio: ["ignore", "pipe", "pipe"] },
    );
    let out = "",
      err = "";
    child.stdout.on("data", (b) => (out += b));
    child.stderr.on("data", (b) => (err += b));
    child.on("close", (code) => {
      if (code !== 0) return reject(new Error(`worker exited ${code}: ${err}`));
      resolve(JSON.parse(out.trim().split("\n").pop() as string) as Report);
    });
  });
}

describe("T6: several processes share one budget", () => {
  it.each([false, true])(
    "8 processes racing for a 5-signature budget get exactly 5 (wallet lifetime with older history: %s)",
    async (wallet) => {
      const d = mkdtempSync(join(tmpdir(), "mp-"));
      dirs.push(d);
      const db = join(d, "shared.db");
      const key = generatePrivateKey();
      // Create the schema once before the race, so the race is about spending and not about CREATE TABLE.
      const { SqliteStore } = await import("../src/store-sqlite.js");
      const store = new SqliteStore(db);
      if (wallet) {
        const payer = privateKeyToAccount(key).address.toLowerCase();
        const createdAt = Date.now() - 2 * 86_400_000;
        store.atomically((tx) => {
          for (let i = 0; i < 1000; i++) {
            const nonce = "0x" + i.toString(16).padStart(64, "0");
            tx.insert({
              id: nonce,
              nonce,
              payer,
              createdAt,
              expiresAt: createdAt + 60_000,
              state: "signed",
              network: BASE_SEPOLIA,
              asset: USDC_BASE_SEPOLIA.toLowerCase(),
              amount: "1000000",
              payTo: PAY_TO.toLowerCase(),
              scheme: "exact",
              host: "old",
              url: "agent:old",
            });
          }
        });
      }
      store.close();
      const startAt = Date.now() + 2500; // generous: each worker needs about a second to load its modules
      const reports = await Promise.all(
        Array.from({ length: 8 }, (_, i) =>
          worker(db, 30, startAt, key, wallet ? { WORKER_AGENT: "agent-" + i, WORKER_WALLET_LIFETIME: "1005000000" } : {}),
        ),
      );
      const sum = (k: "granted" | "refused" | "errors") => reports.reduce((s, r) => s + r[k], 0);
      expect(reports.flatMap((r) => r.errorSamples)).toEqual([]);
      expect(sum("errors")).toBe(0);
      expect(sum("granted")).toBe(5);
      expect(sum("refused")).toBe(8 * 30 - 5);
    },
    60_000,
  );
});

/**
 * Found by the CI matrix (Node 22.13 runner): opening one SQLite file from many processes at the same instant used to
 * fail with "database is locked", because the busy timeout was set after the journal-mode switch that needs the lock.
 * Hypothesis: 24 processes that open the same new file together all succeed.
 */
describe("opening the same database from many processes at once", () => {
  it("24 simultaneous opens, none fails", async () => {
    const d = mkdtempSync(join(tmpdir(), "mp-open-"));
    dirs.push(d);
    const db = join(d, "shared.db");
    const startAt = Date.now() + 3500;
    const runs = Array.from(
      { length: 24 },
      () =>
        new Promise<string>((resolve) => {
          const child = spawn(
            process.execPath,
            ["--import", "tsx", join(process.cwd(), "test/support/open-worker.ts"), db, String(startAt)],
            { env: { ...process.env, NODE_NO_WARNINGS: "1" }, stdio: ["ignore", "pipe", "pipe"] },
          );
          let out = "";
          child.stdout.on("data", (b) => (out += b));
          child.on("close", () => resolve(out.trim()));
        }),
    );
    expect(await Promise.all(runs)).toEqual(Array(24).fill("ok"));
  }, 60_000);
});
