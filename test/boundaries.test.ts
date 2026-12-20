/**
 * Module boundaries (audit item PR-5, done as entry points instead of separate packages).
 *
 * Hypothesis: the process that holds the agent's code must not be able to reach the code that can create a signature, and
 * the other way round only through a short list of shared modules. Splitting the repository into three npm packages would
 * enforce that with folders; it would also change the Docker image, the lockfile and every import, and it cannot be checked
 * here against Docker. This test enforces the same rule on the import graph, so a careless import fails CI:
 *
 *  1. Everything reachable from the package root (`src/index.ts`) stays out of `src/signer/` and never imports
 *     `viem/accounts` (private-key code) or `node:sqlite` (that is the separate `/sqlite` entry).
 *  2. The signer may use only these shared modules from the library side: audit, money, policy, store, store-sqlite, types.
 *     In particular it may not import the guard.
 *  3. `src/signer/index.ts` is the only door of the signer entry and the CLI is not re-exported from it.
 *  4. The published `exports` map exposes the reviewed root, `./signer`, `./sqlite` and isolated `./cloud` entry points.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = resolve(process.cwd(), "src");

function importsOf(file: string): string[] {
  const code = readFileSync(file, "utf8");
  const found = new Set<string>();
  for (const m of code.matchAll(/(?:import|export)\s+(?:type\s+)?(?:[^"';]*?\sfrom\s+)?["']([^"']+)["']/g)) found.add(m[1] as string);
  for (const m of code.matchAll(/import\(\s*["']([^"']+)["']\s*\)/g)) found.add(m[1] as string);
  return [...found];
}
const toTs = (from: string, spec: string) => resolve(dirname(from), spec.replace(/\.js$/, ".ts"));

/** Every source file reachable from `entry` through relative imports, plus every bare specifier met on the way. */
function reach(entry: string) {
  const files = new Set<string>();
  const bare = new Set<string>();
  const walk = (f: string) => {
    if (files.has(f)) return;
    files.add(f);
    for (const s of importsOf(f)) {
      if (s.startsWith(".")) walk(toTs(f, s));
      else bare.add(s);
    }
  };
  walk(entry);
  return { files: [...files].map((f) => relative(SRC, f)), bare: [...bare] };
}
const listTs = (dir: string): string[] =>
  readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? listTs(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("what the agent side can reach", () => {
  const root = reach(join(SRC, "index.ts"));
  it("never reaches the signer service, server, CLI or key code", () => {
    expect(root.files.filter((f) => f.startsWith("signer"))).toEqual([]);
  });
  it("never imports private-key code or the SQLite module", () => {
    expect(root.bare.filter((s) => s.startsWith("viem/accounts") || s === "node:sqlite")).toEqual([]);
    expect(root.files).not.toContain("store-sqlite.ts");
  });
  it("the measurement itself sees the files it should (guard against a blind test)", () => {
    expect(root.files).toEqual(expect.arrayContaining(["guard.ts", "policy.ts", "audit.ts", "remote.ts"]));
    expect(reach(join(SRC, "signer", "index.ts")).files).toEqual(
      expect.arrayContaining(["signer/service.ts", "signer/server.ts", "policy.ts"]),
    );
  });
});

describe("what the signer side may use from the library side", () => {
  const ALLOWED = new Set(["audit.ts", "money.ts", "policy.ts", "store.ts", "store-sqlite.ts", "types.ts", "outcome.ts"]);
  const signerFiles = listTs(join(SRC, "signer"));
  it("only the shared modules, never the guard or the root entry", () => {
    for (const f of signerFiles) {
      for (const s of importsOf(f).filter((x) => x.startsWith(".."))) {
        const target = relative(SRC, toTs(f, s));
        expect(ALLOWED.has(target), `${relative(SRC, f)} imports ${target}`).toBe(true);
      }
    }
  });
  it("the signer entry does not export the command line program", () => {
    expect(importsOf(join(SRC, "signer", "index.ts")).some((s) => /cli|init/.test(s))).toBe(false);
  });
});

describe("the published entries", () => {
  it("exposes the reviewed root, /signer, /sqlite and /cloud entries, each pointing at a file this build produces", () => {
    const pkg = JSON.parse(readFileSync(resolve(process.cwd(), "package.json"), "utf8")) as { exports: Record<string, { import: string }> };
    expect(Object.keys(pkg.exports).sort()).toEqual([".", "./cloud", "./signer", "./sqlite"]);
    for (const e of Object.values(pkg.exports)) {
      const src = e.import.replace("./dist/", "src/").replace(/\.js$/, ".ts");
      expect(statSync(resolve(process.cwd(), src)).isFile(), src).toBe(true);
    }
  });
});
