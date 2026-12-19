/**
 * The repository is public, so what is tracked in git matters. Hypothesis: nothing generated or secret is ever tracked,
 * whatever a tool or a tired human does with `git add -A`. (Skipped where there is no git checkout, e.g. the packed tarball.)
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

function tracked(): string[] | undefined {
  try {
    return execFileSync("git", ["ls-files"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
      .split("\n")
      .filter(Boolean);
  } catch {
    return undefined;
  }
}
const files = tracked();
const d = files ? describe : describe.skip;

d("tracked files", () => {
  it("contain no generated output (coverage, reports, mutation scratch, build, dependencies)", () => {
    const bad = files!
      .filter((f) => !f.endsWith(".example"))
      .filter((f) => /^(coverage|reports|dist|node_modules|tools\/node_modules|\.stryker-tmp)\//.test(f));
    expect(bad).toEqual([]);
  });
  it("contain no env or key files, no signer data, no database or audit files", () => {
    const bad = files!.filter(
      (f) =>
        /(^|\/)\.(signer|agent|admin)?\.?env(\..*)?$/.test(f) ||
        /^signer-data\//.test(f) ||
        (/\.(db|sqlite|jsonl|pem|key)$/.test(f) && !f.startsWith("test/fixtures/tls/")),
    );
    expect(bad).toEqual([]);
  });
  it("the only private keys are the throw-away test fixtures", () => {
    const withKey = files!.filter((f) => {
      try {
        return /-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(readFileSync(f, "utf8"));
      } catch {
        return false;
      }
    });
    expect(withKey.filter((f) => !f.startsWith("test/fixtures/tls/"))).toEqual([]);
  });
  it(".gitignore and .dockerignore keep the secrets and the scratch out", () => {
    for (const f of [".gitignore", ".dockerignore"]) {
      const t = readFileSync(f, "utf8").split("\n");
      for (const must of [".env", ".signer.env", "signer-data", "coverage"]) expect(t, `${f} lacks ${must}`).toContain(must);
    }
  });
});

describe("package.json", () => {
  const pkg = JSON.parse(readFileSync("package.json", "utf8")) as Record<string, unknown>;
  it("has no install-time scripts that run code on the machine of whoever installs it", () => {
    const s = (pkg.scripts ?? {}) as Record<string, string>;
    for (const k of ["preinstall", "install", "postinstall"]) expect(s[k], k).toBeUndefined();
  });
});
