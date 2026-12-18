import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 20_000,
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      /*
       * cli.ts and init.ts run as separate processes in their tests (test/hardening.test.ts spawns them), which the
       * coverage tool cannot instrument. They are thin shells: the rules they enforce live in config.ts and
       * service.ts, which are measured. Excluding them is a statement about the tool, not about importance.
       */
      exclude: ["src/signer/cli.ts", "src/signer/init.ts"],
      reporter: ["text-summary", "text", "json-summary", "html"],
      /*
       * Thresholds are a floor, set a little under what is measured today (docs/COVERAGE.md has the baseline), so
       * that coverage can only go up. They say nothing about test quality: that is what mutation testing is for
       * (stryker.config.json, docs/MUTATION-LEDGER.md).
       */
      thresholds: {
        lines: 95,
        branches: 85,
        functions: 95,
        statements: 92,
      },
    },
  },
});
