import type { SpendGuard } from "../../src/index.js";

type Hook = (ctx: never) => Promise<unknown>;

/** Attach a guard to a synthetic client whose lifecycle the test can drive deterministically. */
export function captureGuardHooks(guard: SpendGuard) {
  const hooks: Record<string, Hook> = {};
  const client: Record<string, unknown> = { registerPolicy: () => client };
  for (const [name, key] of [
    ["onBeforePaymentCreation", "before"],
    ["onAfterPaymentCreation", "after"],
    ["onPaymentCreationFailure", "failure"],
    ["onPaymentResponse", "response"],
  ] as const)
    client[name] = (fn: Hook) => ((hooks[key] = fn), client);
  guard.attach(client as never);
  return hooks;
}
