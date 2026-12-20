import type { SpendStore } from "../store.js";

const FLAG = "signerPolicyGeneration";

/** A locally coordinated ledger generation. Rotation is an operator action while halted.
 * Not a remote revocation service, and not a fence for already released signatures.
 */
export class PolicyGeneration {
  private readonly value: string | undefined;

  constructor(
    private readonly store: SpendStore,
    generation: number | undefined,
    fingerprint: string,
  ) {
    if (generation === undefined) return;
    if (!store.durable || !Number.isSafeInteger(generation) || generation < 1)
      throw new Error("policyGeneration requires a durable store and positive safe integer");
    this.value = JSON.stringify({ generation, fingerprint });
  }

  register(): void {
    const previous = this.store.getFlag(FLAG);
    if (previous === this.value) return;
    if (this.value === undefined) throw new Error("store requires policy generation; downgrade refused");
    if (previous !== undefined) {
      const old = JSON.parse(previous) as { generation: number };
      const next = JSON.parse(this.value) as { generation: number };
      if (!Number.isSafeInteger(old.generation) || next.generation <= old.generation)
        throw new Error("policy generation cannot regress or change in place");
      if (this.store.getFlag("halted") === undefined) throw new Error("halt before policy generation rotation");
    }
    this.store.setFlag(FLAG, this.value);
  }

  current(): boolean {
    return this.store.getFlag(FLAG) === this.value;
  }
}
