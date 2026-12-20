import { DAY_MS } from "../policy.js";
import type { StoreTx } from "../store.js";
import type { PaymentInput } from "../types.js";

/** Upper bound on possible debits in a rolling settlement window, not chain evidence.
 * Signed authorizations may settle as late as their validity allows. Unknown outcomes
 * and old rows without a recorded validity cannot be optimistically released.
 * This opt-in reference path deliberately reads retained source rows, not the admission projection.
 */
export function settlementWindowExposure(tx: StoreTx, input: PaymentInput, now: number): bigint {
  const cutoff = now - DAY_MS;
  return tx.since(0).reduce((sum, row) => {
    if (row.network !== input.network || row.asset.toLowerCase() !== input.asset.toLowerCase()) return sum;
    if (row.state === "failed" || row.state === "expired") return sum;
    if ((row.state === "signed" || row.state === "settled") && Number.isSafeInteger(row.validUntil) && row.validUntil! <= cutoff)
      return sum;
    return sum + BigInt(row.amount);
  }, 0n);
}
