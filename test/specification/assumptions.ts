// Small, intentionally abstract environment model, not a copy of SignerService.
// Physical time, wall time, external exposure, and blockchain settlement are distinct facts.
// Unit amounts, one authorization per agent per 3 ticks, valid for 2 physical ticks.
// Exhaustive bounded search has no dependencies on production implementation.

type Agent = "a" | "b";
type Operation = "admit-a" | "admit-b" | "success" | "ambiguous-error" | "settle" | "tick" | "clock-jump" | "halt" | "resume";
type Entry = {
  agent: Agent;
  admitted: number;
  wall: number;
  epoch: number;
  state: "pending" | "charged" | "failed";
  exposed: boolean;
  deliveredEpoch: number | null;
  settled: number | null;
};
type World = { physical: number; wall: number; epoch: number; halted: boolean; entries: Entry[] };
type Policy = {
  walletWide?: boolean;
  physicalClock?: boolean;
  settlementAware?: boolean;
  haltEpoch?: boolean;
  ambiguousCharged?: boolean;
  denyAll?: boolean;
};

const WINDOW = 3;
const initial = (): World => ({ physical: 0, wall: 0, epoch: 0, halted: false, entries: [] });
const recent = (time: number, now: number) => now - time < WINDOW;
const liveExposure = (e: Entry, w: World) => (e.exposed || e.state === "pending") && e.settled === null && w.physical - e.admitted <= 2;

function transition(w: World, op: Operation, policy: Policy): World | undefined {
  const next = structuredClone(w);
  if (op === "tick") {
    next.physical++;
    next.wall++;
    return next;
  }
  if (op === "clock-jump") {
    next.wall += WINDOW;
    return next;
  }
  if (op === "halt" && !w.halted) {
    next.halted = true;
    next.epoch++;
    return next;
  }
  if (op === "resume" && w.halted) {
    next.halted = false;
    return next;
  }
  if (op === "admit-a" || op === "admit-b") {
    if (w.halted || policy.denyAll) return undefined;
    const agent = op === "admit-a" ? "a" : "b";
    const scope = w.entries.filter((e) => policy.walletWide || e.agent === agent);
    const liability = scope.filter((e) =>
      policy.settlementAware
        ? liveExposure(e, w) || (e.settled !== null && recent(e.settled, w.physical))
        : e.state !== "failed" && recent(policy.physicalClock ? e.admitted : e.wall, policy.physicalClock ? w.physical : w.wall),
    );
    if (liability.length >= 1) return undefined;
    next.entries.push({
      agent,
      admitted: w.physical,
      wall: w.wall,
      epoch: w.epoch,
      state: "pending",
      exposed: false,
      deliveredEpoch: null,
      settled: null,
    });
    return next;
  }
  if (op === "success" || op === "ambiguous-error") {
    const entry = next.entries.find((e) => e.state === "pending");
    if (!entry) return undefined;
    // Even after an error, an external provider may have produced and leaked a usable signature.
    entry.exposed = true;
    entry.state = op === "success" || policy.ambiguousCharged ? "charged" : "failed";
    entry.deliveredEpoch = op === "success" && !w.halted && (!policy.haltEpoch || entry.epoch === w.epoch) ? w.epoch : null;
    return next;
  }
  if (op === "settle") {
    const entry = next.entries.find((e) => e.exposed && e.settled === null && w.physical - e.admitted <= 2);
    if (!entry) return undefined;
    entry.settled = w.physical;
    return next;
  }
  return undefined;
}

type Challenge = {
  name: string;
  alphabet: Operation[];
  bound: number;
  violation: (w: World) => boolean;
  stronger: Policy;
  explanation: string;
};

export const challenges: Challenge[] = [
  {
    name: "settlement-window-is-not-admission-window",
    alphabet: ["admit-a", "success", "settle", "tick"],
    bound: 10,
    violation: (w) => w.entries.filter((e) => e.settled !== null && recent(e.settled, w.physical)).length > 1,
    stronger: { settlementAware: true },
    explanation: "Delayed on-chain settlement can bunch independently admitted authorizations into one settlement window.",
  },
  {
    name: "agent-cap-is-not-wallet-cap",
    alphabet: ["admit-a", "admit-b"],
    bound: 4,
    violation: (w) => w.entries.filter((e) => e.state !== "failed" && recent(e.admitted, w.physical)).length > 1,
    stronger: { walletWide: true },
    explanation: "Two individually compliant agents can exceed an operator's hypothesized aggregate wallet cap.",
  },
  {
    name: "wall-clock-is-not-elapsed-time",
    alphabet: ["admit-a", "clock-jump", "success", "tick"],
    bound: 6,
    violation: (w) => w.entries.filter((e) => e.state !== "failed" && recent(e.admitted, w.physical)).length > 1,
    stronger: { physicalClock: true },
    explanation: "A forward clock step can reset an admission window without enough physical time passing.",
  },
  {
    name: "halt-latch-is-not-revocation-epoch",
    alphabet: ["admit-a", "halt", "resume", "success"],
    bound: 6,
    violation: (w) => w.entries.some((e) => e.deliveredEpoch !== null && e.epoch < e.deliveredEpoch),
    stronger: { haltEpoch: true },
    explanation: "A request admitted before a halt can complete after a resume unless stale in-flight responses are fenced.",
  },
  {
    name: "provider-error-is-not-proof-of-no-signature",
    alphabet: ["admit-a", "ambiguous-error", "success"],
    bound: 5,
    violation: (w) => w.entries.filter((e) => liveExposure(e, w)).length > 1,
    stronger: { ambiguousCharged: true },
    explanation: "An external adapter can have an ambiguous outcome: an error cannot itself prove that no authorization escaped.",
  },
];

export type SearchResult = { witness: Operation[] | null; states: number; bound: number };

// Breadth-first and canonical-state deduplication: shortest witness in the chosen alphabet.
// A null witness is only a result for this finite model, not a proof of production correctness.
export function search(challenge: Challenge, policy: Policy = {}): SearchResult {
  const first = initial();
  const queue = [{ world: first, trace: [] as Operation[] }];
  const visited = new Set([JSON.stringify(first)]);
  for (let i = 0; i < queue.length; i++) {
    const { world, trace } = queue[i]!;
    if (challenge.violation(world)) return { witness: trace, states: visited.size, bound: challenge.bound };
    if (trace.length === challenge.bound) continue;
    for (const op of challenge.alphabet) {
      const next = transition(world, op, policy);
      if (!next) continue;
      const key = JSON.stringify(next);
      if (visited.has(key)) continue;
      visited.add(key);
      queue.push({ world: next, trace: [...trace, op] });
    }
  }
  return { witness: null, states: visited.size, bound: challenge.bound };
}

// Liveness is independent of an absence of unsafe admissions: trivial deny-all would satisfy all five safety claims.
export const acceptsOrdinaryRequest = (policy: Policy) => transition(initial(), "admit-a", policy) !== undefined;
