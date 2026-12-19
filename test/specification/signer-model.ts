// Independent product contract in a deliberately small, exact integer domain.
// NO imports from src/: a broken evaluator, store, parser or currency helper cannot change our oracle.
export type Agent = "a" | "b" | "unknown";
export type Asset = 0 | 1 | 2;
export type Request = {
  kind: "pay";
  agent: Agent;
  asset: Asset;
  amount: number;
  nonce: number;
  recipient: boolean;
  payer: boolean;
  network: boolean;
  earliest: number;
  latest: number;
  providerFails: boolean;
};
export type Action = Request | { kind: "advance"; ms: number } | { kind: "halt" } | { kind: "resume" } | { kind: "restart" };

export const DAY = 86_400_000;
export const START = 1_800_000_000_000;
export const RULES = [
  { decimals: 6, payment: 4, daily: 8, lifetime: 13, approval: 3 },
  { decimals: 8, payment: 400, daily: 700, lifetime: 1400, approval: 350 },
] as const;
type Entry = { request: Request; admittedAt: number; charged: boolean };
export type Prediction = { keyCalled: boolean; delivered: boolean };

export class ProductModel {
  now = START;
  stopped = false;
  private entries: Entry[] = [];
  constructor(private readonly duplicateMs = 5000) {}

  control(action: Exclude<Action, Request>) {
    if (action.kind === "advance") this.now += action.ms;
    else if (action.kind === "halt") this.stopped = true;
    else if (action.kind === "resume") this.stopped = false;
    // A service restart over the same persistent ledger must not erase liabilities or stop flags.
  }

  private active(agent: Agent, window: number) {
    return this.entries.filter((e) => e.charged && e.request.agent === agent && this.now - e.admittedAt < window);
  }

  used(agent: Agent, asset: Asset): number {
    return this.active(agent, DAY)
      .filter((e) => e.request.asset === asset)
      .reduce((sum, e) => sum + e.request.amount, 0);
  }

  // In this test domain both assets are explicitly assumed to be USD-pegged.
  // Charge each authorization conservatively, independently of production bigint helpers.
  private micro(asset: Asset, amount: number) {
    return asset === 0 ? amount : Math.ceil(amount / 100);
  }

  pay(r: Request): Prediction {
    const deny = { keyCalled: false, delivered: false };
    const limit = r.asset === 2 ? undefined : RULES[r.asset];
    if (
      this.stopped ||
      r.agent === "unknown" ||
      !limit ||
      !r.payer ||
      !r.recipient ||
      !r.network ||
      r.amount <= 0 ||
      r.amount > limit.payment ||
      r.amount > limit.approval ||
      r.latest < 10 ||
      r.latest > 120 ||
      r.earliest > 60 ||
      r.earliest >= r.latest ||
      this.entries.some((e) => e.request.nonce === r.nonce)
    )
      return deny;

    const recent = this.active(r.agent, DAY);
    const usd = recent.reduce((sum, e) => sum + this.micro(e.request.asset, e.request.amount), 0);
    const lifetime = this.entries
      .filter((e) => e.charged && e.request.agent === r.agent && e.request.asset === r.asset)
      .reduce((sum, e) => sum + e.request.amount, 0);
    if (
      this.used(r.agent, r.asset) + r.amount > limit.daily ||
      usd + this.micro(r.asset, r.amount) > 9 ||
      (r.agent === "a" && lifetime + r.amount > limit.lifetime) ||
      this.active(r.agent, 60_000).length >= 3 ||
      this.active(r.agent, this.duplicateMs).some((e) => e.request.asset === r.asset && e.request.amount === r.amount)
    )
      return deny;

    // The synthetic provider returns either a signature or a *definite* pre-sign failure.
    // An ambiguous external-provider outcome is a different requirement (see falsification tests).
    this.entries.push({ request: r, admittedAt: this.now, charged: !r.providerFails });
    return { keyCalled: true, delivered: !r.providerFails };
  }
}
