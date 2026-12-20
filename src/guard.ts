import { DefinitelyNotSignedError } from "./outcome.js";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { AsyncLocalStorage } from "node:async_hooks";
import type { x402Client } from "@x402/core/client";
import type { ChainVerifier } from "./chain.js";
import { AuditLog, type AuditOptions } from "./audit.js";
import { formatAtomic } from "./money.js";
import { forDisplay } from "./sanitize.js";
import {
  DAY_MS,
  decisionHistoryStart,
  evaluate,
  evaluateStateless,
  evaluateDestination,
  findAssetRule,
  normalizeHost,
  parseHttpUrl,
  recordCounts,
  resolvePolicy,
  type ResolvedPolicy,
} from "./policy.js";
import { currentDailyRecords, decisionRecords, MemoryStore, type SpendStore } from "./store.js";
import type { ApprovalRequest, Decision, GuardPolicy, PaymentInput, SpendRecord } from "./types.js";

/** Extra seconds an unconfirmed authorization keeps counting after its stated validity (clock skew, slow facilitators). */
const EXPIRY_GRACE_MS = 60_000;

export interface GuardOptions {
  policy: GuardPolicy;
  store?: SpendStore;
  /** Where to write the tamper-evident audit log (JSON lines). Omit for memory only. */
  auditPath?: string;
  onAuditEvent?: AuditOptions["onEvent"];
  /**
   * The guard refuses to start with an empty `policy.allowedHosts` or `policy.allowedPayTo`: a guard that will pay any
   * server or any recipient only limits amounts. Say so explicitly if that is what you want. The choice is written to
   * the audit log. (`approveNewPayees` together with `allowAnyPayee` is the "learn who we pay" mode: every new
   * recipient needs a human.)
   */
  allowAnyHost?: boolean;
  allowAnyPayee?: boolean;
  /** Secret (at least 32 bytes) that turns the audit chain into an HMAC chain; see AuditOptions.key. */
  auditKey?: AuditOptions["key"];
  /** Rotate the audit file at this size (bytes, at least 4096); see AuditOptions.maxBytes. */
  auditMaxBytes?: number;
  /**
   * Called when the audit log cannot be written after money has already been committed (a signature exists). The guard
   * keeps the payment's result, halts all further payments and calls this once per failure. Default: console.error.
   */
  onAuditFailure?: (error: Error) => void;
  /** Called when a payment needs a human. Return true to allow. With no approver, such payments are denied. */
  approver?: (req: ApprovalRequest) => Promise<boolean> | boolean;
  approvalTimeoutMs?: number;
  /** If this file exists, every payment is denied. `touch` it from anywhere to stop an agent. */
  killSwitchFile?: string;
  /**
   * Optional. Lets `reconcile()` ask the chain whether a signature was spent. Without it nothing is ever given back early.
   */
  chainVerifier?: ChainVerifier;
  /** Seconds after `validBefore` before an "unused" answer is believed (lagging nodes, reorgs). Default 300. */
  reconcileGraceSeconds?: number;
  now?: () => number;
}

interface FetchContext {
  requestUrl: string;
  /** URL of the response that carried the 402, after redirects. */
  finalUrl?: string;
  evaluatedOrigins?: Set<string>;
}

export class SpendGuard {
  readonly audit: AuditLog;
  readonly policy: ResolvedPolicy;
  private store: SpendStore;
  private now: () => number;
  private als = new AsyncLocalStorage<FetchContext>();
  private attempts = new AsyncLocalStorage<{
    id?: string;
    epoch?: string;
    key?: string;
    requirements?: string;
    payloadHash?: string;
    auditFailure?: boolean;
  }>();
  private attached = new WeakSet<x402Client>();
  /** Reservations whose outcome has not arrived yet, per payment key. `expiresAt` is when the record stops counting. */
  private pending = new Map<string, Array<{ id: string; expiresAt: number; nonce?: string }>>();
  /** Authorization nonce -> record id, set once a signature exists. Responses are matched by it, not by arrival order. */
  private byNonce = new Map<string, string>();
  private signedIds = new Set<string>();

  constructor(private opts: GuardOptions) {
    this.opts = { ...opts };
    for (const key of ["allowAnyHost", "allowAnyPayee"] as const) {
      if (opts[key] !== undefined && typeof opts[key] !== "boolean") throw new Error(`${key} must be true or false`);
    }
    this.policy = resolvePolicy(opts.policy);
    if (!this.policy.allowedHosts?.length && !opts.allowAnyHost) {
      throw new Error(
        'policy.allowedHosts must list at least one host (patterns like "api.example.com" or "*.example.com"), or pass allowAnyHost: true to let the agent pay any server, limited by amounts only',
      );
    }
    if (!this.policy.allowedPayTo?.length && !opts.allowAnyPayee) {
      throw new Error(
        "policy.allowedPayTo must list at least one recipient address, or pass allowAnyPayee: true to let the agent pay any recipient, limited by amounts only (combine with approveNewPayees to have a human confirm each new one)",
      );
    }
    this.store = opts.store ?? new MemoryStore();
    this.now = opts.now ?? Date.now;
    const ao: AuditOptions = { now: this.now };
    if (opts.auditPath) ao.path = opts.auditPath;
    if (opts.onAuditEvent) ao.onEvent = opts.onAuditEvent;
    if (opts.auditKey !== undefined) ao.key = opts.auditKey;
    if (opts.auditMaxBytes !== undefined) ao.maxBytes = opts.auditMaxBytes;
    this.audit = new AuditLog(ao);
    this.audit.append("guard_started", {
      assets: this.policy.assets.map((a) => `${a.symbol}@${a.network}`),
      anyHost: !this.policy.allowedHosts?.length,
      anyPayee: !this.policy.allowedPayTo?.length,
    });
    if (!this.policy.allowedHosts?.length || !this.policy.allowedPayTo?.length) {
      console.warn(
        `warning: spend guard without ${[!this.policy.allowedHosts?.length && "a host allow-list", !this.policy.allowedPayTo?.length && "a recipient allow-list"].filter(Boolean).join(" and ")}: only amounts and rates limit this agent.`,
      );
    }
  }

  // ---------------------------------------------------------------- integration

  /** Register the guard on an official x402 client. Call once per client. */
  attach(client: x402Client): this {
    if (this.attached.has(client)) throw new Error("guard is already attached to this client");
    this.attached.add(client);
    // The published SDK copies hook contexts and can abort before its failure hooks. Keep an identity
    // around the entire public call, including concurrent calls with the very same requirements object.
    if (typeof client.createPaymentPayload === "function") {
      const create = client.createPaymentPayload.bind(client);
      client.createPaymentPayload = (required) =>
        this.attempts.run({}, async () => {
          try {
            const payload = await create(required);
            const attempt = this.attempts.getStore();
            if (!attempt?.id || !this.signedIds.has(attempt.id) || attempt.payloadHash !== this.payloadHash(payload))
              throw new Error("payment has no matching recorded signature");
            if (this.epoch() !== attempt.epoch || (!attempt.auditFailure && this.haltedReason() !== undefined))
              throw new Error("Payment blocked by spend guard [HALTED]: stale signing attempt");
            return payload;
          } catch (error) {
            const attempt = this.attempts.getStore();
            if (attempt?.id) {
              this.store.atomically((tx) => {
                if (tx.get(attempt.id!)?.state === "signing") tx.update(attempt.id!, { state: "ambiguous" });
              });
              this.forget(attempt.id);
            }
            throw error;
          }
        });
    }
    client.registerPolicy((_v, reqs) => {
      const kept = reqs.filter(
        (r) =>
          evaluateStateless(this.policy, {
            url: "",
            network: r.network,
            asset: r.asset,
            amount: r.amount,
            payTo: r.payTo,
            scheme: r.scheme,
            maxTimeoutSeconds: r.maxTimeoutSeconds,
          }).action === "allow",
      );
      if (kept.length !== reqs.length) this.audit.append("options_filtered", { offered: reqs.length, kept: kept.length });
      return kept;
    });
    // The hook types want a Promise. `async` (instead of Promise.resolve) also turns a synchronous throw inside the guard
    // into a rejection, which is how the SDK expects a failing hook to behave.
    /* eslint-disable @typescript-eslint/require-await */
    client.onBeforePaymentCreation(async (ctx) => this.beforePayment(ctx.paymentRequired.resource.url, ctx.selectedRequirements));
    client.onAfterPaymentCreation(async (ctx) => {
      const attempt = this.attempts.getStore();
      if (attempt && attempt.requirements !== this.payloadHash([ctx.paymentRequired.resource.url, ctx.selectedRequirements]))
        throw new Error("payment requirements changed after reservation");
      this.afterSigned(ctx.paymentRequired.resource.url, ctx.selectedRequirements, ctx.paymentPayload);
      if (attempt) attempt.payloadHash = this.payloadHash(ctx.paymentPayload);
    });
    client.onPaymentCreationFailure(async (ctx) => {
      this.release(ctx.paymentRequired.resource.url, ctx.selectedRequirements, ctx.error);
    });
    client.onPaymentResponse(async (ctx) => {
      const url = ctx.paymentPayload.resource?.url ?? ctx.paymentRequired?.resource.url ?? "";
      this.afterResponse(url, ctx.requirements, ctx.settleResponse, ctx.error, ctx.paymentPayload);
    });
    /* eslint-enable @typescript-eslint/require-await */
    return this;
  }

  /**
   * Build a fetch that pays for 402s under this guard's rules.
   *   const payFetch = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
   * It records which host actually asked for money (after redirects), so a hostile server cannot
   * claim to be someone else inside its 402 body.
   */
  fetch(base: typeof globalThis.fetch, wrapWithPayment: (f: typeof globalThis.fetch) => typeof globalThis.fetch): typeof globalThis.fetch {
    const inner: typeof globalThis.fetch = async (input, init) => {
      const ctx = this.als.getStore();
      // Look at the headers only: building a Request from another Request would consume its body.
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      // The paid retry carries a spendable authorization in a custom header. fetch strips Authorization and
      // cookies on a cross-origin redirect but forwards custom headers, so redirects of this one request are
      // followed here by hand and only within the origins the guard already evaluated (audit item P11).
      const res = hasPaymentHeader(headers) ? await this.followPaidRedirects(base, new Request(input, init), ctx) : await base(input, init);
      if (ctx && res.url) ctx.finalUrl = res.url;
      return res;
    };
    const paid = wrapWithPayment(inner);
    return (input, init) => {
      const requestUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      return this.als.run({ requestUrl }, () => paid(input, init));
    };
  }

  /**
   * Send a request that carries a payment header and follow its redirects only to origins the guard has already
   * judged: the origin that was asked, and the origin the 402 came from. A redirect anywhere else is not followed;
   * the 3xx response is returned as it is, the header never leaves for the other host, and the event is logged.
   * At most 5 hops. The signature is already spent as far as the budget is concerned either way.
   */
  private async followPaidRedirects(base: typeof globalThis.fetch, first: Request, ctx: FetchContext | undefined): Promise<Response> {
    const trusted =
      ctx?.evaluatedOrigins ??
      new Set(
        [ctx?.requestUrl, ctx?.finalUrl]
          .filter((url): url is string => Boolean(url))
          .filter((url) => evaluateDestination(this.policy, url, url).action === "allow")
          .map((url) => new URL(url).origin),
      );
    if (!trusted.has(new URL(first.url).origin)) throw new Error("paid request origin was not evaluated by the guard");
    let current = first;
    for (let hop = 0; ; hop++) {
      const spare = current.clone(); // the body of a 307/308 has to be sent again
      const res = await base(new Request(current, { redirect: "manual" }));
      const location = res.headers.get("location");
      if (![301, 302, 303, 307, 308].includes(res.status) || !location) return res;
      const next = new URL(location, current.url);
      if (!trusted.has(next.origin) || hop >= 5) {
        this.audit.append("redirect_blocked", {
          from: new URL(current.url).host,
          to: next.host,
          status: res.status,
          reason: hop >= 5 ? "too many redirects" : "origin not evaluated by the guard",
        });
        return res;
      }
      const toGet = res.status === 303 || ((res.status === 301 || res.status === 302) && current.method === "POST");
      current = toGet ? new Request(next, { method: "GET", headers: withoutBodyHeaders(spare.headers) }) : new Request(next, spare);
    }
  }

  // ------------------------------------------------------------------ controls

  halt(reason = "manual"): void {
    this.store.atomically(() => {
      this.store.setFlag("haltEpoch", (BigInt(this.epoch()) + 1n).toString());
      this.store.setFlag("halted", reason);
    });
    this.audit.append("halted", { reason });
  }
  resume(): void {
    // Do not reopen spending if the operator cannot record the resume.
    const epoch = this.epoch();
    this.audit.append("resumed");
    this.store.atomically(() => {
      if (this.epoch() === epoch) this.store.setFlag("halted", undefined);
    });
  }
  private epoch(): string {
    return this.store.getFlag("haltEpoch") ?? "0";
  }
  haltedReason(): string | undefined {
    const f = this.store.getFlag("halted");
    if (f !== undefined) return f;
    if (this.opts.killSwitchFile && existsSync(this.opts.killSwitchFile)) return `kill switch file ${this.opts.killSwitchFile} exists`;
    return undefined;
  }

  /** Current budget picture, for dashboards and tests. */
  stats() {
    const now = this.now();
    const recs = currentDailyRecords(this.store, now);
    return {
      halted: this.haltedReason(),
      assets: this.policy.assets.map((a) => {
        const mine = recs.filter((r) => r.network === a.network && r.asset.toLowerCase() === a.asset && recordCounts(r, now));
        const used = mine.reduce((s, r) => s + BigInt(r.amount), 0n);
        return {
          symbol: a.symbol,
          network: a.network,
          used24h: formatAtomic(used, a.decimals),
          dailyBudget: formatAtomic(a.dailyBudget, a.decimals),
          remaining24h: formatAtomic(BigInt(a.dailyBudget) > used ? BigInt(a.dailyBudget) - used : 0n, a.decimals),
        };
      }),
    };
  }

  // --------------------------------------------------------------------- hooks

  private payloadHash(value: unknown) {
    return createHash("sha256").update(JSON.stringify(value)).digest("hex");
  }

  private key(url: string, r: { network: string; asset: string; amount: string; payTo: string }) {
    return `${url}|${r.network}|${r.asset.toLowerCase()}|${r.amount}|${r.payTo.toLowerCase()}`;
  }

  private inputFrom(
    url: string,
    r: { network: string; asset: string; amount: string; payTo: string; scheme: string; maxTimeoutSeconds: number },
  ): PaymentInput {
    const ctx = this.als.getStore();
    const input: PaymentInput = {
      url,
      network: r.network,
      asset: r.asset,
      amount: r.amount,
      payTo: r.payTo,
      scheme: r.scheme,
      maxTimeoutSeconds: r.maxTimeoutSeconds,
    };
    const actual = ctx?.finalUrl ?? ctx?.requestUrl;
    if (actual) {
      input.requestUrl = actual;
      const u = parseHttpUrl(actual);
      if (u) input.requestHost = normalizeHost(u.hostname);
    }
    return input;
  }

  private decide(input: PaymentInput, approved: boolean): Decision {
    const halted = this.haltedReason();
    if (halted !== undefined) return { action: "deny", code: "HALTED", message: `spending is halted: ${halted}` };
    const now = this.now();
    return this.store.atomically((tx) => {
      tx.presumeSpent(now - DAY_MS);
      const d = evaluate(this.policy, input, {
        records: decisionRecords(tx, decisionHistoryStart(now, this.policy.duplicateWindowSeconds)),
        now,
        lifetime: tx,
      });
      return d.action === "approve" && approved ? { action: "allow" as const } : d;
    });
  }

  private async beforePayment(
    url: string,
    r: { network: string; asset: string; amount: string; payTo: string; scheme: string; maxTimeoutSeconds: number },
  ): Promise<void | { abort: true; reason: string }> {
    const input = this.inputFrom(url, r);
    // An async approver must authorize exactly what is ultimately reserved, not a mutable SDK requirements object.
    const requirementsHash = this.payloadHash([url, r]);
    const epoch = this.epoch();
    const view = {
      url,
      host: input.requestHost ?? parseHttpUrl(url)?.hostname ?? "",
      payTo: r.payTo,
      network: r.network,
      asset: r.asset,
      amount: r.amount,
    };
    let decision = this.decide(input, false);
    let approved = false;

    if (decision.action === "approve") {
      const rule = findAssetRule(this.policy, r.network, r.asset);
      const symbol = rule?.symbol ?? r.asset;
      const display = `${formatAtomic(r.amount, rule?.decimals ?? 0)} ${symbol}`;
      if (!this.opts.approver) {
        decision = { action: "deny", code: "NEEDS_APPROVAL_NO_APPROVER", message: `${decision.reason}, and no approver is configured` };
      } else {
        const req: ApprovalRequest = {
          id: randomUUID(),
          reason: forDisplay(decision.reason, 300),
          url: forDisplay(url, 500),
          host: forDisplay(view.host, 253),
          payTo: forDisplay(r.payTo, 100),
          network: forDisplay(r.network, 100),
          asset: forDisplay(r.asset, 100),
          symbol: forDisplay(symbol, 40),
          amount: r.amount,
          display,
        };
        if (!this.tryAudit("approval_requested", { id: req.id, ...view, reason: req.reason })) return this.auditUnavailable();
        const verdict = await this.askApprover(req);
        if (!this.tryAudit("approval_" + verdict, { id: req.id })) return this.auditUnavailable();
        if (verdict === "granted") {
          approved = true;
          decision = this.decide(input, true);
        } else
          decision = {
            action: "deny",
            code: verdict === "timeout" ? "APPROVAL_TIMEOUT" : "APPROVAL_DENIED",
            message: `human approval ${verdict}`,
          };
      }
    }

    if (decision.action !== "allow") {
      const code = decision.action === "deny" ? decision.code : "UNKNOWN";
      const message = decision.action === "deny" ? decision.message : "not allowed";
      this.tryAudit("payment_denied", { ...view, code, message }); // it is a denial whether or not it can be written down
      return { abort: true, reason: `Payment blocked by spend guard [${code}]: ${forDisplay(message, 300)}` };
    }

    if (requirementsHash !== this.payloadHash([url, r])) {
      this.tryAudit("payment_denied", { ...view, code: "REQUIREMENTS_CHANGED", message: "payment requirements changed during approval" });
      return { abort: true, reason: "Payment blocked by spend guard [REQUIREMENTS_CHANGED]: payment requirements changed during approval" };
    }
    // Reserve under the same atomic section that re-checks the budget, so parallel requests cannot overspend together.
    const now = this.now();
    const id = randomUUID();
    const reserved = this.store.atomically((tx) => {
      if (this.epoch() !== epoch || this.haltedReason() !== undefined)
        return { inserted: false as const, code: "HALTED", message: "stale or halted approval attempt" };
      tx.presumeSpent(now - DAY_MS);
      const d = evaluate(this.policy, input, {
        records: decisionRecords(tx, decisionHistoryStart(now, this.policy.duplicateWindowSeconds)),
        now,
        lifetime: tx,
      });
      const ok = d.action === "allow" || (d.action === "approve" && approved);
      if (!ok)
        return {
          inserted: false as const,
          code: d.action === "deny" ? d.code : "APPROVAL_REQUIRED",
          message: d.action === "deny" ? d.message : "payment requires a new approval",
        };
      const rec: SpendRecord = {
        id,
        createdAt: now,
        expiresAt: now + r.maxTimeoutSeconds * 1000 + EXPIRY_GRACE_MS,
        state: "signing",
        network: r.network,
        asset: r.asset,
        amount: r.amount,
        payTo: r.payTo,
        scheme: r.scheme,
        host: view.host,
        url: input.requestUrl ?? url,
      };
      tx.insert(rec);
      return { inserted: true as const };
    });
    if (!reserved.inserted) {
      this.tryAudit("payment_denied", { ...view, code: reserved.code, message: reserved.message });
      return { abort: true, reason: `Payment blocked by spend guard [${reserved.code}]: ${forDisplay(reserved.message, 300)}` };
    }
    const ctx = this.als.getStore();
    if (ctx) {
      const actual = parseHttpUrl(input.requestUrl ?? url);
      if (actual) ctx.evaluatedOrigins = new Set([actual.origin]);
      const initial = parseHttpUrl(ctx.requestUrl);
      if (initial && evaluateDestination(this.policy, initial.href, initial.href).action === "allow") {
        ctx.evaluatedOrigins?.add(initial.origin);
      }
    }
    const k = this.key(url, r);
    const attempt = this.attempts.getStore();
    if (attempt) Object.assign(attempt, { id, epoch, key: k, requirements: requirementsHash });
    this.sweepPending(now);
    this.pending.set(k, [...(this.pending.get(k) ?? []), { id, expiresAt: Number.MAX_SAFE_INTEGER }]);
    // Write-ahead rule: no signature without a record that it was about to be made. If the record cannot be
    // written, give the reservation back (nothing is signed yet) and refuse.
    if (!this.tryAudit("payment_reserved", { id, ...view })) {
      this.forget(id);
      this.store.atomically((tx) => tx.update(id, { state: "failed" }));
      return this.auditUnavailable();
    }
    if (this.haltedReason() !== undefined || this.epoch() !== epoch) {
      this.forget(id);
      this.store.atomically((tx) => tx.update(id, { state: "failed" }));
      return { abort: true, reason: "Payment blocked by spend guard [HALTED]: stopped before signing" };
    }
  }

  /** Append, and report whether it worked. Used where the answer is "no" in either case (a denial) or is handled by the caller. */
  private tryAudit(event: string, data: Record<string, unknown>): boolean {
    try {
      this.audit.append(event, data);
      return true;
    } catch {
      return false;
    }
  }

  private auditUnavailable() {
    return {
      abort: true as const,
      reason: "Payment blocked by spend guard [AUDIT_UNAVAILABLE]: the audit log cannot be written, so no payment is signed",
    };
  }

  /**
   * Append after money has moved or a signature exists. The result of that payment must not be thrown away because of
   * the log, but nothing further may be paid until a human has looked: halt and tell the operator.
   */
  private auditAfterMoney(event: string, data: Record<string, unknown>): void {
    try {
      this.audit.append(event, data);
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      const attempt = this.attempts.getStore();
      if (attempt) attempt.auditFailure = true;
      this.store.setFlag("halted", `audit log unwritable (${err.message.slice(0, 120)}); resume() after fixing it`);
      try {
        (this.opts.onAuditFailure ?? ((x) => console.error(`spend-guard: ${x.message}`)))(err);
      } catch {
        /* a broken handler must not hide the payment result */
      }
    }
  }

  /**
   * The authorization nonce of a payload, when the scheme has one (EIP-3009 "exact": `payload.authorization.nonce`).
   * It is unique per signature, so it tells apart identical payments in flight; a scheme without one falls back to the
   * order of arrival.
   */
  private nonceOf(payload: { payload?: Record<string, unknown> } | undefined): string | undefined {
    const auth = payload?.payload?.authorization as { nonce?: unknown } | undefined;
    return typeof auth?.nonce === "string" && auth.nonce !== "" ? auth.nonce.toLowerCase() : undefined;
  }

  /** What a chain check needs to find this signature again: nonce, payer and the end of its validity. */
  private authFacts(payload: { payload?: Record<string, unknown> } | undefined): Partial<SpendRecord> {
    const auth = payload?.payload?.authorization as { from?: unknown; validBefore?: unknown } | undefined;
    const out: Partial<SpendRecord> = {};
    const nonce = this.nonceOf(payload);
    if (nonce !== undefined) out.nonce = nonce;
    if (typeof auth?.from === "string" && auth.from !== "") out.payer = auth.from.toLowerCase();
    const vb = typeof auth?.validBefore === "string" || typeof auth?.validBefore === "number" ? Number(auth.validBefore) : NaN;
    if (Number.isFinite(vb) && vb > 0) out.validUntil = vb * 1000;
    return out;
  }

  /**
   * Ask the chain about signatures whose outcome we do not know (signed without a receipt, or disputed) and fix the books.
   *  - spent on chain       -> settled (counted for good, whatever the server said)
   *  - unused and long past `validBefore` -> failed (budget given back: nobody can submit it any more)
   *  - anything else (still valid, unknown, no verifier, RPC error) -> unchanged, still counted
   * Safe to call as often as you like, from a timer or a cron job. Returns how many records changed.
   */
  async reconcile(): Promise<{ settled: number; released: number; unknown: number }> {
    const v = this.opts.chainVerifier;
    const out = { settled: 0, released: 0, unknown: 0 };
    if (!v) return out;
    const graceMs = (this.opts.reconcileGraceSeconds ?? 300) * 1000;
    const open = this.store
      .atomically((tx) => decisionRecords(tx, this.now() - DAY_MS))
      .filter(
        (r) =>
          (r.state === "signed" || r.state === "disputed" || r.state === "ambiguous") && r.nonce && r.payer && r.validUntil !== undefined,
      );
    for (const r of open) {
      let status: Awaited<ReturnType<ChainVerifier["authorizationState"]>>;
      try {
        status = await v.authorizationState({
          network: r.network,
          asset: r.asset,
          payer: r.payer!,
          nonce: r.nonce!,
          notBefore: r.validUntil! + graceMs,
        });
      } catch {
        status = "unknown";
      }
      // "unused" is only believed once nobody can submit the authorization any more
      const believable = status === "used" || (status === "finalized-unused" && this.now() > r.validUntil! + graceMs);
      if (!believable) {
        out.unknown++;
        continue;
      }
      const next = status === "used" ? "settled" : "failed";
      // the state may have changed while we were waiting for the chain (a receipt arrived): only move records still open
      const moved = this.store.atomically((tx) => {
        const cur = tx.get(r.id);
        if (!cur || (cur.state !== "signed" && cur.state !== "disputed" && cur.state !== "ambiguous")) return false;
        tx.update(r.id, { state: next });
        return true;
      });
      if (!moved) continue;
      if (next === "settled") out.settled++;
      else out.released++;
      this.forget(r.id);
      this.auditAfterMoney(next === "settled" ? "payment_settled_on_chain" : "payment_released_unused", { id: r.id, nonce: r.nonce });
    }
    return out;
  }

  /** Drop an id from the in-memory queues once the chain has decided it. */
  private forget(id: string) {
    for (const [k, q] of this.pending) {
      const i = q.findIndex((e) => e.id === id);
      if (i < 0) continue;
      const [e] = q.splice(i, 1);
      if (e?.nonce !== undefined) this.byNonce.delete(e.nonce);
      if (q.length === 0) this.pending.delete(k);
    }
    this.signedIds.delete(id);
  }

  private afterSigned(
    url: string,
    r: { network: string; asset: string; amount: string; payTo: string },
    payload?: { payload?: Record<string, unknown> },
  ) {
    const nonce = this.nonceOf(payload);
    // A repeated callback for an authorization must not claim the next unsigned reservation.
    if (nonce !== undefined && this.byNonce.has(nonce)) return;
    // identical payments can be in flight at once: mark the first reserved id that is not signed yet
    const attempt = this.attempts.getStore();
    const key = this.key(url, r);
    const entry = this.pending
      .get(key)
      ?.find((x) => !this.signedIds.has(x.id) && (!attempt || (attempt.id === x.id && attempt.key === key)));
    const id = entry?.id;
    if (!entry || !id) {
      if (attempt) throw new Error("unmatched signing callback");
      return;
    }
    const facts = this.authFacts(payload);
    if (nonce !== undefined && !this.byNonce.has(nonce)) {
      entry.nonce = nonce;
      this.byNonce.set(nonce, id);
    }
    // With a nonce a late receipt can be matched exactly, so the entry lives as long as the record counts. Without one the
    // only match is by arrival order, and a dead entry at the head would capture the NEXT payment's receipt: it is forgotten
    // when its validity ends (the record keeps counting in the books either way).
    entry.expiresAt = nonce !== undefined ? this.now() + DAY_MS : (this.store.atomically((tx) => tx.get(id))?.expiresAt ?? this.now());
    this.signedIds.add(id);
    // From here a signature exists. Its validity runs out after a few minutes, but that is not when the danger ends: the
    // server may submit it to the chain at any moment before then and simply never tell us, so "expired" proves nothing
    // about whether the money moved. Without a chain check the only safe books are the signer's: it counts for 24 h.
    this.store.atomically((tx) => {
      const row = tx.get(id);
      if (!row || row.state !== "signing") throw new Error("no active signing reservation");
      tx.update(id, { state: row.createdAt <= this.now() - DAY_MS ? "ambiguous" : "signed", expiresAt: this.now() + DAY_MS, ...facts });
    });
    this.auditAfterMoney("payment_signed", { id });
  }

  private release(url: string, r: { network: string; asset: string; amount: string; payTo: string }, error: Error) {
    // A failure before signing belongs to a reservation that has NO signature yet. Taking the oldest entry for this key would
    // free a payment that was already signed and is waiting for its receipt (found by the property tests): that signature
    // may still be spent, so its budget must stay.
    const attempt = this.attempts.getStore();
    const id = attempt?.id ?? this.takeUnsigned(url, r);
    if (!id) return;
    // A generic SDK/provider failure does not prove that no signature escaped.
    const definite = error instanceof DefinitelyNotSignedError;
    const changed = this.store.atomically((tx) => {
      if (tx.get(id)?.state !== "signing") return false;
      tx.update(id, { state: definite ? "failed" : "ambiguous" });
      return true;
    });
    if (changed) {
      this.forget(id);
      this.auditAfterMoney(definite ? "payment_failed_before_signing" : "payment_signing_ambiguous", {
        id,
        error: error.message.slice(0, 200),
      });
    }
  }

  private afterResponse(
    url: string,
    r: { network: string; asset: string; amount: string; payTo: string },
    settle: { success: boolean; transaction: string; amount?: string; errorReason?: string } | undefined,
    error: Error | undefined,
    payload?: { payload?: Record<string, unknown> },
  ) {
    const nonce = this.nonceOf(payload);
    // By nonce when we know it: with two identical payments in flight, the response that arrives first is not necessarily
    // the one that was signed first, and matching by arrival order would settle the wrong record.
    const id = nonce !== undefined ? this.takeByNonce(nonce) : this.takeWithoutNonce(url, r);
    if (!id) return;
    // The receipt comes from the resource server, the same party that holds the signed authorization and may submit it to
    // the chain itself until it expires. For the "exact" scheme the amount is part of the signature, so a receipt can neither
    // lower the amount nor undo the payment: it is evidence for the log, never an input to the books (audit finding "High").
    const claimed = settle?.amount;
    if (settle?.success) {
      // Counted for good, and at the full signed amount, whatever amount the receipt names.
      this.store.atomically((tx) => tx.update(id, { state: "settled", txHash: settle.transaction }));
      this.auditAfterMoney("payment_settled", {
        id,
        tx: settle.transaction,
        amount: r.amount,
        ...(claimed !== undefined && claimed !== r.amount ? { claimedAmount: String(claimed).slice(0, 40) } : {}),
      });
    } else if (settle && !settle.success) {
      // "Disputed", not "failed": the server may be lying and may have spent the authorization already. It keeps counting for
      // the full 24 h window, like every signature in the signer, unless a chain check proves the nonce unused.
      this.store.atomically((tx) => tx.update(id, { state: "disputed" }));
      this.auditAfterMoney("payment_settlement_failed", {
        id,
        reason: (settle.errorReason ?? "unknown").slice(0, 200),
        counted: "24h",
      });
    } else {
      // Fail closed: the signed authorization may still be spendable until it expires, so it keeps counting.
      this.auditAfterMoney("payment_unconfirmed", { id, error: error?.message.slice(0, 200) ?? "no settlement receipt" });
    }
  }

  /**
   * Forget reservations that have run out. A payment that was signed but whose response never came back (dropped
   * connection, crashed caller) used to stay here for good: it grew without bound, and worse, it sat at the head of the
   * queue, so the NEXT payment to the same place was matched to the dead one and settled the wrong record.
   * Once a record has expired it no longer counts anywhere, so nothing is lost by forgetting it here.
   */
  private sweepPending(now: number): void {
    for (const [k, q] of this.pending) {
      const live = q.filter((e) => e.expiresAt > now);
      if (live.length === q.length) continue;
      for (const e of q) {
        if (e.expiresAt > now) continue;
        this.signedIds.delete(e.id);
        if (e.nonce !== undefined) this.byNonce.delete(e.nonce);
      }
      if (live.length === 0) this.pending.delete(k);
      else this.pending.set(k, live);
    }
  }

  private takeWithoutNonce(url: string, r: { network: string; asset: string; amount: string; payTo: string }) {
    this.sweepPending(this.now());
    const k = this.key(url, r);
    const q = this.pending.get(k);
    // Arrival order is only a fallback for a signature that itself had no nonce, never for an unsigned reservation
    // or a different authorization. A missing, unknown or replayed nonce does not identify any other payment.
    const i = q?.findIndex((entry) => entry.nonce === undefined && this.signedIds.has(entry.id)) ?? -1;
    if (!q || i < 0) return undefined;
    const [entry] = q.splice(i, 1);
    if (entry) this.signedIds.delete(entry.id);
    if (q.length === 0) this.pending.delete(k);
    return entry?.id;
  }

  /** Like take(), but only a reservation that has not been signed. */
  private takeUnsigned(url: string, r: { network: string; asset: string; amount: string; payTo: string }) {
    this.sweepPending(this.now());
    const k = this.key(url, r);
    const q = this.pending.get(k);
    const i = q?.findIndex((e) => !this.signedIds.has(e.id)) ?? -1;
    if (!q || i < 0) return undefined;
    const [entry] = q.splice(i, 1);
    if (q.length === 0) this.pending.delete(k);
    return entry?.id;
  }

  /** Remove and return the record that was signed with this nonce, wherever it sits in its queue. */
  private takeByNonce(nonce: string): string | undefined {
    this.sweepPending(this.now());
    const id = this.byNonce.get(nonce);
    if (id === undefined) return undefined;
    this.byNonce.delete(nonce);
    for (const [k, q] of this.pending) {
      const i = q.findIndex((e) => e.id === id);
      if (i < 0) continue;
      q.splice(i, 1);
      this.signedIds.delete(id);
      if (q.length === 0) this.pending.delete(k);
      return id;
    }
    return undefined;
  }

  private async askApprover(req: ApprovalRequest): Promise<"granted" | "denied" | "timeout"> {
    const timeoutMs = this.opts.approvalTimeoutMs ?? 120_000;
    let timer: NodeJS.Timeout | undefined;
    try {
      const timeout = new Promise<"timeout">((res) => {
        timer = setTimeout(() => res("timeout"), timeoutMs);
      });
      const ask = (async () => this.opts.approver?.(req))().then(
        (ok) => (ok === true ? ("granted" as const) : ("denied" as const)),
        () => "denied" as const,
      );
      return await Promise.race([ask, timeout]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

const hasPaymentHeader = (h: Headers): boolean => h.has("payment-signature") || h.has("x-payment");

function withoutBodyHeaders(h: Headers): Headers {
  const out = new Headers(h);
  for (const k of ["content-length", "content-type", "content-encoding"]) out.delete(k);
  return out;
}
