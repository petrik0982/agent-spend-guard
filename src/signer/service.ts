import { DefinitelyNotSignedError } from "../outcome.js";
import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { assertKeyMayServe, type KeyProtection, type SignerAccount } from "./key-source.js";
import { AuditLog, type AuditOptions } from "../audit.js";
import { performance } from "node:perf_hooks";
import { formatAtomic } from "../money.js";
import { assertKnownKeys, decisionHistoryStart, evaluate, resolvePolicy, isOutstanding, type ResolvedPolicy } from "../policy.js";
import { currentDailyRecords, decisionRecords, MemoryStore, type SpendStore, type StoreReadTx } from "../store.js";
import type { AssetRule, GuardPolicy, PaymentInput } from "../types.js";
import { PolicyGeneration } from "./policy-generation.js";
import { settlementWindowExposure } from "./exposure.js";
import { parseTransferAuthorization, SignerDenied } from "./typed-data.js";

export const sha256Hex = (s: string) => createHash("sha256").update(s).digest("hex");
export function tokenMatches(token: string, expectedSha256: string): boolean {
  const a = Buffer.from(sha256Hex(token), "hex");
  const b = Buffer.from(expectedSha256, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Signer-side policy: only what a signer can know from the signed message itself.
 * Host rules need the request URL, which the signer never sees; enforce those in the agent-side SpendGuard.
 */
export type SignerPolicy = Omit<
  GuardPolicy,
  "allowedHosts" | "blockedHosts" | "requireHttps" | "allowInsecureLocalhost" | "requireResourceHostMatch"
>;

/** Who is asking, for the audit log. Both parts are optional (library use has neither). */
export interface RequestContext {
  requestId?: string;
  ip?: string;
}

/** What a bearer token may do on the admin routes. `admin` can do everything; `halt` can only stop signing; `stats` can only read. */
export type AdminRole = "admin" | "halt" | "stats";

export interface SignerAgent {
  /**
   * sha256 hex of the agent's bearer token (see `signer token`). The token itself is never stored.
   * Give a list of up to 4 to rotate without downtime: add the new hash, move the agent to the new token, remove the old hash.
   */
  tokenSha256: string | string[];
  policy: SignerPolicy;
  /**
   * By default a signer refuses an agent whose policy has no `allowedPayTo` list: the signer is the last line of
   * defence for a compromised agent, and without a payee list the attacker chooses the recipient. Set this to
   * `true` only if you really mean "any recipient, limited by budget alone". The choice is written to the audit log.
   */
  allowAnyPayee?: boolean;
}

const AGENT_KEYS = ["tokenSha256", "policy", "allowAnyPayee"] as const satisfies readonly (keyof SignerAgent)[];

export interface SignerOptions {
  /** Anything that reports an address and signs EIP-712 data: a viem private-key account, or an adapter for a KMS/HSM. */
  account: SignerAccount;
  /**
   * `plaintext` (default, fail-closed): the secret is in this process, so only test networks are served.
   * `external`: the secret never enters this process (KMS/HSM adapter); main networks are allowed.
   */
  keyProtection?: KeyProtection;
  /** Accept a plaintext key on a main network (small hot wallet). Written to the audit log. */
  acknowledgePlaintextKeyOnMainnet?: boolean;
  agents: Record<string, SignerAgent>;
  /** Optional wallet-wide policy: enforced in the same transaction as each agent's policy. */
  walletPolicy?: SignerPolicy;
  /** Also charge all possible wallet settlements in the last rolling day against the wallet daily cap. */
  conservativeSettlementWindow?: boolean;
  /** Opt-in ledger-coordinated configuration generation. Rotate only while halted. */
  policyGeneration?: number;
  /** Strict deployment profile, no plaintext keys, ephemeral stores, open payees, or missing wallet ceiling. */
  production?: boolean;
  maxOutstandingPerAgent?: number;
  providerTimeoutMs?: number;
  maxClockSkewMs?: number;
  /** Optional maximum gap since the persisted clock floor when starting; requires operator time review after longer idle periods. */
  maxRestartClockGapMs?: number;
  /** Independent checkpoint from an operator/collector, in addition to the ledger checkpoint. */
  auditCheckpoint?: { seq: number; hash: string };
  /** Can halt, resume and read stats. A list of up to 4 hashes allows rotation. */
  adminTokenSha256: string | string[];
  /** Can only halt (POST /v1/halt): safe to hand to a watchdog or a monitoring system, which can stop signing but never restart it. */
  haltTokenSha256?: string | string[];
  /** Can only read /v1/stats. */
  statsTokenSha256?: string | string[];
  store?: SpendStore;
  auditPath?: string;
  onAuditEvent?: AuditOptions["onEvent"];
  /** Secret (at least 32 bytes) that turns the audit chain into an HMAC chain; see AuditOptions.key. */
  auditKey?: AuditOptions["key"];
  /** Rotate the audit file at this size (bytes, at least 4096); see AuditOptions.maxBytes. */
  auditMaxBytes?: number;
  /** Called when the audit log cannot be written after a signature was made. The signer then halts. Default: console.error. */
  onAuditFailure?: (error: Error) => void;
  killSwitchFile?: string;
  now?: () => number;
  /** How far in the future validAfter may be (seconds). Default 60. */
  maxValidAfterSkewSeconds?: number;
}

/**
 * Holds the private key and signs x402 payment authorizations only when they satisfy the calling agent's policy.
 * Budgets are tracked here, not in the agent, so a fully compromised agent can obtain at most its remaining budget.
 *
 * Every signature is counted as spent for the full 24h window. A signed authorization may be settled at any
 * moment before validBefore and the signer cannot see the chain, so it never "gives back" budget for payments that
 * seem to have failed (an agent could lie about that). Payments that failed upstream therefore use budget until the
 * window rolls over.
 */
const MAX_TOKENS_PER_ROLE = 4;
function hashList(v: string | string[] | undefined, what: string): string[] {
  const list = v === undefined ? [] : Array.isArray(v) ? v : [v];
  if (list.length > MAX_TOKENS_PER_ROLE)
    throw new Error(`${what}: at most ${MAX_TOKENS_PER_ROLE} token hashes (rotation needs two); remove the old ones`);
  for (const h of list)
    if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) throw new Error(`${what} must be a sha256 hex digest (or a list of them)`);
  return [...list];
}

export class SignerService {
  readonly audit: AuditLog;
  private store: SpendStore;
  private now: () => number;
  private policies = new Map<string, ResolvedPolicy>();
  private agentTokens = new Map<string, string[]>();
  private walletPolicy?: ResolvedPolicy;
  private walletFingerprint: string;
  private readonly generation: PolicyGeneration;
  private readonly wallStart: number;
  private readonly elapsedStart = performance.now();
  private roleTokens: Record<AdminRole, string[]>;

  constructor(private opts: SignerOptions) {
    this.opts = {
      ...opts,
      agents: { ...opts.agents },
      account: { address: opts.account.address, signTypedData: opts.account.signTypedData.bind(opts.account) },
    };
    if (opts.keyProtection !== undefined && opts.keyProtection !== "plaintext" && opts.keyProtection !== "external")
      throw new Error("invalid keyProtection");
    if (opts.acknowledgePlaintextKeyOnMainnet !== undefined && typeof opts.acknowledgePlaintextKeyOnMainnet !== "boolean")
      throw new Error("acknowledgePlaintextKeyOnMainnet must be true or false");
    this.store = opts.store ?? new MemoryStore();
    this.now = opts.now ?? Date.now;
    this.wallStart = this.now();
    if (opts.production !== undefined && typeof opts.production !== "boolean") throw new Error("production must be true or false");
    if (!/^0x[0-9a-fA-F]{40}$/.test(this.address)) throw new Error("invalid signer account address");
    for (const key of ["maxOutstandingPerAgent", "providerTimeoutMs", "maxClockSkewMs", "maxRestartClockGapMs"] as const) {
      const v = opts[key];
      if (v !== undefined && (!Number.isSafeInteger(v) || v <= 0 || v > 2_147_483_647)) throw new Error(`invalid ${key}`);
    }
    this.roleTokens = {
      admin: hashList(opts.adminTokenSha256, "adminTokenSha256"),
      halt: hashList(opts.haltTokenSha256, "haltTokenSha256"),
      stats: hashList(opts.statsTokenSha256, "statsTokenSha256"),
    };
    if (this.roleTokens.admin.length === 0) throw new Error("adminTokenSha256 must be a sha256 hex digest");
    const owners = new Map<string, string>(); // one hash, one owner: a token that opens two doors is a mistake
    const claim = (h: string, owner: string) => {
      const prev = owners.get(h);
      if (prev)
        throw new Error(`the same token hash is used by ${prev} and ${owner}; every token must belong to exactly one role or agent`);
      owners.set(h, owner);
    };
    for (const role of ["admin", "halt", "stats"] as const) for (const h of this.roleTokens[role]) claim(h, `the ${role} role`);
    for (const [id, a] of Object.entries(opts.agents)) {
      if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(id)) throw new Error(`bad agent id ${JSON.stringify(id)}`);
      const tokens = hashList(a.tokenSha256, `agent ${id}: tokenSha256`);
      if (tokens.length === 0) throw new Error(`agent ${id}: tokenSha256 must be a sha256 hex digest`);
      for (const h of tokens) claim(h, `agent ${id}`);
      this.agentTokens.set(id, tokens);
      assertKnownKeys(a, AGENT_KEYS, `agent ${id}`);
      if (a.allowAnyPayee !== undefined && typeof a.allowAnyPayee !== "boolean")
        throw new Error(`agent ${id}: allowAnyPayee must be true or false`);
      const p = a.policy as Record<string, unknown>;
      for (const k of ["allowedHosts", "blockedHosts", "requireHttps", "allowInsecureLocalhost", "requireResourceHostMatch"]) {
        if (k in p)
          throw new Error(`agent ${id}: "${k}" cannot be enforced by a signer (it never sees URLs); set it on the agent-side SpendGuard`);
      }
      if (!a.allowAnyPayee && !(Array.isArray(a.policy.allowedPayTo) && a.policy.allowedPayTo.length > 0)) {
        throw new Error(
          `agent ${id}: policy.allowedPayTo must list at least one recipient (or set allowAnyPayee: true to accept any recipient, limited by budget only)`,
        );
      }
      if (p.approveNewPayees)
        throw new Error(
          `agent ${id}: "approveNewPayees" is not supported by a signer (there is no human to ask); use payee allow-lists instead`,
        );
      this.policies.set(
        id,
        resolvePolicy({
          ...a.policy,
          requireHttps: false,
          requireResourceHostMatch: false,
          duplicateWindowSeconds: a.policy.duplicateWindowSeconds ?? 0,
        }),
      );
    }
    // P8: a key that lives in this process may not serve a main network unless the operator says so by name.
    const protection: KeyProtection = opts.keyProtection ?? "plaintext";
    const networks = [...this.policies.values()].flatMap((pol) => pol.assets.map((a) => a.network));
    const plaintextOnMainnet = assertKeyMayServe(protection, networks, opts.acknowledgePlaintextKeyOnMainnet === true);
    if (plaintextOnMainnet.length > 0) {
      console.warn(`warning: a plaintext key serves ${plaintextOnMainnet.join(", ")}. Anyone who can read this host can take the balance.`);
    }
    if (opts.walletPolicy) {
      this.walletPolicy = resolvePolicy({
        ...opts.walletPolicy,
        requireHttps: false,
        requireResourceHostMatch: false,
        duplicateWindowSeconds: opts.walletPolicy.duplicateWindowSeconds ?? 0,
      });
      if (this.walletPolicy.allowedHosts || this.walletPolicy.blockedHosts || this.walletPolicy.approveNewPayees)
        throw new Error("walletPolicy cannot enforce hosts or human approval");
      for (const policy of this.policies.values())
        for (const asset of policy.assets) {
          const walletAsset = this.walletPolicy.assets.find((a) => a.network === asset.network && a.asset === asset.asset);
          if (!walletAsset || walletAsset.decimals !== asset.decimals)
            throw new Error("walletPolicy must cover every agent asset with matching decimals");
        }
    }
    if (opts.conservativeSettlementWindow !== undefined && typeof opts.conservativeSettlementWindow !== "boolean")
      throw new Error("conservativeSettlementWindow must be true or false");
    if (opts.conservativeSettlementWindow && (!this.walletPolicy || !this.store.durable))
      throw new Error("conservative settlement window requires a durable wallet policy");
    if (opts.production) {
      if (opts.keyProtection !== "external" || !this.store.durable || !opts.auditPath || !opts.auditKey || !this.walletPolicy)
        throw new Error("production requires external key protection, durable store, keyed file audit and walletPolicy");
      if (Object.values(opts.agents).some((a) => a.allowAnyPayee)) throw new Error("production requires explicit agent payee allow-lists");
      for (const asset of this.walletPolicy.assets) {
        if (asset.totalBudget === undefined || !asset.domainName || !asset.domainVersion)
          throw new Error("production requires lifetime cap and pinned EIP-712 domain for every wallet asset");
      }
    }
    const scope = this.address.toLowerCase();
    const policyFingerprint = (this.walletFingerprint = sha256Hex(JSON.stringify(this.walletPolicy ?? null)));
    this.generation = new PolicyGeneration(
      this.store,
      opts.policyGeneration,
      sha256Hex(
        JSON.stringify({
          policies: [...this.policies].sort(([a], [b]) => a.localeCompare(b)),
          agents: [...this.agentTokens].sort(([a], [b]) => a.localeCompare(b)),
          roles: this.roleTokens,
          wallet: this.walletFingerprint,
          production: this.production,
          protection,
          conservativeSettlementWindow: opts.conservativeSettlementWindow ?? false,
          maxOutstandingPerAgent: opts.maxOutstandingPerAgent,
          providerTimeoutMs: opts.providerTimeoutMs,
          maxClockSkewMs: opts.maxClockSkewMs,
          maxRestartClockGapMs: opts.maxRestartClockGapMs,
          maxValidAfterSkewSeconds: opts.maxValidAfterSkewSeconds,
          killSwitchFile: opts.killSwitchFile,
        }),
      ),
    );
    this.store.atomically(() => {
      if (opts.maxRestartClockGapMs !== undefined) {
        if (!this.store.durable || !Number.isSafeInteger(this.wallStart))
          throw new Error("restart clock guard requires durable trusted time");
        const floor = this.store.getFlag("clockFloor");
        if (
          floor !== undefined &&
          (!Number.isSafeInteger(Number(floor)) ||
            this.wallStart < Number(floor) ||
            this.wallStart - Number(floor) > opts.maxRestartClockGapMs)
        )
          throw new Error("restart clock gap requires operator time review");
      }
      if (this.store.getFlag("signerProduction") === "true" && !this.production)
        throw new Error("store requires production profile; downgrade refused");
      const bound = this.store.getFlag("signerWallet");
      const fingerprint = this.store.getFlag("walletPolicyFingerprint");
      if (bound !== undefined && bound !== scope) throw new Error("store belongs to a different signer wallet");
      if (fingerprint !== undefined && fingerprint !== policyFingerprint && !(fingerprint === sha256Hex("null") && this.walletPolicy))
        throw new Error("wallet policy changed: migrate the ledger offline");
      if (this.store.getFlag("settlementWindowRequired") === "true" && !opts.conservativeSettlementWindow)
        throw new Error("store requires conservative settlement window; downgrade refused");
      if (opts.conservativeSettlementWindow) this.store.setFlag("settlementWindowRequired", "true");
      this.store.setFlag("signerWallet", scope);
      this.store.setFlag("walletPolicyFingerprint", policyFingerprint);
      this.generation.register();
    });
    const ao: AuditOptions = { now: this.now };
    if (opts.auditPath) ao.path = opts.auditPath;
    if (opts.onAuditEvent) ao.onEvent = opts.onAuditEvent;
    if (opts.auditKey !== undefined) ao.key = opts.auditKey;
    if (opts.auditMaxBytes !== undefined) ao.maxBytes = opts.auditMaxBytes;
    if (opts.production) {
      ao.singleWriter = true;
      const stored = this.store.getFlag("auditCheckpoint");
      if (stored) ao.expectedHead = JSON.parse(stored) as NonNullable<AuditOptions["expectedHead"]>;
      if (opts.auditCheckpoint) {
        const verified = AuditLog.verifyRotated(opts.auditPath!, { key: opts.auditKey!, head: opts.auditCheckpoint });
        if (!verified.ok) throw new Error("external audit checkpoint mismatch");
      }
    }
    this.audit = new AuditLog(ao);
    if (
      this.production &&
      this.audit.head.seq > 0 &&
      (!ao.expectedHead || this.audit.head.seq !== ao.expectedHead.seq || this.audit.head.hash !== ao.expectedHead.hash)
    )
      throw new Error("audit history is ahead of the ledger checkpoint; inspect rollback or interrupted write before starting");
    if (this.production) this.store.atomically(() => this.store.setFlag("signerProduction", "true"));
    const anyPayee = Object.entries(opts.agents)
      .filter(([, a]) => a.allowAnyPayee)
      .map(([id]) => id);
    this.appendAudit("signer_started", {
      address: opts.account.address,
      agents: Object.keys(opts.agents),
      anyPayee,
      keyProtection: protection,
      plaintextOnMainnet,
      walletCap: this.walletPolicy !== undefined,
    });
    if (anyPayee.length > 0) {
      console.warn(`warning: agent(s) ${anyPayee.join(", ")} may pay any recipient; only the budget limits a compromised agent.`);
    }
    if (!opts.store) {
      // Budgets, the nonce memory and the rate limit all live in the store. In memory they vanish on restart.
      this.appendAudit("ephemeral_store", { note: "no durable store: budgets and nonces are forgotten when this process stops" });
    }
  }

  get production(): boolean {
    return this.opts.production === true;
  }

  private appendAudit(event: string, data: Record<string, unknown> = {}) {
    this.audit.append(event, data);
    this.checkpoint();
  }
  private checkpoint() {
    if (!this.production) return;
    const head = this.audit.head;
    this.store.atomically(() => {
      const raw = this.store.getFlag("auditCheckpoint");
      const previous = raw ? (JSON.parse(raw) as typeof head) : undefined;
      if (previous && (previous.seq > head.seq || (previous.seq === head.seq && previous.hash !== head.hash)))
        throw new Error("audit checkpoint would regress or fork");
      this.store.setFlag("auditCheckpoint", JSON.stringify(head));
    });
  }

  private profileMatches(): boolean {
    return (
      this.generation.current() &&
      (this.store.getFlag("signerProduction") !== "true" || this.production) &&
      (this.store.getFlag("settlementWindowRequired") !== "true" || this.opts.conservativeSettlementWindow === true)
    );
  }

  get address(): `0x${string}` {
    return this.opts.account.address;
  }

  /** Resolve a bearer token to an agent id, or undefined. Checks every agent so timing does not reveal which one matched. */
  authenticateAgent(token: string): string | undefined {
    if (!this.generation.current()) return undefined;
    let found: string | undefined;
    for (const [id, hashes] of this.agentTokens) for (const h of hashes) if (tokenMatches(token, h) && !found) found = id;
    return found;
  }
  /** The admin role this token has, if any. Every hash is compared, so timing does not reveal which role matched. */
  adminRole(token: string): AdminRole | undefined {
    if (!this.generation.current()) return undefined;
    let found: AdminRole | undefined;
    for (const role of ["admin", "halt", "stats"] as const)
      for (const h of this.roleTokens[role]) if (tokenMatches(token, h) && !found) found = role;
    return found;
  }
  isAdmin(token: string): boolean {
    return this.adminRole(token) === "admin";
  }

  private epoch(): string {
    return this.store.getFlag("haltEpoch") ?? "0";
  }
  private latchHalt(reason: string) {
    this.store.atomically(() => {
      this.store.setFlag("haltEpoch", (BigInt(this.epoch()) + 1n).toString());
      this.store.setFlag("halted", reason);
    });
  }
  haltedReason(): string | undefined {
    const f = this.store.getFlag("halted");
    if (f !== undefined) return f;
    if (this.opts.killSwitchFile && existsSync(this.opts.killSwitchFile)) return `kill switch file ${this.opts.killSwitchFile} exists`;
    return undefined;
  }
  halt(reason = "manual", ctx: RequestContext & { by?: AdminRole } = {}) {
    this.latchHalt(reason);
    this.appendAudit("halted", { reason, ...ctx });
  }
  resume(ctx: RequestContext & { by?: AdminRole } = {}) {
    if (!this.generation.current()) throw new SignerDenied("HALTED", "stale policy generation");
    // Do not reopen signing if the operator cannot record the resume.
    const epoch = this.epoch();
    this.appendAudit("resumed", { ...ctx });
    this.store.atomically(() => {
      if (this.epoch() === epoch && this.generation.current()) this.store.setFlag("halted", undefined);
    });
  }

  stats(agentId?: string) {
    const now = this.now();
    const ids = agentId ? [agentId] : Object.keys(this.opts.agents);
    let recs: ReturnType<typeof currentDailyRecords> | undefined;
    const build = (tx?: StoreReadTx) => {
      const assetStats = (a: AssetRule, id?: string) => {
        let signed: bigint, outstanding: bigint;
        if (tx?.signerExposure) ({ signed, outstanding } = tx.signerExposure(a.network, a.asset, now, id));
        else {
          recs ??= currentDailyRecords(this.store, now);
          const mine = recs.filter(
            (r) => (id === undefined || r.host === id) && r.network === a.network && r.asset.toLowerCase() === a.asset,
          );
          signed = mine.filter((r) => r.state === "signed").reduce((s, r) => s + BigInt(r.amount), 0n);
          outstanding = mine.filter(isOutstanding).reduce((s, r) => s + BigInt(r.amount), 0n);
        }
        const used = signed + outstanding;
        const budget = BigInt(a.dailyBudget);
        return {
          symbol: a.symbol,
          network: a.network,
          asset: a.asset,
          // Historical field includes unresolved exposure; separate counters clarify that it is not chain settlement.
          signed24h: formatAtomic(used, a.decimals),
          signedAdmission24h: formatAtomic(signed, a.decimals),
          outstanding: formatAtomic(outstanding, a.decimals),
          dailyBudget: formatAtomic(budget, a.decimals),
          remaining24h: formatAtomic(budget > used ? budget - used : 0n, a.decimals),
        };
      };
      return {
        address: this.address,
        halted: this.haltedReason(),
        ...(this.walletPolicy ? { wallet: { assets: this.walletPolicy.assets.map((a) => assetStats(a)) } } : {}),
        agents: ids.map((id) => ({ agent: id, assets: (this.policies.get(id)?.assets ?? []).map((a) => assetStats(a, id)) })),
      };
    };
    // Use a single consistent read snapshot for all agents; custom adapters retain their original path.
    if (this.store.snapshot) return this.store.snapshot((tx) => (tx.signerExposure ? build(tx) : buildFromRecords(tx)));
    return build();
    function buildFromRecords(tx: StoreReadTx) {
      recs = decisionRecords(tx, now - 86_400_000).filter((r) => r.createdAt > now - 86_400_000 || isOutstanding(r));
      return build();
    }
  }

  /** Validate and sign one x402 "exact" authorization for `agentId`. Throws SignerDenied. */
  async signTypedData(agentId: string, raw: unknown, ctx: RequestContext = {}): Promise<`0x${string}`> {
    try {
      return await this.signInner(agentId, raw, ctx);
    } catch (e) {
      if (e instanceof SignerDenied) {
        // A refusal stays a refusal even if it cannot be written down.
        try {
          this.appendAudit("sign_denied", { agent: agentId, code: e.code, message: e.message.slice(0, 200), ...ctx });
        } catch {
          /* see above */
        }
      }
      throw e;
    }
  }

  /** Atomic admission; this method neither calls the provider nor delivers audit events. */
  private reserveAuthorization(
    agentId: string,
    pol: ResolvedPolicy,
    p: ReturnType<typeof parseTransferAuthorization>,
    input: PaymentInput,
    nowMs: number,
  ): string {
    let epoch = "";
    const outcome = this.store.atomically((tx) => {
      if (!this.profileMatches() || this.store.getFlag("walletPolicyFingerprint") !== this.walletFingerprint)
        return { code: "HALTED", message: "wallet policy changed; restart with the registered policy" } as const;
      const stopped = this.haltedReason();
      if (stopped !== undefined) return { code: "HALTED", message: stopped } as const;
      epoch = this.epoch();
      const skewLimit = this.opts.maxClockSkewMs ?? (this.production || this.opts.maxRestartClockGapMs !== undefined ? 60_000 : undefined);
      if (skewLimit !== undefined) {
        const elapsed = performance.now() - this.elapsedStart;
        const floor = Number(this.store.getFlag("clockFloor") ?? "0");
        if (
          !Number.isSafeInteger(nowMs) ||
          !Number.isFinite(floor) ||
          nowMs < floor ||
          Math.abs(nowMs - this.wallStart - elapsed) > skewLimit
        )
          return { code: "CLOCK_UNTRUSTED", message: "wall clock differs from trusted process elapsed time or persisted floor" } as const;
        this.store.setFlag("clockFloor", String(nowMs));
      }
      const maxOutstanding = this.opts.maxOutstandingPerAgent ?? (this.production ? 16 : undefined);
      if (
        maxOutstanding !== undefined &&
        (tx.signerOutstandingAtLeast?.(agentId, maxOutstanding) ??
          (tx.outstanding?.() ?? tx.since(0).filter(isOutstanding)).filter((r) => r.host === agentId).length >= maxOutstanding)
      )
        return { code: "OUTSTANDING_LIMIT", message: "too many unresolved signing operations" } as const;
      if (tx.get(p.nonce)) return { code: "NONCE_REUSED", message: "this nonce was already signed" } as const;
      const history = (policy: ResolvedPolicy, agent?: string) => {
        if (tx.signerMetrics) return { records: [], now: nowMs, metrics: tx.signerMetrics(policy, input, nowMs, agent) };
        const all = policy.assets.some((a) => a.totalBudget !== undefined) || policy.approveNewPayees;
        const records = decisionRecords(tx, all ? 0 : decisionHistoryStart(nowMs, policy.duplicateWindowSeconds))
          .filter((r) => agent === undefined || r.host === agent)
          .map((r) => ({ ...r, url: input.url, ...(r.state === "signed" ? { expiresAt: Number.MAX_SAFE_INTEGER } : {}) }));
        return { records, now: nowMs };
      };
      const d = evaluate(pol, input, history(pol, agentId));
      if (d.action === "deny") return { code: d.code, message: d.message } as const;
      if (d.action === "approve")
        return { code: "APPROVAL_REQUIRED", message: `${d.reason}; the signer has no approver, so the request is refused` } as const;
      if (this.walletPolicy) {
        const cap = evaluate(this.walletPolicy, input, history(this.walletPolicy));
        if (cap.action !== "allow")
          return { code: "OVER_WALLET_BUDGET", message: cap.action === "deny" ? cap.message : cap.reason } as const;
        if (this.opts.conservativeSettlementWindow) {
          const asset = this.walletPolicy.assets.find((a) => a.network === input.network && a.asset === input.asset)!;
          if (settlementWindowExposure(tx, input, nowMs) + BigInt(input.amount) > BigInt(asset.dailyBudget))
            return { code: "OVER_WALLET_BUDGET", message: "possible settlement-window exposure exceeds wallet daily cap" } as const;
        }
      }
      tx.insert({
        id: p.nonce,
        createdAt: nowMs,
        expiresAt: Number(p.validBefore) * 1000,
        state: "signing",
        network: p.network,
        asset: p.asset,
        amount: input.amount,
        payTo: p.to,
        scheme: "exact",
        host: agentId,
        url: `agent:${agentId}`,
        // the facts a chain check needs to find this signature again (the id is the nonce too, kept here as a column of its own)
        nonce: p.nonce,
        payer: p.from,
        validUntil: Number(p.validBefore) * 1000,
      });
      return undefined;
    });
    if (outcome) throw new SignerDenied(outcome.code, outcome.message);
    return epoch;
  }

  /** External deadline and signature validation; caller alone owns financial/audit lifecycle. */
  private async callProvider(p: ReturnType<typeof parseTransferAuthorization>): Promise<`0x${string}`> {
    let signature: `0x${string}`;
    const pending = this.opts.account.signTypedData(p.typedData);
    const timeout = this.opts.providerTimeoutMs ?? (this.production ? 5000 : undefined);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      signature =
        timeout === undefined
          ? await pending
          : await Promise.race([
              pending,
              new Promise<never>((_resolve, reject) => {
                timer = setTimeout(() => reject(new Error("provider deadline exceeded")), timeout);
              }),
            ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (this.production) {
      const { recoverTypedDataAddress } = await import("viem");
      if (
        !/^0x[0-9a-fA-F]{130}$/.test(signature) ||
        (await recoverTypedDataAddress({ ...p.typedData, signature })).toLowerCase() !== this.address.toLowerCase()
      )
        throw new Error("provider returned invalid signature");
    }
    return signature;
  }

  private async signInner(agentId: string, raw: unknown, ctx: RequestContext): Promise<`0x${string}`> {
    const pol = this.policies.get(agentId);
    if (!pol) throw new SignerDenied("UNKNOWN_AGENT", "unknown agent", 401);
    const halted = this.haltedReason();
    if (halted !== undefined) throw new SignerDenied("HALTED", `signing is halted: ${halted}`);

    const p = parseTransferAuthorization(raw);
    if (p.from !== this.address.toLowerCase()) throw new SignerDenied("FROM_MISMATCH", "authorization is not from this signer's address");

    for (const policy of [pol, this.walletPolicy]) {
      const asset = policy?.assets.find((a) => a.network === p.network && a.asset === p.asset);
      if (
        asset?.domainName !== undefined &&
        (p.typedData.domain.name !== asset.domainName || p.typedData.domain.version !== asset.domainVersion)
      )
        throw new SignerDenied("DOMAIN_MISMATCH", "authorization domain does not match the asset registry");
    }
    const nowMs = this.now();
    const nowSec = BigInt(Math.floor(nowMs / 1000));
    if (p.validBefore <= nowSec) throw new SignerDenied("EXPIRED", "authorization is already expired");
    const skew = BigInt(this.opts.maxValidAfterSkewSeconds ?? 60);
    if (p.validAfter > nowSec + skew) throw new SignerDenied("VALID_AFTER_FUTURE", "validAfter is too far in the future");
    if (p.validAfter >= p.validBefore) throw new SignerDenied("TIMEOUT_INVALID", "authorization validity interval is empty");
    const validitySeconds = Number(p.validBefore - nowSec);

    const input: PaymentInput = {
      url: "https://signer.invalid/",
      network: p.network,
      asset: p.asset,
      amount: p.value.toString(),
      payTo: p.to,
      scheme: "exact",
      maxTimeoutSeconds: validitySeconds,
    };

    const epoch = this.reserveAuthorization(agentId, pol, p, input, nowMs);

    const detail = {
      ...ctx,
      agent: agentId,
      nonce: p.nonce,
      to: p.to,
      asset: p.asset,
      network: p.network,
      amount: input.amount,
      validBefore: p.validBefore.toString(),
    };
    // Write-ahead: the intent is on disk before the key is used. If it cannot be written nothing is signed, so the
    // reservation made above is given back.
    try {
      this.appendAudit("sign_authorized", detail);
    } catch {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      throw new SignerDenied("AUDIT_UNAVAILABLE", "the audit log cannot be written, so nothing is signed", 503);
    }

    // The audit callback, stop file or another process may have halted us during the write-ahead operation.
    const stoppedBeforeKey = this.haltedReason();
    if (
      stoppedBeforeKey !== undefined ||
      this.epoch() !== epoch ||
      !this.profileMatches() ||
      this.store.getFlag("walletPolicyFingerprint") !== this.walletFingerprint
    ) {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      throw new SignerDenied("HALTED", `signing is halted: ${stoppedBeforeKey}`);
    }

    if (this.production && BigInt(Math.floor(this.now() / 1000)) >= p.validBefore) {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      throw new SignerDenied("EXPIRED", "authorization expired before key invocation");
    }

    let signature: `0x${string}`;
    try {
      signature = await this.callProvider(p);
    } catch (e) {
      const ambiguous =
        (this.opts.keyProtection === "external" || this.opts.providerTimeoutMs !== undefined) && !(e instanceof DefinitelyNotSignedError);
      this.store.atomically((tx) => tx.update(p.nonce, { state: ambiguous ? "ambiguous" : "failed" }));
      try {
        this.appendAudit("sign_error", {
          agent: agentId,
          nonce: p.nonce,
          outcome: ambiguous ? "ambiguous" : "not_signed",
        });
      } catch {
        /* the denial below is what matters */
      }
      throw new SignerDenied("SIGN_ERROR", "signing failed", 500);
    }
    // The signature exists and is counted against the budget. Failing to log the confirmation must not discard it
    // (the caller would never learn what was signed), but nothing more is signed until a human has looked.
    this.store.atomically((tx) => tx.update(p.nonce, { state: nowMs <= this.now() - 86_400_000 ? "ambiguous" : "signed" }));
    const stoppedDuringKey = this.haltedReason();
    const stale =
      this.epoch() !== epoch || !this.profileMatches() || this.store.getFlag("walletPolicyFingerprint") !== this.walletFingerprint;
    let confirmationWritten = false;
    try {
      this.appendAudit("signed", detail);
      confirmationWritten = true;
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      this.latchHalt(`audit log unwritable (${err.message.slice(0, 120)}); resume after fixing it`);
      try {
        (this.opts.onAuditFailure ?? ((x) => console.error(`signer: ${x.message}`)))(err);
      } catch {
        /* keep going */
      }
    }
    // A provider may be asynchronous (KMS/HSM). The signature cannot be undone, but it need not leave the signer.
    // Preserve the existing post-sign audit-failure contract: a failure in confirmation alone returns that signature
    // and halts subsequent requests. An independently observed halt, however, withholds the in-flight signature.
    const stopped = stoppedDuringKey ?? (confirmationWritten ? this.haltedReason() : undefined);
    if (this.production && !confirmationWritten)
      throw new SignerDenied("AUDIT_UNAVAILABLE", "signature withheld: audit confirmation unavailable", 503);
    if (stopped !== undefined || stale || !this.profileMatches() || (confirmationWritten && this.epoch() !== epoch))
      throw new SignerDenied("HALTED", `signing is halted: ${stopped ?? "stale signing epoch"}`);
    if (this.production && BigInt(Math.floor(this.now() / 1000)) >= p.validBefore)
      throw new SignerDenied("EXPIRED", "authorization expired before delivery; liability retained");
    return signature;
  }
}
