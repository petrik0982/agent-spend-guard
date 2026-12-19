import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { assertKeyMayServe, type KeyProtection, type SignerAccount } from "./key-source.js";
import { AuditLog, type AuditOptions } from "../audit.js";
import { formatAtomic } from "../money.js";
import { assertKnownKeys, evaluate, resolvePolicy, type ResolvedPolicy } from "../policy.js";
import { MemoryStore, type SpendStore } from "../store.js";
import type { GuardPolicy, PaymentInput } from "../types.js";
import { parseTransferAuthorization, SignerDenied } from "./typed-data.js";

const DAY_MS = 86_400_000;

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
  return list;
}

export class SignerService {
  readonly audit: AuditLog;
  private store: SpendStore;
  private now: () => number;
  private policies = new Map<string, ResolvedPolicy>();
  private agentTokens = new Map<string, string[]>();
  private roleTokens: Record<AdminRole, string[]>;

  constructor(private opts: SignerOptions) {
    this.store = opts.store ?? new MemoryStore();
    this.now = opts.now ?? Date.now;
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
    const ao: AuditOptions = { now: this.now };
    if (opts.auditPath) ao.path = opts.auditPath;
    if (opts.onAuditEvent) ao.onEvent = opts.onAuditEvent;
    if (opts.auditKey !== undefined) ao.key = opts.auditKey;
    if (opts.auditMaxBytes !== undefined) ao.maxBytes = opts.auditMaxBytes;
    this.audit = new AuditLog(ao);
    const anyPayee = Object.entries(opts.agents)
      .filter(([, a]) => a.allowAnyPayee)
      .map(([id]) => id);
    this.audit.append("signer_started", {
      address: opts.account.address,
      agents: Object.keys(opts.agents),
      anyPayee,
      keyProtection: protection,
      plaintextOnMainnet,
    });
    if (anyPayee.length > 0) {
      console.warn(`warning: agent(s) ${anyPayee.join(", ")} may pay any recipient; only the budget limits a compromised agent.`);
    }
    if (!opts.store) {
      // Budgets, the nonce memory and the rate limit all live in the store. In memory they vanish on restart.
      this.audit.append("ephemeral_store", { note: "no durable store: budgets and nonces are forgotten when this process stops" });
    }
  }

  get address(): `0x${string}` {
    return this.opts.account.address;
  }

  /** Resolve a bearer token to an agent id, or undefined. Checks every agent so timing does not reveal which one matched. */
  authenticateAgent(token: string): string | undefined {
    let found: string | undefined;
    for (const [id, hashes] of this.agentTokens) for (const h of hashes) if (tokenMatches(token, h) && !found) found = id;
    return found;
  }
  /** The admin role this token has, if any. Every hash is compared, so timing does not reveal which role matched. */
  adminRole(token: string): AdminRole | undefined {
    let found: AdminRole | undefined;
    for (const role of ["admin", "halt", "stats"] as const)
      for (const h of this.roleTokens[role]) if (tokenMatches(token, h) && !found) found = role;
    return found;
  }
  isAdmin(token: string): boolean {
    return this.adminRole(token) === "admin";
  }

  haltedReason(): string | undefined {
    const f = this.store.getFlag("halted");
    if (f !== undefined) return f;
    if (this.opts.killSwitchFile && existsSync(this.opts.killSwitchFile)) return `kill switch file ${this.opts.killSwitchFile} exists`;
    return undefined;
  }
  halt(reason = "manual", ctx: RequestContext & { by?: AdminRole } = {}) {
    this.store.setFlag("halted", reason);
    this.audit.append("halted", { reason, ...ctx });
  }
  resume(ctx: RequestContext & { by?: AdminRole } = {}) {
    // Do not reopen signing if the operator cannot record the resume.
    this.audit.append("resumed", { ...ctx });
    this.store.setFlag("halted", undefined);
  }

  stats(agentId?: string) {
    const now = this.now();
    const recs = this.store.atomically((tx) => tx.since(now - DAY_MS).filter((r) => r.createdAt > now - DAY_MS));
    const ids = agentId ? [agentId] : Object.keys(this.opts.agents);
    return {
      address: this.address,
      halted: this.haltedReason(),
      agents: ids.map((id) => {
        const pol = this.policies.get(id);
        return {
          agent: id,
          assets: (pol?.assets ?? []).map((a) => {
            const used = recs
              .filter((r) => r.host === id && r.network === a.network && r.asset.toLowerCase() === a.asset && r.state === "signed")
              .reduce((s, r) => s + BigInt(r.amount), 0n);
            const budget = BigInt(a.dailyBudget);
            return {
              symbol: a.symbol,
              signed24h: formatAtomic(used, a.decimals),
              dailyBudget: formatAtomic(budget, a.decimals),
              remaining24h: formatAtomic(budget > used ? budget - used : 0n, a.decimals),
            };
          }),
        };
      }),
    };
  }

  /** Validate and sign one x402 "exact" authorization for `agentId`. Throws SignerDenied. */
  async signTypedData(agentId: string, raw: unknown, ctx: RequestContext = {}): Promise<`0x${string}`> {
    try {
      return await this.signInner(agentId, raw, ctx);
    } catch (e) {
      if (e instanceof SignerDenied) {
        // A refusal stays a refusal even if it cannot be written down.
        try {
          this.audit.append("sign_denied", { agent: agentId, code: e.code, message: e.message.slice(0, 200), ...ctx });
        } catch {
          /* see above */
        }
      }
      throw e;
    }
  }

  private async signInner(agentId: string, raw: unknown, ctx: RequestContext): Promise<`0x${string}`> {
    const pol = this.policies.get(agentId);
    if (!pol) throw new SignerDenied("UNKNOWN_AGENT", "unknown agent", 401);
    const halted = this.haltedReason();
    if (halted !== undefined) throw new SignerDenied("HALTED", `signing is halted: ${halted}`);

    const p = parseTransferAuthorization(raw);
    if (p.from !== this.address.toLowerCase()) throw new SignerDenied("FROM_MISMATCH", "authorization is not from this signer's address");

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

    const needsAll = pol.assets.some((a) => a.totalBudget !== undefined) || pol.approveNewPayees;
    const outcome = this.store.atomically((tx) => {
      if (tx.get(p.nonce)) return { code: "NONCE_REUSED", message: "this nonce was already signed" } as const;
      const mine = tx
        .since(needsAll ? 0 : nowMs - Math.max(DAY_MS, pol.duplicateWindowSeconds * 1000))
        .filter((r) => r.host === agentId)
        // A signature may be settled any time before validBefore and we cannot see the chain: count it for the whole window.
        // The signer sees no resource URL. Group equivalent requests by agent/asset/payee/amount,
        // not by the synthetic recorded agent URL; this also handles older ledger rows.
        .map((r) => ({ ...r, url: input.url, ...(r.state === "signed" ? { expiresAt: Number.MAX_SAFE_INTEGER } : {}) }));
      const d = evaluate(pol, input, { records: mine, now: nowMs });
      if (d.action === "deny") return { code: d.code, message: d.message } as const;
      if (d.action === "approve")
        return { code: "APPROVAL_REQUIRED", message: `${d.reason}; the signer has no approver, so the request is refused` } as const;
      tx.insert({
        id: p.nonce,
        createdAt: nowMs,
        expiresAt: Number(p.validBefore) * 1000,
        state: "signed",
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
      this.audit.append("sign_authorized", detail);
    } catch {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      throw new SignerDenied("AUDIT_UNAVAILABLE", "the audit log cannot be written, so nothing is signed", 503);
    }

    // The audit callback, stop file or another process may have halted us during the write-ahead operation.
    const stoppedBeforeKey = this.haltedReason();
    if (stoppedBeforeKey !== undefined) {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      throw new SignerDenied("HALTED", `signing is halted: ${stoppedBeforeKey}`);
    }

    let signature: `0x${string}`;
    try {
      signature = await this.opts.account.signTypedData(p.typedData);
    } catch (e) {
      this.store.atomically((tx) => tx.update(p.nonce, { state: "failed" }));
      try {
        this.audit.append("sign_error", {
          agent: agentId,
          nonce: p.nonce,
          error: e instanceof Error ? e.message.slice(0, 200) : "unknown",
        });
      } catch {
        /* the denial below is what matters */
      }
      throw new SignerDenied("SIGN_ERROR", "signing failed", 500);
    }
    // The signature exists and is counted against the budget. Failing to log the confirmation must not discard it
    // (the caller would never learn what was signed), but nothing more is signed until a human has looked.
    const stoppedDuringKey = this.haltedReason();
    let confirmationWritten = false;
    try {
      this.audit.append("signed", detail);
      confirmationWritten = true;
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      this.store.setFlag("halted", `audit log unwritable (${err.message.slice(0, 120)}); resume after fixing it`);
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
    if (stopped !== undefined) throw new SignerDenied("HALTED", `signing is halted: ${stopped}`);
    return signature;
  }
}
