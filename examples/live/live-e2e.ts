/**
 * Live end-to-end check on Base Sepolia (testnet USDC). One process:
 *   - starts a real x402 resource server (@x402/express) that uses the public testnet facilitator,
 *   - runs an agent with Spend Guard and the real EVM "exact" scheme against it,
 *   - proves the outcome on-chain by reading the agent's USDC balance before and after.
 *
 *   docker compose run --rm live        (needs .env with AGENT_PRIVATE_KEY, funded with testnet USDC)
 *
 * Testnet only. Exit code 0 = every expectation held.
 */
import express from "express";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsKmsAccount, SignerService, sha256Hex, parseTransferAuthorization, type SignerOptions } from "../../src/signer/index.js";
import { snapshot, TESTNET_CAP, TESTNET_NETWORK, TESTNET_USDC, type Snapshot } from "./testnet-proof.js";
import { saveScenario, finishScenario, writeOnce } from "./testnet-checkpoint.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { awsKmsCli } from "./aws-kms-cli.js";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme as ExactEvmServerScheme } from "@x402/evm/exact/server";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { toClientEvmSigner } from "@x402/evm";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { createPublicClient, formatUnits, http, parseAbi } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { AuditLog, RemoteSignerError, SpendGuard, createRemoteSigner, usdc } from "../../src/index.js";

const NETWORK = TESTNET_NETWORK;
const USDC = TESTNET_USDC;
const qualify = process.env.ASG_TESTNET_QUALIFY === "yes";
const started = new Date().toISOString();
const key = process.env.AGENT_PRIVATE_KEY as `0x${string}` | undefined;
const signerUrl = process.env.SIGNER_URL;
const signerToken = process.env.SIGNER_TOKEN;
const kmsArn = process.env.KMS_KEY_ARN;
if (!signerUrl && !key && !kmsArn)
  throw new Error("Set AGENT_PRIVATE_KEY (testnet key in .env) or SIGNER_URL + SIGNER_TOKEN (remote signer)");
if (
  kmsArn &&
  (key ||
    signerUrl ||
    process.env.ASG_KMS_TESTNET_ONLY !== "yes" ||
    !process.env.KMS_EXPECTED_ADDRESS ||
    !process.env.RECEIVER_ADDRESS ||
    !process.env.RPC_URL)
)
  throw new Error(
    "KMS live acceptance requires only KMS_KEY_ARN, pinned KMS_EXPECTED_ADDRESS, ASG_KMS_TESTNET_ONLY=yes, explicit receiver and Base Sepolia RPC; no plaintext key or remote URL",
  );
const receiver = process.env.RECEIVER_ADDRESS ?? "0x000000000000000000000000000000000000dEaD";
const facilitatorUrl = process.env.FACILITATOR_URL ?? "https://x402.org/facilitator";
const port = Number(process.env.LIVE_PORT ?? 4021);
let candidate: string | undefined;
const finalityTimeoutMs = Number(process.env.ASG_FINALITY_TIMEOUT_MS ?? 1_800_000);
if (qualify) {
  assert.ok(
    kmsArn && /^0x[0-9a-fA-F]{40}$/.test(receiver) && !/^0x0{40}$/.test(receiver),
    "qualification requires KMS and an explicit receiver",
  );
  assert.notEqual(receiver.toLowerCase(), process.env.KMS_EXPECTED_ADDRESS?.toLowerCase(), "receiver must differ from payer");
  assert.ok(process.env.ASG_TESTNET_STATE_DIR, "set a NEW private ASG_TESTNET_STATE_DIR");
  assert.ok(
    new URL(process.env.RPC_URL!).protocol === "https:" && new URL(facilitatorUrl).protocol === "https:",
    "qualification requires HTTPS endpoints",
  );
  assert.ok(
    Number.isSafeInteger(finalityTimeoutMs) && finalityTimeoutMs >= 60_000 && finalityTimeoutMs <= 3_600_000,
    "finality timeout out of bounds",
  );
  candidate = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  assert.equal(
    execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], { encoding: "utf8" }).trim(),
    "",
    "qualify a clean tracked source tree",
  );
}

const pub = createPublicClient({ chain: baseSepolia, transport: http(process.env.RPC_URL) });
// Remote mode: this process holds NO key. It only has a URL and a token; the signer service holds the key.
const remote = signerUrl ? await createRemoteSigner({ url: signerUrl, token: signerToken ?? "" }) : undefined;
const account = key ? privateKeyToAccount(key) : undefined;
let kmsStore: SqliteStore | undefined;
let kmsDir: string | undefined;
let kmsSigner: SignerService | undefined;
let kmsAuditKey: string | undefined;
let kmsOptions: Omit<SignerOptions, "store"> | undefined;
let guardStore: SqliteStore | undefined;
let providerCalls = 0;
let firstAuth: ReturnType<typeof parseTransferAuthorization>["typedData"] | undefined;
const refusedChecks: string[] = [];
let beforeProof: Snapshot | undefined;
if (kmsArn) {
  if ((await pub.getChainId()) !== 84532) throw new Error("KMS acceptance RPC is not Base Sepolia");
  const client = awsKmsCli();
  const external = await createAwsKmsAccount(
    {
      ...client,
      sign: (args) => {
        providerCalls++;
        return client.sign(args);
      },
    },
    kmsArn,
    process.env.KMS_EXPECTED_ADDRESS as `0x${string}`,
  );
  if (qualify) {
    kmsDir = process.env.ASG_TESTNET_STATE_DIR!;
    mkdirSync(kmsDir, { mode: 0o700 }); // refuses existing run; never reset a previous ledger
    console.log("Private qualification directory:", kmsDir);
  } else kmsDir = mkdtempSync(join(tmpdir(), "asg-kms-testnet-"));
  kmsStore = new SqliteStore(join(kmsDir, "ledger.db"));
  const policy = {
    assets: [
      {
        network: NETWORK,
        asset: USDC,
        symbol: "USDC",
        decimals: 6,
        maxPerPayment: "1000",
        dailyBudget: qualify ? String(TESTNET_CAP) : "3000",
        totalBudget: qualify ? String(TESTNET_CAP) : "3000",
        domainName: "USDC",
        domainVersion: "2",
      },
    ],
    allowedPayTo: [receiver],
  };
  kmsAuditKey = randomBytes(32).toString("hex");
  if (qualify) writeFileSync(join(kmsDir, "audit-key"), kmsAuditKey, { mode: 0o600, flag: "wx" });
  kmsOptions = {
    account: external,
    production: true,
    keyProtection: "external",
    auditPath: join(kmsDir, "signer-audit.jsonl"),
    auditKey: kmsAuditKey,
    walletPolicy: policy,
    agents: { live: { tokenSha256: sha256Hex(randomBytes(32).toString("hex")), policy } },
    adminTokenSha256: sha256Hex(randomBytes(32).toString("hex")),
    providerTimeoutMs: 12_000,
  };
  kmsSigner = new SignerService({ ...kmsOptions, store: kmsStore });
  if (qualify) guardStore = new SqliteStore(join(kmsDir, "guard.db"));
}
const agentAddress = (remote?.address ?? kmsSigner?.address ?? account?.address) as `0x${string}`;
console.log(
  remote
    ? `mode: REMOTE SIGNER at ${signerUrl} (no private key in this process)`
    : kmsSigner
      ? "mode: real AWS KMS via strict signer (in-process test harness)"
      : "mode: local key in this process",
);
const balanceOf = async () =>
  pub.readContract({
    address: USDC,
    abi: parseAbi(["function balanceOf(address) view returns (uint256)"]),
    functionName: "balanceOf",
    args: [agentAddress],
  });

let failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
  if (!ok) {
    if (qualify) throw new Error("qualification scenario failed: " + name);
    failed++;
  }
};

// ---- real resource server ---------------------------------------------------
const app = express();
const resourceServer = new x402ResourceServer(new HTTPFacilitatorClient({ url: facilitatorUrl })).register(
  NETWORK,
  new ExactEvmServerScheme(),
);
app.use(
  paymentMiddleware(
    {
      "GET /cheap": { accepts: [{ scheme: "exact", price: "$0.001", network: NETWORK, payTo: receiver }], description: "cheap resource" },
      "GET /pricey": {
        accepts: [{ scheme: "exact", price: "$0.50", network: NETWORK, payTo: receiver }],
        description: "expensive resource",
      },
    },
    resourceServer,
  ),
);
app.get("/cheap", (_q, r) => void r.json({ ok: true, what: "cheap" }));
app.get("/pricey", (_q, r) => void r.json({ ok: true, what: "pricey" }));
const server = app.listen(port, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const base = `http://127.0.0.1:${port}`;

// ---- agent with the guard -----------------------------------------------------
const signer =
  remote ??
  toClientEvmSigner(
    kmsSigner
      ? {
          address: kmsSigner.address,
          signTypedData: (data) => {
            if (qualify && !firstAuth) firstAuth = parseTransferAuthorization(data).typedData;
            return kmsSigner!.signTypedData("live", data);
          },
        }
      : account!,
    pub,
  );
const client = new x402Client().register(NETWORK, new ExactEvmScheme(signer));
const approvals: string[] = [];
const auditPath = kmsDir ? join(kmsDir, "guard-audit.jsonl") : "./data/live-audit.jsonl";
const duplicateSeconds = kmsSigner ? 30 : 3;
const guard = new SpendGuard({
  policy: {
    assets: [
      {
        network: NETWORK,
        asset: USDC,
        symbol: "USDC",
        decimals: 6,
        maxPerPayment: usdc("1"),
        dailyBudget: usdc("1"),
        approvalAbove: usdc("0.10"),
      },
    ],
    allowInsecureLocalhost: true,
    allowedHosts: ["127.0.0.1"],
    allowedPayTo: [receiver],
    duplicateWindowSeconds: duplicateSeconds,
  },
  auditPath,
  ...(guardStore && kmsAuditKey ? { store: guardStore, auditKey: kmsAuditKey } : {}),
  approver: (q) => {
    approvals.push(q.display);
    return false;
  }, // no human in this test: always refuse
});
guard.attach(client);
const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
const denied = () => guard.audit.entries.filter((e) => e.event === "payment_denied").map((e) => String(e.data.code));
const settled = () => guard.audit.entries.filter((e) => e.event === "payment_settled");
const firstTx = () => {
  const t = settled()[0]?.data.tx;
  return typeof t === "string" ? t : "none";
};

try {
  if (qualify) {
    beforeProof = await snapshot(pub, agentAddress, receiver as `0x${string}`, "latest");
    writeOnce(
      kmsDir!,
      "started.json",
      JSON.stringify({
        candidate,
        started,
        payer: agentAddress,
        receiver,
        before: {
          number: String(beforeProof.number),
          hash: beforeProof.hash,
          payerBalance: String(beforeProof.payerBalance),
          receiverBalance: String(beforeProof.receiverBalance),
        },
      }) + "\n",
    );
  }
  const before = beforeProof?.payerBalance ?? (await balanceOf());
  console.log(`agent ${agentAddress}\nUSDC before: ${formatUnits(before, 6)}\n`);
  if (before < 10_000n) throw new Error("agent needs at least 0.01 testnet USDC (https://faucet.circle.com, Base Sepolia)");

  // 1. fair purchase
  const r1 = await pay(`${base}/cheap`);
  check("1. cheap resource is paid and delivered", r1.status === 200 && settled().length === 1, `status ${r1.status}, tx ${firstTx()}`);

  // 2. immediate repeat looks like a loop
  let loopBlocked = false;
  try {
    await pay(`${base}/cheap`);
  } catch (e) {
    loopBlocked = /DUPLICATE/.test(String(e));
  }
  check("2. immediate identical repeat is blocked as a loop", loopBlocked);

  if (qualify) {
    assert.ok(kmsSigner && kmsStore && kmsOptions && kmsDir && firstAuth, "first actual authorization");
    assert.equal(providerCalls, 1);
    assert.equal(failed, 0, "first payment must settle before negative probes");
    const auth = firstAuth;
    const fresh = () => {
      const now = BigInt(Math.floor(Date.now() / 1000));
      return {
        ...auth,
        message: { ...auth.message, nonce: `0x${randomBytes(32).toString("hex")}`, validAfter: now - 1n, validBefore: now + 60n },
      };
    };
    const refuse = async (raw: unknown, code: string) => {
      const n = providerCalls;
      await assert.rejects(kmsSigner!.signTypedData("live", raw), { code });
      assert.equal(providerCalls, n, "refusal must precede KMS");
      refusedChecks.push(code);
    };
    await refuse(auth, "NONCE_REUSED");
    const wrongRecipient = fresh();
    // The zero address is deliberately outside the allow-list; the request MUST NOT reach KMS.
    await refuse(
      { ...wrongRecipient, message: { ...wrongRecipient.message, to: "0x0000000000000000000000000000000000000000" } },
      "PAYEE_NOT_ALLOWED",
    );
    const wrongAmount = fresh();
    await refuse({ ...wrongAmount, message: { ...wrongAmount.message, value: 1001n } }, "OVER_PER_PAYMENT");
    const wrongDomain = fresh();
    await refuse({ ...wrongDomain, domain: { ...wrongDomain.domain, name: "untrusted-domain" } }, "DOMAIN_MISMATCH");
    const expired = fresh();
    await refuse({ ...expired, message: { ...expired.message, validBefore: expired.message.validAfter } }, "EXPIRED");
    kmsSigner.halt("testnet restart");
    const checkpoint = kmsSigner.audit.head;
    kmsStore.close();
    kmsStore = new SqliteStore(join(kmsDir, "ledger.db"));
    kmsSigner = new SignerService({ ...kmsOptions, store: kmsStore, auditCheckpoint: checkpoint });
    await refuse(fresh(), "HALTED");
    kmsSigner.resume();
    const renewed = fresh();
    await refuse({ ...renewed, message: { ...renewed.message, nonce: auth.message.nonce } }, "NONCE_REUSED");
  }

  // 3. after the window, a legitimate repeat works
  await new Promise((r) => setTimeout(r, duplicateSeconds * 1000 + 500));
  const r3 = await pay(`${base}/cheap`);
  check("3. same call after the window is allowed", r3.status === 200 && settled().length === 2);

  // 4. expensive resource needs a human; the test approver refuses
  let priceyBlocked = false;
  try {
    await pay(`${base}/pricey`);
  } catch (e) {
    priceyBlocked = /APPROVAL_DENIED/.test(String(e));
  }
  check("4. $0.50 payment is held for approval and refused", priceyBlocked && approvals.length === 1, approvals[0] ?? "");

  // 5. hammering with 15 calls: loop control must hold the spend to a couple of payments at most
  const burst = await Promise.allSettled(Array.from({ length: 15 }, () => pay(`${base}/cheap`)));
  const burstPaid = burst.filter((x) => x.status === "fulfilled" && x.value.status === 200).length;
  check("5. 15 rapid calls do not become 15 payments", burstPaid <= (qualify ? 0 : 1), `${burstPaid} paid`);
  if (qualify) {
    assert.ok(kmsSigner && firstAuth);
    assert.equal(
      burst.filter((r) => r.status === "rejected" && /DUPLICATE/.test(String(r.reason))).length,
      15,
      "all burst calls must be denied by the guard",
    );
    const n = providerCalls;
    const now = BigInt(Math.floor(Date.now() / 1000));
    await assert.rejects(
      kmsSigner.signTypedData("live", {
        ...firstAuth,
        message: { ...firstAuth.message, nonce: `0x${randomBytes(32).toString("hex")}`, validAfter: now - 1n, validBefore: now + 60n },
      }),
      { code: "OVER_DAILY_BUDGET" },
    );
    assert.equal(providerCalls, n, "exhausted budget must not call KMS");
    refusedChecks.push("OVER_DAILY_BUDGET");
  }

  // ---- remote-signer only: what can an attacker do who has stolen the agent's token? ------
  const simToken = process.env.SIGNER_TOKEN_SIM;
  if (remote && signerUrl && simToken) {
    const thief = await createRemoteSigner({ url: signerUrl, token: simToken });
    const nowS = Math.floor(Date.now() / 1000);
    const domain = { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC };
    const authTypes = {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    };
    const nonce = () => `0x${[...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
    const auth = (to: string, value: bigint) => ({
      domain,
      types: authTypes,
      primaryType: "TransferWithAuthorization",
      message: { from: thief.address, to, value, validAfter: BigInt(nowS - 60), validBefore: BigInt(nowS + 60), nonce: nonce() },
    });
    const refused = async (fn: () => Promise<unknown>) => {
      try {
        await fn();
        return undefined;
      } catch (e) {
        return e instanceof RemoteSignerError ? e.code : "OTHER";
      }
    };

    const permit = await refused(() =>
      thief.signTypedData({
        domain,
        types: {
          Permit: [
            { name: "owner", type: "address" },
            { name: "spender", type: "address" },
            { name: "value", type: "uint256" },
            { name: "nonce", type: "uint256" },
            { name: "deadline", type: "uint256" },
          ],
        },
        primaryType: "Permit",
        message: {
          owner: thief.address,
          spender: "0xbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdb",
          value: 2n ** 256n - 1n,
          nonce: 0n,
          deadline: BigInt(nowS + 3600),
        },
      }),
    );
    check("8. stolen token cannot get an unlimited-spend Permit signed", permit === "TYPE_NOT_ALLOWED", String(permit));
    const toAttacker = await refused(() => thief.signTypedData(auth("0xbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdb", 1000n)));
    check("9. stolen token cannot send to an address outside the allow-list", toAttacker === "PAYEE_NOT_ALLOWED", String(toAttacker));
    const tooBig = await refused(() => thief.signTypedData(auth(receiver, 1_000_000n)));
    check("10. stolen token cannot exceed the per-payment cap", tooBig === "OVER_PER_PAYMENT", String(tooBig));
    let signed = 0;
    for (let i = 0; i < 30; i++) if ((await refused(() => thief.signTypedData(auth(receiver, 10_000n)))) === undefined) signed++;
    check(
      "11. 30 valid requests with a stolen token yield at most the $0.05 budget",
      signed <= 5,
      `${signed} signatures, $${formatUnits(BigInt(signed) * 10_000n, 6)}`,
    );
  }

  // ---- proof ---------------------------------------------------------------
  if (qualify) {
    assert.equal(failed, 0, "scenario checks must pass before evidence collection");
    assert.ok(kmsStore && kmsSigner && kmsDir && kmsAuditKey && guardStore && beforeProof);
    const signed = kmsStore.atomically((tx) => tx.since(0));
    const guardRows = guardStore.atomically((tx) => tx.since(0).filter((r) => r.state !== "failed"));
    assert.ok(candidate && kmsArn);
    kmsSigner.halt("testnet qualification complete");
    guard.halt("testnet qualification complete");
    saveScenario(kmsDir, {
      candidate,
      started,
      keyArnSha256: sha256Hex(kmsArn),
      payer: agentAddress,
      receiver: receiver as `0x${string}`,
      before: beforeProof,
      signed,
      guard: guardRows,
      providerCalls,
      refusedChecks,
      signerHead: kmsSigner.audit.head,
      guardHead: guard.audit.head,
    });
    console.log("Scenario checkpoint written. If finality is interrupted, use npm run live:resume; never pay again.");
    const report = await finishScenario(kmsDir, candidate, pub, finalityTimeoutMs);
    console.log(JSON.stringify(report, null, 2));
  } else {
    await new Promise((r) => setTimeout(r, 4000)); // let settlement land on-chain
    const after = await balanceOf();
    const spentOnChain = before - after;
    const spentByGuardBooks = settled().reduce((s, e) => s + BigInt(String(e.data.amount)), 0n);
    console.log(
      `\nUSDC after: ${formatUnits(after, 6)}   spent on-chain: ${formatUnits(spentOnChain, 6)}   guard's books: ${formatUnits(spentByGuardBooks, 6)}`,
    );
    check(
      "6. on-chain spend equals what the guard recorded",
      spentOnChain === spentByGuardBooks,
      `${spentOnChain} vs ${spentByGuardBooks}`,
    );
    check("7. audit chain verifies", AuditLog.verifyFile(auditPath).ok === true);
    if (kmsStore && kmsSigner && kmsDir && kmsAuditKey) {
      const charged = kmsStore.atomically((tx) =>
        tx.since(0).filter((r) => ["signing", "ambiguous", "signed", "settled"].includes(r.state)),
      );
      const exposure = charged.reduce((total, r) => total + BigInt(r.amount), 0n);
      check("KMS: persisted exposure covers chain debits and respects lifetime cap", exposure >= spentOnChain && exposure <= 3000n);
      let used = 0n;
      for (const r of charged) {
        if (!r.nonce) throw new Error("persisted KMS liability lacks nonce");
        if (
          await pub.readContract({
            address: USDC,
            abi: parseAbi(["function authorizationState(address authorizer, bytes32 nonce) view returns (bool)"]),
            functionName: "authorizationState",
            args: [agentAddress, r.nonce as `0x${string}`],
          })
        )
          used += BigInt(r.amount);
      }
      check("KMS: on-chain authorization states agree with observed debits", used === spentOnChain);
      check(
        "KMS: keyed signer audit verifies against head",
        AuditLog.verifyRotated(join(kmsDir, "signer-audit.jsonl"), { key: kmsAuditKey, head: kmsSigner.audit.head }).ok,
      );
    }
  }
  console.log("\ndenied codes:", denied().join(", "));
  console.log(guard.stats());
} catch (e) {
  console.error("\nERROR:", e instanceof Error ? e.message.replace(/https?:\/\/\S+/g, "[endpoint]") : "unexpected error");
  failed++;
} finally {
  server.close();
  guardStore?.close();
  kmsStore?.close();
  if (!qualify && kmsDir && failed === 0 && process.env.ASG_KEEP_KMS_EVIDENCE !== "yes") rmSync(kmsDir, { recursive: true, force: true });
  else if (kmsDir) console.log("KMS acceptance evidence:", kmsDir);
}
console.log(failed === 0 ? "\nALL LIVE CHECKS PASSED" : `\n${failed} CHECK(S) FAILED`);
process.exit(failed === 0 ? 0 : 1);
