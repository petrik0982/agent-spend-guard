/** A reusable qualification scenario. Only the CLI entry invokes AWS; the same scenario runs against offline crypto fixtures. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { recoverTypedDataAddress, type Hex } from "viem";
import { AuditLog } from "../../src/index.js";
import { createAwsKmsAccount, SignerService, sha256Hex, type AwsKmsApi, type SignerOptions } from "../../src/signer/index.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { AwsKmsCliFailure } from "./aws-kms-cli.js";

export type KmsDrill = "response-loss" | "deadline" | "denied-sign";
type Options = {
  client: AwsKmsApi;
  keyArn: string;
  expectedAddress: Hex;
  directory: string; // caller creates a fresh private directory, never use an existing wallet ledger
  mode: KmsDrill;
  providerTimeoutMs?: number;
};

export async function qualifyKms({ client, keyArn, expectedAddress, directory, mode, providerTimeoutMs = 12_000 }: Options) {
  if (readdirSync(directory).length !== 0) throw new Error("KMS qualification requires a fresh empty evidence directory");
  const started = new Date().toISOString();
  let calls = 0,
    returned = 0,
    phase: "normal" | "drop" | "hold" = "normal";
  let category: string | undefined;
  let release!: () => void;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  const kms = await createAwsKmsAccount(
    {
      ...client,
      sign: async (args) => {
        calls++;
        let result: Awaited<ReturnType<AwsKmsApi["sign"]>>;
        try {
          result = await client.sign(args);
        } catch (error) {
          category = error instanceof AwsKmsCliFailure ? error.category : "unknown";
          throw error;
        }
        returned++;
        if (phase === "drop") throw new Error("synthetic loss AFTER provider returned");
        if (phase === "hold") await held;
        return result;
      },
    },
    keyArn,
    expectedAddress,
  );
  let lastAttempt: Promise<Hex> | undefined;
  const account: SignerOptions["account"] = {
    address: kms.address,
    signTypedData: (data) => (lastAttempt = kms.signTypedData(data)),
  };
  const asset: Hex = `0x${randomBytes(20).toString("hex")}`; // synthetic domain; no token, no broadcast
  const recipient: Hex = `0x${randomBytes(20).toString("hex")}`;
  const limit = mode === "response-loss" ? 2 : 1;
  const policy = {
    assets: [
      {
        network: "eip155:84532",
        asset,
        symbol: "NOT_A_TOKEN",
        decimals: 0,
        maxPerPayment: "1",
        dailyBudget: String(limit),
        totalBudget: String(limit),
        domainName: "ASG KMS acceptance only",
        domainVersion: "1",
      },
    ],
    allowedPayTo: [recipient],
  };
  const ledgerPath = join(directory, "ledger.db");
  const auditPath = join(directory, "audit.jsonl");
  const auditKey = randomBytes(32).toString("hex");
  const opts = {
    account,
    keyProtection: "external",
    production: true,
    agents: { a: { tokenSha256: sha256Hex(randomBytes(32).toString("hex")), policy } },
    walletPolicy: policy,
    adminTokenSha256: sha256Hex(randomBytes(32).toString("hex")),
    auditPath,
    auditKey,
    providerTimeoutMs,
  } satisfies SignerOptions;
  const auth = () => ({
    domain: { name: "ASG KMS acceptance only", version: "1", chainId: 84532, verifyingContract: asset },
    primaryType: "TransferWithAuthorization" as const,
    types: {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    message: {
      from: kms.address,
      to: recipient,
      value: 1n,
      validAfter: BigInt(Math.floor(Date.now() / 1000) - 1),
      validBefore: BigInt(Math.floor(Date.now() / 1000) + 60),
      nonce: `0x${randomBytes(32).toString("hex")}`,
    },
  });
  let store: SqliteStore | undefined = new SqliteStore(ledgerPath);
  let service: SignerService;
  const refuse = async (data: unknown, code: string) => assert.rejects(service.signTypedData("a", data), { code });
  const issued: ReturnType<typeof auth>[] = [];
  const first = auth();
  issued.push(first);
  try {
    service = new SignerService({ ...opts, store });
    if (mode === "denied-sign") {
      await refuse(first, "SIGN_ERROR");
      // A generic transport error is not evidence of a successful IAM drill.
      assert.equal(category, "access-denied", "actual provider response must identify access denied (verify CloudTrail separately)");
      assert.equal(returned, 0);
    } else if (mode === "deadline") {
      phase = "hold";
      await refuse(first, "SIGN_ERROR");
      assert.equal(returned, 1, "provider must have returned before synthetic response delay");
      release();
      assert.ok(lastAttempt);
      const late = await lastAttempt; // prove a valid signature did arrive after the caller's deadline
      assert.equal((await recoverTypedDataAddress({ ...first, signature: late })).toLowerCase(), kms.address.toLowerCase());
    } else {
      const signature = await service.signTypedData("a", first);
      assert.equal((await recoverTypedDataAddress({ ...first, signature })).toLowerCase(), kms.address.toLowerCase());
      phase = "drop";
      const second = auth();
      issued.push(second);
      await refuse(second, "SIGN_ERROR");
      assert.equal(returned, 2, "real provider response must have arrived before simulated loss");
    }
    const expectedStates = mode === "response-loss" ? ["signed", "ambiguous"] : ["ambiguous"];
    const assertLedger = () => {
      assert.deepEqual(
        store!.atomically((tx) => issued.map((data) => tx.get(data.message.nonce)?.state)),
        expectedStates,
      );
      assert.equal(service.stats().wallet?.assets[0]?.outstanding, "1");
      assert.ok(AuditLog.verifyRotated(auditPath, { key: auditKey, head: service.audit.head }).ok);
    };
    assertLedger();
    // Halt, close, then re-open the actual persistent ledger and keyed audit with the same pinned policy.
    service.halt("qualification restart");
    const checkpoint = service.audit.head;
    store.close();
    store = undefined;
    store = new SqliteStore(ledgerPath);
    service = new SignerService({ ...opts, store, auditCheckpoint: checkpoint });
    assert.equal(service.haltedReason(), "qualification restart");
    await refuse(auth(), "HALTED");
    service.resume();
    for (const data of issued) await refuse(data, "NONCE_REUSED");
    await refuse(auth(), "OVER_DAILY_BUDGET");
    assertLedger();
    assert.equal(calls, limit, "denied requests must not invoke KMS again");
    return {
      mode,
      started,
      finished: new Date().toISOString(),
      keyArnSha256: sha256Hex(keyArn),
      publicWallet: kms.address,
      network: "eip155:84532",
      providerInvocations: calls,
      providerResponses: returned,
      ...(category ? { providerFailureCategory: category } : {}),
      persistedStates: expectedStates,
      keyedAuditVerified: true,
      restartVerified: true,
      nonceReplayDenied: true,
      exhaustedBudgetDenied: true,
      broadcastTransactions: 0,
    };
  } finally {
    release(); // avoid retaining a hold even if an earlier assertion fails
    store?.close();
  }
}
