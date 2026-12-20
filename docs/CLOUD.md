# SpendGuard Cloud client

The optional `@petrik0982/agent-spend-guard/cloud` entry point pairs a running agent with SpendGuard Cloud and reports presence. It does not participate in payment decisions.

## Enrollment

Create an agent in the Cloud workspace, then generate a one-time enrollment token as an organization administrator. Pass that token to the agent process through a secret manager or environment variable; do not put it in source control, browser code, support messages, or logs.

```ts
import { SpendGuardCloudClient } from "@petrik0982/agent-spend-guard/cloud";

const cloud = new SpendGuardCloudClient({
  url: process.env.SPENDGUARD_CLOUD_URL!,
  enrollmentToken: process.env.SPENDGUARD_ENROLLMENT_TOKEN,
  credentialPath: "./data/cloud-credential.json",
});

const enrolled = await cloud.enroll();
// Keep enrolled.agentId and enrolled.heartbeatIntervalSeconds as non-secret metadata.
```

Enrollment redeems the one-time token at `POST /api/agents/enroll`. The returned gateway credential is written atomically to the credential path with mode `0600`; an existing file is never overwritten. Keep this file on the agent host and back it up only through an appropriately protected secret-storage process.

## Heartbeat

```ts
const stopHeartbeat = cloud.startHeartbeat(
  { version: "0.1.0", runtime_status: "running" },
  enrolled.heartbeatIntervalSeconds,
  (error) => {
    // Send a redacted operational alert; do not print credentials or request headers.
    console.error("SpendGuard Cloud heartbeat failed:", error.message);
  },
);

// During graceful shutdown:
stopHeartbeat();
```

The client sends only the agent software version and runtime status to `POST /api/agents/heartbeat`. Heartbeats do not contain policies, balances, transaction history, wallet addresses, private keys, seed phrases, signer material, or payment payloads. The Cloud connection is observational: SpendGuard Guard and Signer continue enforcing locally.

Remote Cloud URLs must use HTTPS. Plain HTTP is permitted only for localhost development. Requests have a bounded timeout, reject redirects, and cap response size. If the credential file is missing or has group/other permissions, heartbeat fails closed.

## Operational notes

- Store the one-time enrollment token in a secret manager and remove it from the process environment after enrollment where practical.
- Restrict access to the credential file and its parent directory to the agent service account.
- Do not paste either token into logs, tickets, chat, or browser developer tools.
- To revoke the agent, disable it in the Cloud workspace; to rotate a credential, use the Cloud gateway-token rotation flow and securely replace the local credential file under an operator-controlled procedure.
- The Cloud client is opt-in. It is not started automatically by constructing `SpendGuard`; the application explicitly creates the client and starts/stops heartbeats.
