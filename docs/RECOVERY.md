# Offline signer recovery and rollback fencing

This procedure is for the durable strict-profile signer, not active backup of a running service. Stop new traffic,
halt via the authenticated admin route and confirm readiness is false. Drain/stop **every** process using the
ledger, including key operations whose outcomes may be unknown; they remain charged. Never remove a stale audit
lock automatically. Keep the original audit key and policy separately; neither is exported by the recovery tool.

Build the package. Set ASG_RECOVERY_AUDIT_KEY from an approved secret manager or hidden interactive input, not a
literal command or shell history. Set ASG_ALL_SIGNERS_STOPPED=yes only after confirming the maintenance window.
Create a new target directory (must not exist):

```sh
npm run build
node tools/recovery.mjs backup /path/to/ledger.db /path/to/audit.jsonl /safe/new-backup > /independent/location/anchor.json
```

The tool uses SQLite VACUUM INTO (includes committed WAL data), checks database integrity, validates the projected
signed/settled totals against source rows, verifies the full keyed audit from genesis and requires exact DB and
audit tip equality. It copies all rotated segments and fsyncs files/directories. The manifest records the exact
wallet, checkpoint and each file's SHA-256. Retain the printed anchor via a different trusted host/storage channel.
A backup without the separately authenticated latest checkpoint can be rolled back together with its ledger and
audit: no software on the rolled-back machine can prove otherwise.

Continuously retain the **latest observed** audit checkpoint externally while running (seq/hash from a trusted
collector; not a file copied out of the old backup). Stop all signers and preserve the most recent available
ledger/WAL and audit files in an incident. Restore only to a new directory:

```sh
node tools/recovery.mjs restore /safe/new-backup /safe/new-restore /independent/location/anchor.json /independent/location/latest-head.json
```

The latest-head JSON has seq and hash. It must be independently retained and exactly match the anchor head.
If the backup predates the latest proven head, the tool rejects it. Do not replace that latest head with an older
one or remove unknown liabilities to get a green restore. Recover the newer ledger/audit or reconcile against
independently established external evidence with the wallet stopped (or rotate to a distinct wallet).
If evidence is missing, keep halted, do not restart signing against the old wallet.

A successful restore preserves the production profile, halt flag, epoch, nonce history and budgets. Configure
the strict signer to use the restored paths and independently supplied auditCheckpoint; start while halted.
Check address, policy, counters, audit tip and mTLS readiness. Only after operator review of unknown signatures
and external evidence should an authenticated admin resume. Never start a second live copy of the same wallet
with an independent ledger. Operational deployment supplies independently authenticated storage and monitoring;
this tool never creates, uploads, or accesses AWS keys.

Acceptance evidence: complete loss of disposable source files (including rotated audit segments) followed by restoration; retained nonce and
financial refusal; stale-head rejection, wrong HMAC key, truncated bytes, altered manifest, projection drift,
destination overwrite refusal, and actual SQLite FULL from a constrained SQLite page limit. Existing SIGKILL
provider-entry and audit tests remain. This is not a physical power-loss experiment. It does not restore missing
post-backup source events or claim zero RPO on an asynchronous backup; exact newest trusted state is required to
resume the same wallet. Measure backup/restore time and verify actual storage and access policy on staging.

P9 adds an isolated measured drill (`ASG_RECOVERY_ROWS=1000000 node tools/recovery-drill.mjs`, after build).
It accepts no existing ledger path, uses disposable fixture keys, and refuses the stale independently
held head before removing the active fixture directory. For physical storage testing, use a separately
authorized throwaway staging host with an operator-approved fault method, versioned backups and
externally retained latest checkpoint. Do not simulate faults on a real production disk. Record actual
time to verified halted state, time to approved service resumption, and unrecoverable post-checkpoint
events separately. See [scale acceptance](AUDIT3-SCALING.md).
