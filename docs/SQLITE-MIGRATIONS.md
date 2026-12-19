# SQLite migration and rollback runbook

| Schema | Migration | Invariant |
| --- | --- | --- |
| 0 | unversioned legacy (or empty) | existing rows are retained |
| 1 | spends and flags | no new budget on opening old file |
| 2 | nonce, payer, expiry, settled totals and known payees | lifetime totals rebuilt from existing settled rows |
| 3 | reserved becomes ambiguous | unknown signature outcome remains charged |
| 4 | exact indexed signer ledger projection | rebuild and check exact string-valued integer totals |

Stop all writers; confirm the wallet is halted; pin the external audit/checkpoint head and export a verified
consistent backup using [recovery](RECOVERY.md), not a copy of the main database file while WAL is active.
Preserve the exact binary and configuration and check available disk space. Upgrade a copy first, check
integrity/projections, reconcile historical nonce and liability counts, and measure migration duration.
Verify the new schema, all budgets, halt and audit state, then upgrade the original with the new binary.
Never edit PRAGMA user_version, discard WAL or restore an old ledger to reset budgets. A newer schema
is refused by older binaries. There is no automatic downgrade; restore only to an isolated destination
with trusted checkpoint and complete post-checkpoint accounting, then obtain separate approval before
resuming. For a crash during migration, leave the original bytes intact and verify before retrying;
SQLite migration transactions are atomic but physical failures must be tested on target infrastructure.

Schema 5 adds an initially inactive transactional financial outbox. A v4 backup remains readable
by the recovery verifier; open the restored copy with the new binary to migrate it. Older software
refuses schema 5. See [financial outbox](FINANCIAL-OUTBOX.md).

Schema 6 rebuilds exact unresolved liability totals from retained signing/ambiguous records and adds a bounded per-agent lookup index. It preserves the v5 outbox stream and cursor. v4–v6 backups remain verifiable with their original schema; upgrade only a stopped, verified copy.
