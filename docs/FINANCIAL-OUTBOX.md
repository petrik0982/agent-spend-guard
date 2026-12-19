# P13 transactional financial outbox

Opt in on the durable SQLite store, before starting the guard/signer:

```ts
const outbox = store.financialOutbox();
const stream = outbox.enable(); // retain stream ID with independent baseline
// In the operator's separate collector loop:
await outbox.deliver(async (batch) => {
  // Transport to a trusted, independently stored sink. It must commit all events
  // and deduplicate by (stream, seq), rejecting different payloads at the same ID.
  return await commitToIndependentCollector(batch);
});
```

SQLite triggers enqueue the source row insert/update/delete and halt/epoch transitions in the
same transaction. An enqueue failure aborts that transaction; rollback cannot create an orphan
transition, and committed transitions survive process restart. Atomic amounts remain strings.
No request URLs, raw signatures, tokens, or halt reasons are recorded. The exact prefix digest
binds delivery acknowledgements. Lost response => same batch retried, not a new event. Later rows
can commit during delivery. Stale acknowledgements are rejected. Acknowledged rows are deleted
atomically with the cursor; pending rows are never aged out. Monitor pending count/age, free disk
and sink health; halt manually if delivery is stale. Use a single delivery worker per ledger.

This is a **separate opt-in financial transition stream**, not a replacement or asynchronous bypass
for the existing keyed JSONL intent/confirmation or strict audit checkpoint. It does not include
all semantic denial events, reconstruct a historical pre-enable ledger, or supply an external
collector implementation. Existing provider/audit failure semantics are unchanged. Keep an
independent baseline and high-water mark; on restored/rolled-back ledgers compare stream, sequence,
and content with that collector before admitting work. A local hash is not authentication;
use mutually authenticated transport, independently retained receipt/checkpoint, and storage access
controls. A filesystem/host compromise or simultaneous rollback of all evidence remains a risk.
Full staging cutover and external delivery acceptance are open.
