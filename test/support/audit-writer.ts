// Child process for the crash test: appends entries as fast as it can and reports each one only AFTER append() returned,
// so the parent knows exactly which entries were acknowledged before it killed us.
import { AuditLog } from "../../src/audit.js";

const [path, maxBytes] = process.argv.slice(2);
const log = new AuditLog({ path: path as string, ...(maxBytes ? { maxBytes: Number(maxBytes) } : {}) });
process.stdout.write("ready\n");
for (let i = 0; ; i++) {
  const e = log.append("payment_reserved", { i, pad: "x".repeat(i % 700) });
  process.stdout.write(`ack ${e.seq}\n`);
}
