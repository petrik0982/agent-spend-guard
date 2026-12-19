// Offline operator command. Never print the audit secret. The returned anchor must be saved independently of the backup.
import { readFileSync } from "node:fs";
import { createSignerBackup, restoreSignerBackup } from "../dist/signer/recovery.js";
const [command, ...args] = process.argv.slice(2);
const key = process.env.ASG_RECOVERY_AUDIT_KEY;
if (!key || process.env.ASG_ALL_SIGNERS_STOPPED !== "yes")
  throw new Error("Set ASG_RECOVERY_AUDIT_KEY and explicitly confirm ASG_ALL_SIGNERS_STOPPED=yes");
if (command === "backup" && args.length === 3) {
  console.log(JSON.stringify(createSignerBackup(...args, key), null, 2));
} else if (command === "restore" && args.length === 4) {
  const [backup, target, anchor, latest] = args;
  restoreSignerBackup(backup, target, JSON.parse(readFileSync(anchor, "utf8")), JSON.parse(readFileSync(latest, "utf8")), key);
  console.log("Restored into a new directory; signer remains halted.");
} else throw new Error("backup LEDGER AUDIT NEW_DIR | restore BACKUP NEW_DIR INDEPENDENT_ANCHOR_JSON LATEST_HEAD_JSON");
