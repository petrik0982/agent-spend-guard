import { SqliteStore } from "../../src/store-sqlite.js";
import { writeSync } from "node:fs";
import { request, typed, signature } from "../specification/fixtures.js";
import { START } from "../specification/signer-model.js";
import { recoverySigner } from "./recovery-fixture.js";

const store = new SqliteStore(process.argv[2]!);
const boundary = process.argv[3] ?? "provider-entered";
function stopAt(event: string) {
  if (boundary !== event) return;
  writeSync(1, event + "\n");
  // Parent kills the disposable child at this exact transition.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
}
const service = recoverySigner(
  store,
  () => {
    stopAt("provider-entered");
    return Promise.resolve(signature);
  },
  (event) => stopAt(event.event),
);
const keepAlive = setInterval(() => {}, 1000);
try {
  await service.signTypedData("a", typed(request(1, { amount: 1 }), START));
} finally {
  clearInterval(keepAlive);
  store.close();
}
