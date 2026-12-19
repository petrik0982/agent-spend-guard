import { SqliteStore } from "../../src/store-sqlite.js";
import { request, typed } from "../specification/fixtures.js";
import { START } from "../specification/signer-model.js";
import { recoverySigner } from "./recovery-fixture.js";

const store = new SqliteStore(process.argv[2]!);
const service = recoverySigner(store, () => {
  // The parent kills us only after key invocation is observable. No real key or signature.
  process.stdout.write("provider-entered\n");
  return new Promise(() => {});
});
const keepAlive = setInterval(() => {}, 1000);
try {
  await service.signTypedData("a", typed(request(1, { amount: 1 }), START));
} finally {
  clearInterval(keepAlive);
  store.close();
}
