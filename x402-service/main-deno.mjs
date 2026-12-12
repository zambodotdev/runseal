// Deno Deploy entry for the x402 proof issuance service.
// Same handler as the Node entry (service.mjs); storage is Deno KV
// when available so issuances survive restarts, with an in-memory
// fallback. Deploy: see X402.md (deployctl, project runseal-x402).
//
// Env: X402_FACILITATOR_URL, X402_PUBLIC_URL, REGISTRY_BASE_URL,
// SITE_BASE_URL.

import { createService, MemoryStore, denoKvStore } from "./service.mjs";

let store = new MemoryStore();
try {
  if (typeof Deno !== "undefined" && typeof Deno.openKv === "function") {
    const kv = await Deno.openKv();
    store = denoKvStore(kv);
    console.log("storage: Deno KV");
  }
} catch (e) {
  console.log("storage: in-memory fallback (" + (e && e.message) + ")");
}

const openapiDoc = JSON.parse(await Deno.readTextFile(new URL("./openapi.json", import.meta.url)));
const { handler, config } = createService({ store, openapiDoc });
console.log("facilitator:", config.facilitatorUrl, "| registry:", config.registryUrl);

Deno.serve(handler);
