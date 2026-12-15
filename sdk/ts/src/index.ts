/**
 * Runseal for JavaScript and TypeScript.
 *
 * Seal an agent run into a verifiable AER-1 receipt, and verify any
 * Runseal receipt offline. Byte-compatible with the Python
 * runsealtech package: same canonical JSON, same Ed25519 signature
 * profile, same transparency log, same verdicts and reasons. A
 * receipt sealed here verifies there, and the other way round.
 */
export { __version__ } from "./_version";
export {
  canonicalBytes,
  canonicalBytesAscii,
  merkleRoot,
  objSha256,
  sha256Hex,
} from "./canonical";
export {
  checkValid as ed25519CheckValid,
  generateKeypair,
  keypairFromSeed,
  sign as ed25519Sign,
  Keypair,
} from "./ed25519";
export {
  GENESIS_HASH,
  ISSUER,
  PROVENANCE_CLASS,
  RECEIPT_SCHEMA_VERSION,
  TOOL_NAME,
  TOOL_SCOPE,
  VERIFY_URL,
  Receipt,
  RunRecord,
  SealOptions,
  TransparencyLog,
  LogEntry,
  buildPayload,
  checkpointEvery,
  didKeyFor,
  inputHashOf,
  keyDir,
  loadOrCreateKeypair,
  metadataBlock,
  metadataHashOf,
  meter,
  newRunId,
  pubkeyFromDidKey,
  seal,
  signCheckpoint,
  verifyCheckpoint,
} from "./receipt";
export {
  VerifyOptions,
  VerifyResult,
  decodePayload,
  verifyAer1Core,
  verifyReceipt,
} from "./verify";
export {
  BULK_CAPS,
  BULK_VERIFY_URL,
  ISSUER_PUBLIC_KEY_HEX,
  PLAN_ALLOWANCES,
  TASTE_RUNS,
  GateResult,
  LicenseDoc,
  LicenseState,
  Refusal,
  activateLicense,
  canonicalLicenseBytes,
  checkLicense,
  gate,
  gateOrRaise,
  licensePath,
  loadBulkToken,
  loadLicense,
  monthlyMessage,
  recordSealedRun,
  saveBulkToken,
  tasteMessage,
} from "./license";
