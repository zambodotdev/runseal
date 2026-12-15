/**
 * Ed25519 via Node's built-in crypto (RFC 8032), the same signature
 * profile the Python runsealtech package implements in pure Python:
 * a signature produced here verifies there and the other way round,
 * byte for byte, because Ed25519 signing is deterministic.
 *
 * A raw 32-byte seed is imported by wrapping it in the PKCS#8 DER
 * envelope for an Ed25519 private key; a raw 32-byte public key by
 * wrapping it in the SPKI DER envelope. No dependencies.
 */
import {
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface Keypair {
  seed: Buffer;
  publicKey: Buffer;
}

function privateKeyObject(seed: Buffer) {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

function publicKeyObject(publicKey: Buffer) {
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, publicKey]),
    format: "der",
    type: "spki",
  });
}

export function keypairFromSeed(seed: Buffer): Keypair {
  if (seed.length !== 32) throw new Error("an Ed25519 seed is 32 bytes");
  const spki = createPublicKey(privateKeyObject(seed)).export({
    format: "der",
    type: "spki",
  }) as Buffer;
  return {
    seed: Buffer.from(seed),
    publicKey: Buffer.from(spki.subarray(spki.length - 32)),
  };
}

export function generateKeypair(): Keypair {
  return keypairFromSeed(randomBytes(32));
}

export function sign(message: Buffer, keypair: Keypair): Buffer {
  return cryptoSign(null, message, privateKeyObject(keypair.seed));
}

/** Returns true or false. Never throws for a bad signature. */
export function checkValid(
  sig: Buffer,
  message: Buffer,
  publicKey: Buffer,
): boolean {
  try {
    if (sig.length !== 64 || publicKey.length !== 32) return false;
    return cryptoVerify(null, message, publicKeyObject(publicKey), sig);
  } catch {
    return false;
  }
}
