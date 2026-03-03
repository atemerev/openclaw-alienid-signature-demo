import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
} from "node:crypto";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function b64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function fromB64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4;
  const padded = pad === 0 ? normalized : normalized + "=".repeat(4 - pad);
  return Buffer.from(padded, "base64");
}

export function sha256B64url(text) {
  return b64url(createHash("sha256").update(text).digest());
}

export function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

export function nowMs() {
  return Date.now();
}

export function newOperationId() {
  return randomUUID();
}

export function generateEd25519PemPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
  };
}

export function fingerprintPublicKeyPem(publicKeyPem) {
  const der = createPublicKey(publicKeyPem).export({ format: "der", type: "spki" });
  return createHash("sha256").update(der).digest("hex");
}

export function signEd25519Base64Url(payload, privateKeyPem) {
  const sig = sign(null, Buffer.from(payload), createPrivateKey(privateKeyPem));
  return b64url(sig);
}

export function verifyEd25519Base64Url(payload, signatureB64url, publicKeyPem) {
  const signature = fromB64url(signatureB64url);
  return verify(null, Buffer.from(payload), createPublicKey(publicKeyPem), signature);
}

function normalizeHex(input, label, expectedBytes) {
  if (typeof input !== "string") {
    throw new Error(`${label} must be a string`);
  }
  const trimmed = input.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(trimmed) || trimmed.length % 2 !== 0) {
    throw new Error(`${label} must be valid hex`);
  }
  const out = Buffer.from(trimmed, "hex");
  if (expectedBytes != null && out.length !== expectedBytes) {
    throw new Error(`${label} must be ${expectedBytes} bytes`);
  }
  return out;
}

export function verifyEd25519HexMessage(message, signatureHex, publicKeyHex) {
  const signature = normalizeHex(signatureHex, "signatureHex", 64);
  const publicKeyRaw = normalizeHex(publicKeyHex, "publicKeyHex", 32);
  const publicKeyDer = Buffer.concat([ED25519_SPKI_PREFIX, publicKeyRaw]);
  const publicKey = createPublicKey({ key: publicKeyDer, format: "der", type: "spki" });
  return verify(null, Buffer.from(message), publicKey, signature);
}

export function verifyJwtRs256Signature(params) {
  const { signingInput, signatureB64url, jwk } = params;
  const publicKey = createPublicKey({ format: "jwk", key: jwk });
  return verify("RSA-SHA256", Buffer.from(signingInput), publicKey, fromB64url(signatureB64url));
}
