import os from "node:os";
import path from "node:path";
import {
  fingerprintPublicKeyPem,
  generateEd25519PemPair,
  newOperationId,
  nowMs,
  sha256Hex,
  signEd25519Base64Url,
} from "./crypto.js";
import { canonicalJSONString, sha256Hex as sha256HexCanonical } from "./canonical.js";
import {
  appendJsonl,
  ensureDir,
  readJsonFile,
  setPrivateFilePermissions,
  statePaths,
  writeJsonFile,
} from "./state.js";

function summarizePayload(payload, max = 220) {
  const raw = typeof payload === "string" ? payload : canonicalJSONString(payload);
  if (raw.length <= max) {
    return raw;
  }
  return `${raw.slice(0, max)}...`;
}

function safeName(input) {
  return (input || "unknown").replace(/[^a-zA-Z0-9._-]/g, "_");
}

function agentKeyFile(baseDir, agentId) {
  if (agentId === "main") {
    return path.join(baseDir, "keys", "main.json");
  }
  return path.join(baseDir, "keys", "subagents", `${safeName(agentId)}.json`);
}

function delegationFile(baseDir, childAgentId) {
  return path.join(baseDir, "delegations", `${safeName(childAgentId)}.json`);
}

function normalizeOwnerSessionProof(input) {
  if (!input || typeof input !== "object") {
    return null;
  }
  const asString = (value) => (typeof value === "string" && value.trim() ? value.trim() : null);
  const sessionAddress = asString(input.sessionAddress);
  const sessionSignature = asString(input.sessionSignature);
  const sessionSignatureSeed = asString(input.sessionSignatureSeed);
  const sessionPublicKey = asString(input.sessionPublicKey);
  const providerAddress = asString(input.providerAddress);
  if (!sessionAddress || !sessionSignature || !sessionSignatureSeed || !sessionPublicKey) {
    return null;
  }
  return {
    sessionAddress,
    sessionSignature,
    sessionSignatureSeed,
    sessionPublicKey,
    providerAddress,
    signatureVerifiedAt: Number(input.signatureVerifiedAt || 0) || 0,
  };
}

export function resolveAgentId(ctx = {}) {
  if (ctx.agentId && typeof ctx.agentId === "string") {
    return ctx.agentId;
  }
  const sessionKey = typeof ctx.sessionKey === "string" ? ctx.sessionKey : "";
  const marker = ":subagent:";
  const idx = sessionKey.indexOf(marker);
  if (idx >= 0) {
    const value = sessionKey.slice(idx + marker.length).trim();
    if (value) {
      return value;
    }
  }
  return "main";
}

export class SignatureEngine {
  constructor(params) {
    this.baseDir = params.baseDir;
    this.logger = params.logger;
    this.ownerProfileUrl = params.ownerProfileUrl || "https://alien.id/legal";
    this.paths = statePaths(this.baseDir);
    this.keys = new Map();
    this.delegations = new Map();
    this.nonces = null;
    this.sequence = null;
    this.ownerBinding = null;
    this.writeQueue = Promise.resolve();
  }

  async init() {
    await ensureDir(this.baseDir);
    await ensureDir(path.dirname(this.paths.auditJsonl));

    this.nonces = (await readJsonFile(this.paths.nonces, { byAgent: {} })) || { byAgent: {} };
    this.sequence =
      (await readJsonFile(this.paths.seq, {
        nextSeq: 1,
        lastHash: null,
      })) || { nextSeq: 1, lastHash: null };
    this.ownerBinding = await readJsonFile(this.paths.ownerBinding, null);

    await this.ensureMainKey();
  }

  isOwnerBound() {
    return Boolean(this.ownerBinding && this.ownerBinding.binding);
  }

  getOwnerBinding() {
    return this.ownerBinding;
  }

  async ensureMainKey() {
    return await this.ensureAgentKey("main");
  }

  async ensureAgentKey(agentId) {
    const normalized = agentId || "main";
    if (this.keys.has(normalized)) {
      return this.keys.get(normalized);
    }

    const keyPath = agentKeyFile(this.baseDir, normalized);
    let key = await readJsonFile(keyPath, null);

    if (!key) {
      const pair = generateEd25519PemPair();
      key = {
        version: 1,
        agentId: normalized,
        keyNonce: 0,
        createdAt: nowMs(),
        publicKeyPem: pair.publicKeyPem,
        privateKeyPem: pair.privateKeyPem,
        fingerprint: fingerprintPublicKeyPem(pair.publicKeyPem),
      };
      await writeJsonFile(keyPath, key);
      await setPrivateFilePermissions(keyPath);
      this.logger.info(
        `[alienid-signature] created ${normalized === "main" ? "instance" : "subagent"} key ${key.fingerprint.slice(0, 16)}...`,
      );
    }

    this.keys.set(normalized, key);

    if (normalized !== "main") {
      await this.ensureDelegation(normalized);
    }

    return key;
  }

  async ensureDelegation(childAgentId) {
    if (childAgentId === "main") {
      return null;
    }
    if (this.delegations.has(childAgentId)) {
      return this.delegations.get(childAgentId);
    }

    const filePath = delegationFile(this.baseDir, childAgentId);
    let cert = await readJsonFile(filePath, null);
    if (!cert) {
      const main = await this.ensureMainKey();
      const child = await this.ensureAgentKey(childAgentId);
      const payload = {
        version: 1,
        parentAgentId: "main",
        childAgentId,
        childPublicKeyPem: child.publicKeyPem,
        issuedAt: nowMs(),
      };
      const payloadCanonical = canonicalJSONString(payload);
      cert = {
        version: 1,
        payload,
        payloadHash: sha256Hex(payloadCanonical),
        signature: signEd25519Base64Url(payloadCanonical, main.privateKeyPem),
      };
      await writeJsonFile(filePath, cert);
      await setPrivateFilePermissions(filePath);
      this.logger.info(`[alienid-signature] created delegation cert main -> ${childAgentId}`);
    }

    this.delegations.set(childAgentId, cert);
    return cert;
  }

  async bindOwnerSession(params) {
    const main = await this.ensureMainKey();
    const hostname = os.hostname();
    const ownerSessionProof = normalizeOwnerSessionProof(params.ownerSessionProof);
    if (ownerSessionProof?.sessionAddress && ownerSessionProof.sessionAddress !== params.ownerSessionSub) {
      throw new Error(
        `owner session proof mismatch: expected ${params.ownerSessionSub}, got ${ownerSessionProof.sessionAddress}`,
      );
    }
    if (
      ownerSessionProof?.providerAddress &&
      ownerSessionProof.providerAddress !== params.providerAddress
    ) {
      throw new Error(
        `owner session proof provider mismatch: expected ${params.providerAddress}, got ${ownerSessionProof.providerAddress}`,
      );
    }

    const bindingPayload = {
      version: 1,
      issuedAt: nowMs(),
      issuer: params.issuer,
      providerAddress: params.providerAddress,
      ownerSessionSub: params.ownerSessionSub,
      ownerAudience: params.ownerAudience,
      ownerProfileUrl: params.ownerProfileUrl || this.ownerProfileUrl,
      idTokenHash: sha256Hex(params.idToken),
      ownerSessionProof: ownerSessionProof || null,
      ownerSessionProofHash: ownerSessionProof ? sha256HexCanonical(ownerSessionProof) : null,
      openclawInstance: {
        hostname,
        publicKeyFingerprint: main.fingerprint,
        publicKeyPem: main.publicKeyPem,
      },
    };

    const canonical = canonicalJSONString(bindingPayload);
    const binding = {
      id: newOperationId(),
      payload: bindingPayload,
      payloadHash: sha256HexCanonical(canonical),
      signature: signEd25519Base64Url(canonical, main.privateKeyPem),
      createdAt: nowMs(),
    };

    const ownerRecord = {
      version: 1,
      binding,
    };

    await writeJsonFile(this.paths.ownerBinding, ownerRecord);
    this.ownerBinding = ownerRecord;

    const ownerSessionRecord = {
      version: 1,
      issuer: params.issuer,
      providerAddress: params.providerAddress,
      ownerSessionSub: params.ownerSessionSub,
      idToken: params.idToken,
      accessToken: params.accessToken,
      refreshToken: params.refreshToken,
      ownerSessionProof: ownerSessionProof || null,
      savedAt: nowMs(),
    };
    await writeJsonFile(this.paths.ownerSession, ownerSessionRecord);
    await setPrivateFilePermissions(this.paths.ownerSession);

    return ownerRecord;
  }

  async nextNonce(agentId) {
    const key = agentId || "main";
    const current = Number(this.nonces.byAgent[key] || 0);
    const next = current + 1;
    this.nonces.byAgent[key] = next;
    await writeJsonFile(this.paths.nonces, this.nonces);
    return next;
  }

  async nextSequence() {
    const seq = Number(this.sequence.nextSeq || 1);
    this.sequence.nextSeq = seq + 1;
    await writeJsonFile(this.paths.seq, this.sequence);
    return seq;
  }

  async appendOperation(params) {
    this.writeQueue = this.writeQueue.then(async () => {
      if (!this.ownerBinding?.binding?.id) {
        throw new Error("Owner binding missing. Run `openclaw alienid login` first.");
      }

      const agentId = resolveAgentId(params.ctx);
      const key = await this.ensureAgentKey(agentId);
      const delegation = agentId === "main" ? null : await this.ensureDelegation(agentId);

      const nonce = await this.nextNonce(agentId);
      const seq = await this.nextSequence();
      const payloadSummary = summarizePayload(params.payload);
      const payloadHash = sha256HexCanonical(params.payload);

      const unsignedEnvelope = {
        version: 1,
        operationId: newOperationId(),
        seq,
        hook: params.hook,
        operationType: params.operationType,
        action: params.action,
        timestamp: nowMs(),
        agentId,
        keyNonce: Number(key.keyNonce || 0),
        nonce,
        sessionKey: params.ctx?.sessionKey || null,
        ownerBindingId: this.ownerBinding.binding.id,
        ownerSessionSub: this.ownerBinding.binding.payload.ownerSessionSub,
        agentPublicKeyPem: key.publicKeyPem,
        parentAgentId: delegation ? delegation.payload.parentAgentId : null,
        delegationPayloadHash: delegation ? delegation.payloadHash : null,
        delegationSignature: delegation ? delegation.signature : null,
        payloadHash,
        payloadSummary,
        meta: params.meta || null,
      };

      const canonicalUnsigned = canonicalJSONString(unsignedEnvelope);
      const envelope = {
        ...unsignedEnvelope,
        signature: signEd25519Base64Url(canonicalUnsigned, key.privateKeyPem),
      };

      const envelopeHash = sha256HexCanonical(canonicalJSONString(envelope));
      const auditEntry = {
        version: 1,
        prevHash: this.sequence.lastHash || null,
        envelopeHash,
        envelope,
        persistedAt: nowMs(),
      };

      this.sequence.lastHash = envelopeHash;
      await writeJsonFile(this.paths.seq, this.sequence);
      await appendJsonl(this.paths.auditJsonl, auditEntry);

      return {
        auditEntry,
        signatureShort: envelope.signature.slice(0, 18),
        envelopeHashShort: envelopeHash.slice(0, 16),
        agentId,
        nonce,
        seq,
      };
    });

    return await this.writeQueue;
  }
}
