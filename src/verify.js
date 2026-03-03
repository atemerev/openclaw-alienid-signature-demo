import fs from "node:fs/promises";
import path from "node:path";
import { canonicalJSONString, sha256Hex } from "./canonical.js";
import { verifyEd25519Base64Url, verifyEd25519HexMessage } from "./crypto.js";
import { readJsonFile, readJsonl, statePaths } from "./state.js";

function safeName(input) {
  return (input || "unknown").replace(/[^a-zA-Z0-9._-]/g, "_");
}

async function readAllKeyRecords(paths) {
  const map = new Map();

  const main = await readJsonFile(paths.mainKey, null);
  if (main?.agentId && main?.publicKeyPem) {
    map.set(main.agentId, main);
  }

  try {
    const files = await fs.readdir(paths.subagentKeysDir);
    for (const file of files) {
      if (!file.endsWith(".json")) {
        continue;
      }
      const rec = await readJsonFile(path.join(paths.subagentKeysDir, file), null);
      if (rec?.agentId && rec?.publicKeyPem) {
        map.set(rec.agentId, rec);
      }
    }
  } catch {
    // No subagent dir yet.
  }

  return map;
}

async function readAllDelegations(paths) {
  const map = new Map();
  try {
    const files = await fs.readdir(paths.delegationsDir);
    for (const file of files) {
      if (!file.endsWith(".json")) {
        continue;
      }
      const rec = await readJsonFile(path.join(paths.delegationsDir, file), null);
      if (rec?.payload?.childAgentId) {
        map.set(rec.payload.childAgentId, rec);
      }
    }
  } catch {
    // No delegations yet.
  }
  return map;
}

function verifyOwnerBinding(ownerBinding, keyByAgent, errors) {
  if (!ownerBinding?.binding) {
    errors.push("owner-binding.json is missing");
    return;
  }
  const binding = ownerBinding.binding;
  const main = keyByAgent.get("main");
  if (!main?.publicKeyPem) {
    errors.push("main key missing while verifying owner binding");
    return;
  }

  const payloadCanonical = canonicalJSONString(binding.payload);
  const payloadHash = sha256Hex(payloadCanonical);
  if (payloadHash !== binding.payloadHash) {
    errors.push("owner binding payload hash mismatch");
  }

  const ok = verifyEd25519Base64Url(payloadCanonical, binding.signature, main.publicKeyPem);
  if (!ok) {
    errors.push("owner binding signature invalid");
  }

  verifyOwnerSessionProof(binding.payload, errors);
}

function verifyOwnerSessionProof(payload, errors) {
  const proof = payload?.ownerSessionProof;
  if (!proof || typeof proof !== "object") {
    errors.push("owner session proof missing in owner binding payload");
    return;
  }

  const required = [
    "sessionAddress",
    "sessionSignature",
    "sessionSignatureSeed",
    "sessionPublicKey",
  ];
  for (const field of required) {
    if (typeof proof[field] !== "string" || !proof[field]) {
      errors.push(`owner session proof missing ${field}`);
      return;
    }
  }

  const message = `${proof.sessionAddress}${proof.sessionSignatureSeed}`;
  let sigOk = false;
  try {
    sigOk = verifyEd25519HexMessage(message, proof.sessionSignature, proof.sessionPublicKey);
  } catch (err) {
    errors.push(`owner session proof parse error: ${err instanceof Error ? err.message : String(err)}`);
    return;
  }

  if (!sigOk) {
    errors.push("owner session proof signature invalid");
  }

  if (payload.ownerSessionSub && payload.ownerSessionSub !== proof.sessionAddress) {
    errors.push(
      `owner session proof subject mismatch: binding=${payload.ownerSessionSub} proof=${proof.sessionAddress}`,
    );
  }

  if (payload.providerAddress && proof.providerAddress && payload.providerAddress !== proof.providerAddress) {
    errors.push(
      `owner session proof provider mismatch: binding=${payload.providerAddress} proof=${proof.providerAddress}`,
    );
  }

  if (payload.ownerSessionProofHash) {
    const proofHash = sha256Hex(canonicalJSONString(proof));
    if (proofHash !== payload.ownerSessionProofHash) {
      errors.push("owner session proof hash mismatch");
    }
  }
}

function verifyDelegation(childAgentId, delegation, keyByAgent, errors) {
  if (!delegation) {
    errors.push(`missing delegation certificate for subagent ${childAgentId}`);
    return;
  }

  const main = keyByAgent.get("main");
  if (!main?.publicKeyPem) {
    errors.push("main key missing while verifying delegation");
    return;
  }

  const payloadCanonical = canonicalJSONString(delegation.payload);
  const payloadHash = sha256Hex(payloadCanonical);
  if (payloadHash !== delegation.payloadHash) {
    errors.push(`delegation payload hash mismatch for ${childAgentId}`);
  }

  const sigOk = verifyEd25519Base64Url(payloadCanonical, delegation.signature, main.publicKeyPem);
  if (!sigOk) {
    errors.push(`delegation signature invalid for ${childAgentId}`);
  }
}

function verifyAuditRecord(record, prevHash, keyByAgent, delegationsByChild, ownerBindingId, errors) {
  if ((record.prevHash || null) !== (prevHash || null)) {
    errors.push(`prevHash mismatch at seq=${record?.envelope?.seq ?? "?"}`);
  }

  if (!record?.envelope) {
    errors.push("audit record missing envelope");
    return prevHash;
  }

  const envelopeCanonical = canonicalJSONString(record.envelope);
  const expectedEnvelopeHash = sha256Hex(envelopeCanonical);
  if (expectedEnvelopeHash !== record.envelopeHash) {
    errors.push(`envelopeHash mismatch at seq=${record.envelope.seq}`);
  }

  const { signature, ...unsignedEnvelope } = record.envelope;
  const unsignedCanonical = canonicalJSONString(unsignedEnvelope);

  const keyRecord = keyByAgent.get(record.envelope.agentId);
  if (!keyRecord?.publicKeyPem) {
    errors.push(`unknown agent key for ${record.envelope.agentId}`);
  } else {
    const ok = verifyEd25519Base64Url(unsignedCanonical, signature, keyRecord.publicKeyPem);
    if (!ok) {
      errors.push(`operation signature invalid at seq=${record.envelope.seq}`);
    }
  }

  if (record.envelope.ownerBindingId !== ownerBindingId) {
    errors.push(`ownerBindingId mismatch at seq=${record.envelope.seq}`);
  }

  if (record.envelope.agentId !== "main") {
    const child = record.envelope.agentId;
    const cert = delegationsByChild.get(child);
    verifyDelegation(child, cert, keyByAgent, errors);

    if (cert && record.envelope.delegationPayloadHash !== cert.payloadHash) {
      errors.push(`delegationPayloadHash mismatch at seq=${record.envelope.seq}`);
    }
    if (cert && record.envelope.delegationSignature !== cert.signature) {
      errors.push(`delegationSignature mismatch at seq=${record.envelope.seq}`);
    }
  }

  return expectedEnvelopeHash;
}

export async function verifyState(baseDir) {
  const paths = statePaths(baseDir);
  const errors = [];

  const ownerBinding = await readJsonFile(paths.ownerBinding, null);
  const keyByAgent = await readAllKeyRecords(paths);
  const delegationsByChild = await readAllDelegations(paths);
  const auditRecords = await readJsonl(paths.auditJsonl);

  verifyOwnerBinding(ownerBinding, keyByAgent, errors);

  let prevHash = null;
  for (const record of auditRecords) {
    prevHash = verifyAuditRecord(
      record,
      prevHash,
      keyByAgent,
      delegationsByChild,
      ownerBinding?.binding?.id,
      errors,
    );
  }

  const summary = {
    ok: errors.length === 0,
    errorCount: errors.length,
    errors,
    ownerSessionSub: ownerBinding?.binding?.payload?.ownerSessionSub || null,
    ownerProfileUrl: ownerBinding?.binding?.payload?.ownerProfileUrl || null,
    operations: auditRecords.length,
    agents: Array.from(keyByAgent.keys()).sort(),
    subagentDelegations: Array.from(delegationsByChild.keys()).sort(),
  };

  return summary;
}

export function resolveSubagentKeyPath(baseDir, agentId) {
  return path.join(baseDir, "keys", "subagents", `${safeName(agentId)}.json`);
}
