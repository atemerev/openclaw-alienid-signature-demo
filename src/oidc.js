import { randomBytes } from "node:crypto";
import { b64url, fromB64url, sha256B64url, verifyEd25519HexMessage, verifyJwtRs256Signature } from "./crypto.js";

function normalizeOptionalString(value) {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function parseOwnerProof(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }

  const sessionAddress = normalizeOptionalString(raw.session_address);
  const sessionSignature = normalizeOptionalString(raw.session_signature);
  const sessionSignatureSeed = normalizeOptionalString(raw.session_signature_seed);
  const sessionPublicKey = normalizeOptionalString(raw.session_public_key);
  const providerAddress = normalizeOptionalString(raw.provider_address);

  const anyPresent =
    sessionAddress || sessionSignature || sessionSignatureSeed || sessionPublicKey || providerAddress;
  if (!anyPresent) {
    return null;
  }

  if (!sessionAddress || !sessionSignature || !sessionSignatureSeed || !sessionPublicKey) {
    throw new Error(
      "Poll response owner_proof is missing required session_address/session_signature/session_signature_seed/session_public_key",
    );
  }

  return {
    sessionAddress,
    sessionSignature,
    sessionSignatureSeed,
    sessionPublicKey,
    providerAddress,
    signatureVerifiedAt: Number(raw.signature_verified_at || 0) || 0,
  };
}

function withNoTrailingSlash(value) {
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

async function readJsonResponse(res) {
  const text = await res.text();
  try {
    const json = text ? JSON.parse(text) : {};
    return { json, text };
  } catch {
    return { json: null, text };
  }
}

async function fetchJson(url, init) {
  const res = await fetch(url, init);
  const { json, text } = await readJsonResponse(res);
  if (!res.ok) {
    const details = json && typeof json === "object" ? JSON.stringify(json) : text;
    throw new Error(`HTTP ${res.status} from ${url}: ${details || "no body"}`);
  }
  if (!json || typeof json !== "object") {
    throw new Error(`Expected JSON response from ${url}`);
  }
  return json;
}

function parseJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid JWT format");
  }
  const [headerPart, payloadPart, sigPart] = parts;
  const header = JSON.parse(fromB64url(headerPart).toString("utf8"));
  const payload = JSON.parse(fromB64url(payloadPart).toString("utf8"));
  return {
    token,
    parts,
    header,
    payload,
    signingInput: `${headerPart}.${payloadPart}`,
    signatureB64url: sigPart,
  };
}

export function generatePkcePair() {
  const codeVerifier = b64url(randomBytes(32));
  const codeChallenge = sha256B64url(codeVerifier);
  return { codeVerifier, codeChallenge, codeChallengeMethod: "S256" };
}

export async function beginOidcAuthorization(params) {
  const base = withNoTrailingSlash(params.ssoBaseUrl);
  const pkce = generatePkcePair();

  const url = new URL(`${base}/oauth/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("response_mode", "json");
  url.searchParams.set("client_id", params.providerAddress);
  url.searchParams.set("scope", "openid");
  url.searchParams.set("code_challenge", pkce.codeChallenge);
  url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);

  const headers = {};
  if (typeof params.oidcOrigin === "string" && params.oidcOrigin.trim()) {
    headers.Origin = params.oidcOrigin.trim();
  }
  const out = await fetchJson(url.toString(), {
    method: "GET",
    headers,
  });
  const deepLink = out.deep_link;
  const pollingCode = out.polling_code;
  const expiredAt = out.expired_at;

  if (!deepLink || !pollingCode || !expiredAt) {
    throw new Error("Authorize response missing deep_link/polling_code/expired_at");
  }

  return {
    deepLink,
    pollingCode,
    expiredAt,
    codeVerifier: pkce.codeVerifier,
  };
}

export async function pollForAuthorizationCode(params) {
  const base = withNoTrailingSlash(params.ssoBaseUrl);
  const started = Date.now();
  const timeoutMs = params.timeoutSec * 1000;

  while (Date.now() - started < timeoutMs) {
    const out = await fetchJson(`${base}/oauth/poll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ polling_code: params.pollingCode }),
    });

    const status = out.status;
    if (status === "authorized") {
      if (!out.authorization_code) {
        throw new Error("Poll status authorized but authorization_code is missing");
      }
      return {
        authorizationCode: out.authorization_code,
        ownerProof: parseOwnerProof(out.owner_proof),
      };
    }
    if (status === "rejected") {
      throw new Error("User rejected Alien SSO authorization");
    }
    if (status === "expired") {
      throw new Error("Alien SSO authorization session expired");
    }

    await new Promise((resolve) => setTimeout(resolve, params.pollIntervalMs));
  }

  throw new Error("Timed out waiting for Alien SSO authorization");
}

export function verifyOwnerSessionProof(params) {
  const proof = params?.proof;
  if (!proof || typeof proof !== "object") {
    return { ok: false, reason: "owner proof is missing" };
  }

  const sessionAddress = normalizeOptionalString(proof.sessionAddress);
  const sessionSignature = normalizeOptionalString(proof.sessionSignature);
  const sessionSignatureSeed = normalizeOptionalString(proof.sessionSignatureSeed);
  const sessionPublicKey = normalizeOptionalString(proof.sessionPublicKey);
  const providerAddress = normalizeOptionalString(proof.providerAddress);

  if (!sessionAddress || !sessionSignature || !sessionSignatureSeed || !sessionPublicKey) {
    return { ok: false, reason: "owner proof fields are incomplete" };
  }

  const expectedSessionAddress = normalizeOptionalString(params.expectedSessionAddress);
  if (expectedSessionAddress && sessionAddress !== expectedSessionAddress) {
    return {
      ok: false,
      reason: `owner proof session mismatch: expected ${expectedSessionAddress}, got ${sessionAddress}`,
    };
  }

  const expectedProviderAddress = normalizeOptionalString(params.expectedProviderAddress);
  if (expectedProviderAddress && providerAddress && providerAddress !== expectedProviderAddress) {
    return {
      ok: false,
      reason: `owner proof provider mismatch: expected ${expectedProviderAddress}, got ${providerAddress}`,
    };
  }

  const message = `${sessionAddress}${sessionSignatureSeed}`;
  try {
    const sigOk = verifyEd25519HexMessage(message, sessionSignature, sessionPublicKey);
    if (!sigOk) {
      return { ok: false, reason: "owner proof signature verification failed" };
    }
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }

  return {
    ok: true,
    proof: {
      sessionAddress,
      sessionSignature,
      sessionSignatureSeed,
      sessionPublicKey,
      providerAddress: providerAddress || null,
      signatureVerifiedAt: Number(proof.signatureVerifiedAt || 0) || 0,
    },
  };
}

export async function exchangeAuthorizationCode(params) {
  const base = withNoTrailingSlash(params.ssoBaseUrl);
  const body = new URLSearchParams();
  body.set("grant_type", "authorization_code");
  body.set("code", params.authorizationCode);
  body.set("client_id", params.providerAddress);
  body.set("code_verifier", params.codeVerifier);

  const out = await fetchJson(`${base}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });

  if (!out.id_token || !out.access_token) {
    throw new Error("Token response missing id_token/access_token");
  }

  return out;
}

export async function fetchOidcDiscovery(ssoBaseUrl) {
  const base = withNoTrailingSlash(ssoBaseUrl);
  return await fetchJson(`${base}/.well-known/openid-configuration`, { method: "GET" });
}

export async function fetchJwks(jwksUri) {
  const out = await fetchJson(jwksUri, { method: "GET" });
  if (!Array.isArray(out.keys)) {
    throw new Error("JWKS response missing keys[]");
  }
  return out;
}

export async function verifyIdToken(params) {
  const parsed = parseJwt(params.idToken);
  if (parsed.header.alg !== "RS256") {
    throw new Error(`Unsupported id_token alg: ${String(parsed.header.alg)}`);
  }

  const discovery = await fetchOidcDiscovery(params.ssoBaseUrl);
  const issuer = discovery.issuer;
  const jwksUri = discovery.jwks_uri;
  if (!issuer || !jwksUri) {
    throw new Error("Discovery response missing issuer or jwks_uri");
  }

  const jwks = await fetchJwks(jwksUri);
  const kid = parsed.header.kid;
  const key = jwks.keys.find((k) => k.kid === kid && k.kty === "RSA");
  if (!key) {
    throw new Error(`Unable to find RSA JWK for kid=${String(kid)}`);
  }

  const validSig = verifyJwtRs256Signature({
    signingInput: parsed.signingInput,
    signatureB64url: parsed.signatureB64url,
    jwk: key,
  });

  if (!validSig) {
    throw new Error("id_token signature verification failed");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const payload = parsed.payload;
  if (payload.iss !== issuer) {
    throw new Error(`id_token issuer mismatch: expected ${issuer}, got ${String(payload.iss)}`);
  }
  const aud = payload.aud;
  const audOk = Array.isArray(aud) ? aud.includes(params.providerAddress) : aud === params.providerAddress;
  if (!audOk) {
    throw new Error("id_token audience mismatch");
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new Error("id_token is expired");
  }
  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new Error("id_token sub is missing");
  }

  return {
    issuer,
    payload,
    header: parsed.header,
    keyId: kid,
  };
}
