import "server-only";

export const DEMO_SESSION_COOKIE = "intentguard_public_demo";
export const DEMO_AGENT_ID = "agt_refund_01";
export const DEMO_CUSTOMER_PREFIX = "public-demo-";

const TOKEN_AUDIENCE = "intentguard-api";
const TOKEN_ISSUER = process.env.NEXT_PUBLIC_DEMO_ISSUER
  || "https://intentguard-demo.onrender.com";
const API_BASE_URL = process.env.NEXT_PUBLIC_DEMO_API_URL
  || "https://intentguard-demo-api.onrender.com";
const encoder = new TextEncoder();

type DemoSigningKeys = {
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
  keyId: string;
};

let signingKeys: Promise<DemoSigningKeys> | undefined;

function toBase64Url(bytes: Uint8Array) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromText(value: string) {
  return toBase64Url(encoder.encode(value));
}

async function getSigningKeys(): Promise<DemoSigningKeys> {
  signingKeys ??= (async () => {
    const pair = await globalThis.crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const publicJwk = await globalThis.crypto.subtle.exportKey("jwk", pair.publicKey);
    const fingerprint = await globalThis.crypto.subtle.digest(
      "SHA-256",
      encoder.encode(`${publicJwk.n}.${publicJwk.e}`),
    );
    const keyId = [...new Uint8Array(fingerprint)]
      .slice(0, 12)
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    return { privateKey: pair.privateKey, publicJwk, keyId };
  })();
  return signingKeys;
}

export async function publicDemoJwks() {
  const { publicJwk, keyId } = await getSigningKeys();
  return {
    keys: [{
      kty: "RSA",
      use: "sig",
      alg: "RS256",
      kid: keyId,
      n: publicJwk.n,
      e: publicJwk.e,
    }],
  };
}

export function newDemoSessionId() {
  const random = new Uint8Array(32);
  globalThis.crypto.getRandomValues(random);
  return [...random].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function customerIdForSession(sessionId: string) {
  return `${DEMO_CUSTOMER_PREFIX}${sessionId}`;
}

export async function customerTokenForSession(sessionId: string) {
  const { privateKey, keyId } = await getSigningKeys();
  const now = Math.floor(Date.now() / 1000);
  const customerId = customerIdForSession(sessionId);
  const header = fromText(JSON.stringify({ alg: "RS256", typ: "JWT", kid: keyId }));
  const claims = fromText(JSON.stringify({
    sub: customerId,
    roles: ["customer"],
    customer_id: customerId,
    agent_id: DEMO_AGENT_ID,
    iss: TOKEN_ISSUER,
    aud: TOKEN_AUDIENCE,
    iat: now,
    exp: now + 300,
  }));
  const message = `${header}.${claims}`;
  const signature = await globalThis.crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    encoder.encode(message),
  );
  return `${message}.${toBase64Url(new Uint8Array(signature))}`;
}

export function renderApiUrl(path: string) {
  return `${API_BASE_URL.replace(/\/$/, "")}${path}`;
}

export function originAllowed(
  origin: string | null,
  expectedHost: string,
  expectedProtocol: string,
) {
  if (!origin || !expectedHost) return false;
  try {
    const parsed = new URL(origin);
    const normalizedProtocol = expectedProtocol.endsWith(":")
      ? expectedProtocol
      : `${expectedProtocol}:`;
    return parsed.host === expectedHost && parsed.protocol === normalizedProtocol;
  } catch {
    return false;
  }
}

const windows = new Map<string, number[]>();

export function rateLimited(key: string, limit: number, windowMs: number) {
  const now = Date.now();
  const recent = (windows.get(key) ?? []).filter((time) => now - time < windowMs);
  if (recent.length >= limit) {
    windows.set(key, recent);
    return true;
  }
  recent.push(now);
  windows.set(key, recent);
  if (windows.size > 5000) {
    for (const [candidate, times] of windows) {
      if (!times.length || now - times[times.length - 1] >= windowMs) {
        windows.delete(candidate);
      }
    }
  }
  return false;
}
