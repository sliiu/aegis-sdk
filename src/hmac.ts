import { toExactArrayBuffer } from './base64.js';

export interface HmacSignedHeaders {
  'X-App-Code': string;
  'X-Timestamp': string;
  'X-Nonce': string;
  'X-Signature': string;
}

export interface VerifyCallbackResult {
  valid: boolean;
  reason?:
    | 'MISSING_HEADERS'
    | 'INVALID_TIMESTAMP'
    | 'TIMESTAMP_EXPIRED'
    | 'SIGNATURE_MISMATCH';
  callbackId?: string;
  eventType?: string;
  attempt?: number;
  replayCount?: number;
  timestampMs?: number;
}

export const TENANT_HMAC_NONCE_REGEX = /^[A-Za-z0-9_-]{16,128}$/;

const MAX_CACHED_HMAC_KEYS = 16;
const encoder = /*#__PURE__*/ new TextEncoder();
const hmacKeyCache = /*#__PURE__*/ new Map<string, Promise<CryptoKey>>();

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'Web Crypto API (globalThis.crypto.subtle) is required for zero-dependency HMAC-SHA256 signing'
    );
  }
  return subtle;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function getCachedHmacKey(secret: string): Promise<CryptoKey> {
  const existing = hmacKeyCache.get(secret);
  if (existing) {
    // Refresh LRU insertion order
    hmacKeyCache.delete(secret);
    hmacKeyCache.set(secret, existing);
    return existing;
  }

  const subtle = getSubtleCrypto();
  if (hmacKeyCache.size >= MAX_CACHED_HMAC_KEYS) {
    const oldestKey = hmacKeyCache.keys().next().value;
    if (oldestKey !== undefined) {
      hmacKeyCache.delete(oldestKey);
    }
  }

  const pending = subtle
    .importKey(
      'raw',
      toExactArrayBuffer(encoder.encode(secret)),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify']
    )
    .catch((err) => {
      hmacKeyCache.delete(secret);
      throw err;
    });

  hmacKeyCache.set(secret, pending);
  return pending;
}

/**
 * Generates a cryptographically strong random nonce (default 16 bytes -> 32 lowercase hex chars)
 * satisfying Aegis Tenant HMAC v2's `/^[A-Za-z0-9_-]{16,128}$/` anti-replay contract.
 */
export function generateHmacNonce(byteLength = 16): string {
  const clampedBytes = Math.max(16, Math.min(64, Math.floor(byteLength)));
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.getRandomValues) {
    throw new Error(
      'Web Crypto API (globalThis.crypto.getRandomValues) is required to generate CSPRNG HMAC nonces'
    );
  }
  const bytes = new Uint8Array(clampedBytes);
  cryptoObj.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Constant-time string equality check to prevent timing side-channel leaks
 * when verifying HMAC signatures across runtimes without node:crypto.
 */
export function timingSafeEqualString(a: string, b: string): boolean {
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  if (aBytes.length !== bBytes.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i]! ^ bBytes[i]!;
  }
  return diff === 0;
}

/**
 * Computes lowercase hex HMAC-SHA256 digest using pure Web Crypto API (`crypto.subtle`)
 * with bounded `CryptoKey` caching (max 16 secrets).
 * Works identically in Node.js 20+, Modern Browsers, Cloudflare Workers, Deno, and Bun.
 */
export async function computeHmacSha256Hex(
  secret: string,
  message: string
): Promise<string> {
  const subtle = getSubtleCrypto();
  const cryptoKey = await getCachedHmacKey(secret);
  const sigBuffer = await subtle.sign(
    'HMAC',
    cryptoKey,
    toExactArrayBuffer(encoder.encode(message))
  );
  return bytesToHex(new Uint8Array(sigBuffer));
}

/**
 * Signs an Aegis outbound tenant status callback payload (`X-Notify-Signature`):
 * `HMAC-SHA256(signingSecret, "${timestamp}.${rawBody}")` -> hex digest.
 */
export async function signHmacSha256Payload(
  signingSecret: string,
  timestamp: string | number,
  rawBody = ''
): Promise<string> {
  const tsStr = String(timestamp);
  return computeHmacSha256Hex(signingSecret, `${tsStr}.${rawBody}`);
}

function normalizePathAndQuery(pathAndQuery: string): string {
  const trimmed = pathAndQuery.trim();
  if (!trimmed) {
    throw new Error('Tenant HMAC v2 signing requires a non-empty pathAndQuery');
  }
  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    return `${parsed.pathname || '/'}${parsed.search}`;
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

/**
 * Builds the canonical Tenant Inbound HMAC v2 signing payload:
 * `${METHOD}\n${pathAndQuery}\n${appIdentifier}\n${timestamp}\n${nonce}\n${rawBody}`
 */
export function buildTenantHmacCanonicalPayload(params: {
  method: string;
  pathAndQuery: string;
  appIdentifier: string;
  timestamp: string | number;
  nonce: string;
  rawBody?: string;
}): string {
  const method = params.method.trim().toUpperCase();
  if (!method) {
    throw new Error('Tenant HMAC v2 signing requires a non-empty HTTP method');
  }
  const pathAndQuery = normalizePathAndQuery(params.pathAndQuery);
  const appIdentifier = params.appIdentifier.trim();
  if (!appIdentifier) {
    throw new Error('Tenant HMAC v2 signing requires a non-empty appIdentifier');
  }
  const nonce = params.nonce.trim();
  if (!TENANT_HMAC_NONCE_REGEX.test(nonce)) {
    throw new Error(
      'Tenant HMAC v2 nonce must match /^[A-Za-z0-9_-]{16,128}$/'
    );
  }
  return `${method}\n${pathAndQuery}\n${appIdentifier}\n${String(params.timestamp)}\n${nonce}\n${params.rawBody ?? ''}`;
}

/**
 * Signs a Tenant Inbound HMAC v2 HTTP request using pure Web Crypto (`crypto.subtle`).
 */
export async function signTenantHmacRequest(params: {
  signingSecret: string;
  method: string;
  pathAndQuery: string;
  appIdentifier: string;
  timestamp: string | number;
  nonce: string;
  rawBody?: string;
}): Promise<string> {
  if (!params.signingSecret) {
    throw new Error('Tenant HMAC v2 signing requires a non-empty signingSecret');
  }
  const canonical = buildTenantHmacCanonicalPayload({
    method: params.method,
    pathAndQuery: params.pathAndQuery,
    appIdentifier: params.appIdentifier,
    timestamp: params.timestamp,
    nonce: params.nonce,
    rawBody: params.rawBody
  });
  return computeHmacSha256Hex(params.signingSecret, canonical);
}

/**
 * Builds the `X-App-Code`, `X-Timestamp`, `X-Nonce`, and `X-Signature` headers expected by
 * Aegis's strict multi-tenant inbound HMAC v2 authentication middleware.
 */
export async function buildHmacAuthHeaders(params: {
  appIdentifier: string;
  signingSecret: string;
  method: string;
  pathAndQuery: string;
  rawBody?: string;
  timestampMs?: number;
  nonce?: string;
}): Promise<HmacSignedHeaders> {
  const appIdentifier = params.appIdentifier.trim();
  if (!appIdentifier) {
    throw new Error(
      'HMAC authentication requires appCode or appId to populate X-App-Code'
    );
  }
  if (!params.signingSecret) {
    throw new Error('HMAC authentication requires a non-empty signingSecret');
  }
  const ts = String(params.timestampMs ?? Date.now());
  const nonce =
    params.nonce !== undefined ? params.nonce.trim() : generateHmacNonce(16);
  if (!TENANT_HMAC_NONCE_REGEX.test(nonce)) {
    throw new Error(
      'HMAC authentication nonce must match /^[A-Za-z0-9_-]{16,128}$/'
    );
  }
  const signature = await signTenantHmacRequest({
    signingSecret: params.signingSecret,
    method: params.method,
    pathAndQuery: params.pathAndQuery,
    appIdentifier,
    timestamp: ts,
    nonce,
    rawBody: params.rawBody ?? ''
  });
  return {
    'X-App-Code': appIdentifier,
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-Signature': signature
  };
}

function readHeaderCaseInsensitive(
  headers: Record<string, string | string[] | undefined> | Headers,
  name: string
): string | undefined {
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const record = headers as Record<string, string | string[] | undefined>;
  const targetLower = name.toLowerCase();
  for (const [k, v] of Object.entries(record)) {
    if (k.toLowerCase() === targetLower) {
      if (Array.isArray(v)) return v[0];
      return v;
    }
  }
  return undefined;
}

function parseOptionalHeaderInt(raw: string | undefined): number | undefined {
  const trimmed = raw?.trim();
  if (!trimmed || !/^-?\d+$/.test(trimmed)) return undefined;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) ? num : undefined;
}

/**
 * Verifies an incoming Aegis tenant status callback (`webhookCallbackUrl`)
 * signed with `X-Notify-Timestamp` and `X-Notify-Signature` (`${timestamp}.${rawBody}`)
 * using Web Crypto `crypto.subtle.verify('HMAC', ...)`.
 */
export async function verifyWebhookCallbackSignature(params: {
  signingSecret: string;
  rawBody: string;
  headers: Record<string, string | string[] | undefined> | Headers;
  maxSkewMs?: number;
  nowMs?: number;
}): Promise<VerifyCallbackResult> {
  if (!params.signingSecret) {
    throw new Error('verifyWebhookCallbackSignature requires a non-empty signingSecret');
  }

  const tsHeader = readHeaderCaseInsensitive(
    params.headers,
    'x-notify-timestamp'
  )?.trim();
  const sigHeader = readHeaderCaseInsensitive(
    params.headers,
    'x-notify-signature'
  )?.trim();

  if (!tsHeader || !sigHeader) {
    return { valid: false, reason: 'MISSING_HEADERS' };
  }

  if (!/^-?\d+$/.test(tsHeader)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const tsMs = Number(tsHeader);
  if (!Number.isSafeInteger(tsMs)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }

  const maxSkewMs = params.maxSkewMs ?? 5 * 60 * 1000;
  const nowMs = params.nowMs ?? Date.now();
  if (Math.abs(nowMs - tsMs) > maxSkewMs) {
    return { valid: false, reason: 'TIMESTAMP_EXPIRED', timestampMs: tsMs };
  }

  const sigBytes = hexToBytes(sigHeader);
  if (!sigBytes || sigBytes.byteLength !== 32) {
    return { valid: false, reason: 'SIGNATURE_MISMATCH', timestampMs: tsMs };
  }

  const subtle = getSubtleCrypto();
  const cryptoKey = await getCachedHmacKey(params.signingSecret);
  const sigValid = await subtle.verify(
    'HMAC',
    cryptoKey,
    toExactArrayBuffer(sigBytes),
    toExactArrayBuffer(encoder.encode(`${tsHeader}.${params.rawBody}`))
  );

  if (!sigValid) {
    return { valid: false, reason: 'SIGNATURE_MISMATCH', timestampMs: tsMs };
  }

  const callbackId =
    readHeaderCaseInsensitive(params.headers, 'x-notify-callback-id')?.trim() ||
    undefined;
  const eventType =
    readHeaderCaseInsensitive(params.headers, 'x-notify-event')?.trim() ||
    undefined;
  const attempt = parseOptionalHeaderInt(
    readHeaderCaseInsensitive(params.headers, 'x-notify-attempt')
  );
  const replayCount = parseOptionalHeaderInt(
    readHeaderCaseInsensitive(params.headers, 'x-notify-replay-count')
  );

  return {
    valid: true,
    ...(callbackId !== undefined ? { callbackId } : {}),
    ...(eventType !== undefined ? { eventType } : {}),
    ...(attempt !== undefined ? { attempt } : {}),
    ...(replayCount !== undefined ? { replayCount } : {}),
    timestampMs: tsMs
  };
}
