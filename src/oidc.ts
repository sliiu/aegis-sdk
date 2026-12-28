import {
  decodeBase64Url,
  decodeUtf8,
  encodeBase64Url,
  encodeBytesToBase64,
  encodeUtf8,
  toExactArrayBuffer
} from './base64.js';

export { decodeBase64Url, encodeBase64Url };

export type OidcSigningAlgorithm = 'ES256' | 'RS256';

export interface OidcJwk {
  kty: 'EC' | 'RSA' | (string & {});
  kid: string;
  use?: string;
  key_ops?: string[];
  alg?: OidcSigningAlgorithm | (string & {});
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  [key: string]: unknown;
}

export interface OidcJwksDocument {
  keys: OidcJwk[];
}

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  revocation_endpoint?: string;
  introspection_endpoint?: string;
  end_session_endpoint?: string;
  device_authorization_endpoint?: string;
  grant_types_supported?: string[];
  response_types_supported?: string[];
  response_modes_supported?: string[];
  subject_types_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  code_challenge_methods_supported?: string[];
  scopes_supported?: string[];
  claims_supported?: string[];
  backchannel_logout_supported?: boolean;
  backchannel_logout_session_supported?: boolean;
}

export interface OidcTokenSet {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

export interface OidcTokenIntrospection {
  active: boolean;
  scope?: string;
  client_id?: string;
  username?: string;
  token_type?: 'Bearer' | (string & {});
  exp?: number;
  iat?: number;
  nbf?: number;
  sub?: string;
  aud?: string | string[];
  iss?: string;
  jti?: string;
  app_id?: string | null;
  app_code?: string | null;
  roles?: string[];
  is_platform_admin?: boolean;
}

export interface OidcEndSessionResult {
  loggedOut: boolean;
  postLogoutRedirectUri?: string | null;
  backchannelNotifiedClients: string[];
}

export interface OidcDeviceAuthorizationResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string;
  expires_in: number;
  interval: number;
}

export type OidcDeviceCodeStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'DENIED'
  | 'CONSUMED'
  | 'EXPIRED';

export interface OidcDeviceCodeInspection {
  id: string;
  userCode: string;
  clientId: string;
  clientName: string;
  appName?: string | null;
  scopes: string[];
  status: OidcDeviceCodeStatus;
  approvedByUserId?: string | null;
  approvedByDisplayName?: string | null;
  expiresAt: string;
  createdAt: string;
}

export interface OidcCountryItem {
  alpha2Code: string;
  alpha2_code: string;
  callingCode: string;
  calling_code: string;
  name: string;
  localName: string;
  local_name: string;
  flagEmoji: string;
  stripLeadingZero: boolean;
  minDigits: number;
  maxDigits: number;
  mobilePattern?: string;
  isActive: boolean;
  is_active: boolean;
}

export type OidcOtpChannelType = 'sms' | 'email';

export type OidcOtpPurpose =
  | 'login'
  | 'register'
  | 'bind'
  | 'reset_password'
  | 'two_factor'
  | 'step_up';

export interface OidcSendCodeResponse {
  sent: boolean;
  channel: OidcOtpChannelType;
  purpose: OidcOtpPurpose;
  maskedTarget: string;
  normalizedTarget: string;
  expiresInSeconds: number;
  cooldownSeconds: number;
  notificationOrderId?: string;
  sandboxCodePreview?: string;
}

export interface OidcUserInfoClaims {
  sub: string;
  preferred_username?: string;
  name?: string;
  picture?: string | null;
  locale?: string;
  zoneinfo?: string;
  email?: string | null;
  email_verified?: boolean;
  phone_number?: string | null;
  phone_number_verified?: boolean;
  phone_country_code?: string | null;
  phone_alpha2?: string | null;
  roles?: string[];
  permissions?: string[];
  app_roles?: Record<string, { roles: string[]; permissions: string[] }>;
  is_platform_admin?: boolean;
  updated_at?: number;
  [key: string]: unknown;
}

export interface OidcJwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
  crit?: string[];
  [key: string]: unknown;
}

export interface OidcJwtClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  azp?: string;
  nonce?: string;
  client_id?: string;
  app_id?: string | null;
  app_code?: string | null;
  scope?: string;
  gty?: string;
  sid?: string;
  username?: string;
  name?: string;
  email?: string | null;
  phone_number?: string | null;
  phone_country_code?: string | null;
  roles?: string[];
  permissions?: string[];
  is_platform_admin?: boolean;
  amr?: string[];
  acr?: string;
  jti?: string;
  iat: number;
  exp: number;
  nbf?: number;
  [key: string]: unknown;
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export type OidcPasskeyTransport =
  | 'internal'
  | 'hybrid'
  | 'usb'
  | 'nfc'
  | 'ble';

export type OidcPasskeyDeviceType = 'singleDevice' | 'multiDevice';

export type OidcPasskeyAlgLabel = 'ES256' | 'RS256' | 'EdDSA';

export interface OidcPasskeyCredential {
  id: string;
  userId: string;
  credentialId: string;
  coseAlg: number;
  algLabel: OidcPasskeyAlgLabel;
  signCount: number;
  transports: OidcPasskeyTransport[];
  aaguid: string;
  deviceType: OidcPasskeyDeviceType;
  backedUp: boolean;
  name: string;
  lastUsedAt?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface OidcPasskeyRegistrationOptions {
  ceremonyToken: string;
  publicKey: {
    rp: {
      name: string;
      id: string;
    };
    user: {
      id: string;
      name: string;
      displayName: string;
    };
    challenge: string;
    pubKeyCredParams: Array<{
      type: 'public-key';
      alg: number;
    }>;
    timeout: number;
    attestation?: 'none' | 'direct';
    authenticatorSelection?: {
      authenticatorAttachment?: 'platform' | 'cross-platform';
      residentKey?: 'preferred' | 'required';
      requireResidentKey?: boolean;
      userVerification?: 'preferred' | 'required';
    };
    excludeCredentials?: Array<{
      type: 'public-key';
      id: string;
      transports?: OidcPasskeyTransport[];
    }>;
  };
}

export interface OidcPasskeyAuthenticationOptions {
  ceremonyToken: string;
  publicKey: {
    challenge: string;
    timeout: number;
    rpId: string;
    userVerification?: 'preferred' | 'required';
    allowCredentials?: Array<{
      type: 'public-key';
      id: string;
      transports?: OidcPasskeyTransport[];
    }>;
  };
}

export interface OidcPasskeyAttestationCredential {
  id: string;
  rawId?: string;
  type: 'public-key';
  authenticatorAttachment?: string | null;
  clientExtensionResults?: Record<string, unknown>;
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: Array<OidcPasskeyTransport | (string & {})>;
    publicKey?: string;
    publicKeyAlgorithm?: number;
    authenticatorData?: string;
  };
}

export interface OidcPasskeyAssertionCredential {
  id: string;
  rawId?: string;
  type: 'public-key';
  authenticatorAttachment?: string | null;
  clientExtensionResults?: Record<string, unknown>;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null;
  };
}

export interface OidcPortalLoginResult {
  authenticated: boolean;
  requires2fa: boolean;
  requires_2fa: boolean;
  twoFactorToken?: string;
  two_factor_token?: string;
  twoFactorMethods?: {
    totp: boolean;
    recoveryCode: boolean;
    passkey: boolean;
    passkeysCount: number;
    smsOtp: boolean;
    maskedPhone?: string | null;
    emailOtp: boolean;
    maskedEmail?: string | null;
  };
  mustChangePassword?: boolean;
  must_change_password?: boolean;
  sessionToken?: string;
  sessionId?: string;
  expiresAt?: string;
  amr?: string[];
  acr?: string;
  user?: Record<string, unknown>;
  tokens?: OidcTokenSet;
}

export class OidcProtocolError extends Error {
  readonly statusCode: number;
  readonly oauthError: string;
  readonly errorDescription: string;

  constructor(
    statusCode: number,
    oauthError: string,
    errorDescription: string
  ) {
    super(errorDescription || oauthError);
    this.name = 'OidcProtocolError';
    this.statusCode = statusCode;
    this.oauthError = oauthError;
    this.errorDescription = errorDescription;
  }
}

const DEFAULT_OIDC_TIMEOUT_MS = 8_000;

function encodeBasicClientAuth(clientId: string, clientSecret: string): string {
  const raw = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
  return `Basic ${encodeBytesToBase64(encodeUtf8(raw))}`;
}

function normalizeScopeList(scope?: string | string[]): string {
  if (!scope) return 'openid profile email';
  if (Array.isArray(scope)) {
    return scope
      .map((s) => s.trim())
      .filter(Boolean)
      .join(' ');
  }
  return scope.trim();
}

function cleanIssuerUrl(issuerBaseUrl: string): string {
  const clean = issuerBaseUrl.trim().replace(/\/+$/, '');
  if (!clean) {
    throw new Error('issuerBaseUrl must be non-empty');
  }
  return clean;
}

function truncateErrorText(text: string, maxChars = 300): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxChars) return trimmed;
  return `${trimmed.slice(0, maxChars - 3)}...`;
}

async function fetchOidcWithTimeout(
  rawFetch: typeof globalThis.fetch | undefined,
  url: string,
  init: RequestInit,
  options?: {
    timeoutMs?: number;
    signal?: AbortSignal;
  }
): Promise<Response> {
  const fetchFn = rawFetch ?? globalThis.fetch;
  if (!fetchFn) {
    throw new Error('No global fetch found; pass options.fetch');
  }
  const boundFetch = fetchFn.bind(globalThis);
  const timeoutMs = Math.max(100, options?.timeoutMs ?? DEFAULT_OIDC_TIMEOUT_MS);

  if (options?.signal?.aborted) {
    throw options.signal.reason instanceof Error
      ? options.signal.reason
      : new Error('OIDC request aborted');
  }

  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => {
    controller.abort(options?.signal?.reason);
  };
  if (options?.signal) {
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    return await boundFetch(url, {
      ...init,
      signal: controller.signal
    });
  } catch (err) {
    if (timedOut && !options?.signal?.aborted) {
      throw new OidcProtocolError(
        408,
        'request_timeout',
        `OIDC HTTP request to ${url} timed out after ${timeoutMs}ms`
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (options?.signal) {
      options.signal.removeEventListener('abort', onExternalAbort);
    }
  }
}

/**
 * Generates an RFC 7636 PKCE `S256` codeVerifier and SHA-256 Base64URL codeChallenge
 * using pure Web Crypto (`globalThis.crypto`).
 */
export async function generatePkcePair(byteLength = 32): Promise<PkcePair> {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.getRandomValues || !cryptoObj?.subtle) {
    throw new Error('Web Crypto API is required to generate PKCE S256 pair');
  }
  const randomBytes = new Uint8Array(Math.max(32, Math.min(96, byteLength)));
  cryptoObj.getRandomValues(randomBytes);
  const codeVerifier = encodeBase64Url(randomBytes);
  const verifierBytes = encodeUtf8(codeVerifier);
  const digest = await cryptoObj.subtle.digest(
    'SHA-256',
    toExactArrayBuffer(verifierBytes)
  );
  const codeChallenge = encodeBase64Url(new Uint8Array(digest));
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256'
  };
}

// ============================================================================
// Pure Web Crypto RFC 6238 TOTP Dynamic Code Generator (Zero Dependencies)
// ============================================================================

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32Secret(secretBase32: string): Uint8Array {
  if (typeof secretBase32 !== 'string') {
    throw new Error('TOTP secret must be a Base32 string');
  }
  const cleaned = secretBase32
    .toUpperCase()
    .replace(/=+$/g, '')
    .replace(/[\s-]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx < 0) {
      throw new Error(`Invalid Base32 character in TOTP secret: ${cleaned[i]}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/**
 * Generates an RFC 6238 TOTP dynamic code (6..8 digits) using pure Web Crypto
 * (`HMAC-SHA1`, `HMAC-SHA256`, or `HMAC-SHA512`).
 */
export async function generateWebCryptoTotpCode(
  secretBase32: string,
  options?: {
    timestampMs?: number;
    stepSeconds?: number;
    digits?: number;
    hash?: 'SHA-1' | 'SHA-256' | 'SHA-512';
  }
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto is required to generate TOTP codes');
  }
  const stepSeconds = options?.stepSeconds ?? 30;
  if (!Number.isFinite(stepSeconds) || stepSeconds <= 0) {
    throw new Error('TOTP stepSeconds must be a positive number (> 0)');
  }
  const digits = options?.digits ?? 6;
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new Error('TOTP digits must be an integer between 6 and 8');
  }
  const hash = options?.hash ?? 'SHA-1';
  if (hash !== 'SHA-1' && hash !== 'SHA-256' && hash !== 'SHA-512') {
    throw new Error(`Unsupported TOTP HMAC hash algorithm: ${String(hash)}`);
  }
  const nowMs = options?.timestampMs ?? Date.now();
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new Error('TOTP timestampMs must be a non-negative finite number');
  }

  const secretBytes = decodeBase32Secret(secretBase32);
  if (secretBytes.byteLength === 0) {
    throw new Error('TOTP Base32 secret must decode to at least 1 byte');
  }

  const counter = Math.floor(nowMs / 1000 / stepSeconds);
  const counterBytes = new Uint8Array(8);
  let remaining = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = remaining & 0xff;
    remaining = Math.floor(remaining / 256);
  }

  const hmacKey = await subtle.importKey(
    'raw',
    toExactArrayBuffer(secretBytes),
    { name: 'HMAC', hash },
    false,
    ['sign']
  );
  const macBuf = await subtle.sign(
    'HMAC',
    hmacKey,
    toExactArrayBuffer(counterBytes)
  );
  const hmac = new Uint8Array(macBuf);
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const binary =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

// ============================================================================
// Browser WebAuthn Passkey Adapter + Pure Web Crypto Virtual Passkey Signer
// ============================================================================

export function isBrowserPasskeySupported(): boolean {
  const g = globalThis as unknown as {
    PublicKeyCredential?: unknown;
    navigator?: { credentials?: { create?: unknown; get?: unknown } };
  };
  return Boolean(
    typeof g.PublicKeyCredential !== 'undefined' &&
      g.navigator?.credentials &&
      typeof g.navigator.credentials.create === 'function' &&
      typeof g.navigator.credentials.get === 'function'
  );
}

export async function startBrowserPasskeyRegistration(
  options: OidcPasskeyRegistrationOptions
): Promise<OidcPasskeyAttestationCredential> {
  if (!isBrowserPasskeySupported()) {
    throw new Error('当前浏览器环境不支持 WebAuthn Passkey API');
  }
  const pk = options.publicKey;
  const nav = (
    globalThis as unknown as {
      navigator: {
        credentials: {
          create: (opts: unknown) => Promise<unknown>;
        };
      };
    }
  ).navigator;

  const created = (await nav.credentials.create({
    publicKey: {
      rp: pk.rp,
      user: {
        id: toExactArrayBuffer(decodeBase64Url(pk.user.id)),
        name: pk.user.name,
        displayName: pk.user.displayName
      },
      challenge: toExactArrayBuffer(decodeBase64Url(pk.challenge)),
      pubKeyCredParams: pk.pubKeyCredParams,
      timeout: pk.timeout,
      attestation: pk.attestation ?? 'none',
      authenticatorSelection: pk.authenticatorSelection,
      excludeCredentials: (pk.excludeCredentials ?? []).map((item) => ({
        type: 'public-key' as const,
        id: toExactArrayBuffer(decodeBase64Url(item.id)),
        ...(item.transports ? { transports: item.transports } : {})
      }))
    }
  })) as {
    id: string;
    rawId: ArrayBuffer;
    type: string;
    authenticatorAttachment?: string | null;
    getClientExtensionResults?: () => Record<string, unknown>;
    response: {
      clientDataJSON: ArrayBuffer;
      attestationObject: ArrayBuffer;
      getTransports?: () => string[];
      getPublicKey?: () => ArrayBuffer | null;
      getPublicKeyAlgorithm?: () => number;
      getAuthenticatorData?: () => ArrayBuffer;
    };
  } | null;

  if (!created) {
    throw new Error('用户取消或未完成 Passkey 创建');
  }

  const rawIdB64 = encodeBase64Url(new Uint8Array(created.rawId));
  const pubKeyBuf = created.response.getPublicKey?.() ?? null;
  const authDataBuf = created.response.getAuthenticatorData?.();
  const extResults = created.getClientExtensionResults?.();
  const transports = (created.response.getTransports?.() ?? []).filter(
    (t): t is OidcPasskeyTransport =>
      t === 'internal' ||
      t === 'hybrid' ||
      t === 'usb' ||
      t === 'nfc' ||
      t === 'ble'
  );

  return {
    id: rawIdB64,
    rawId: rawIdB64,
    type: 'public-key',
    authenticatorAttachment: created.authenticatorAttachment ?? null,
    ...(extResults ? { clientExtensionResults: extResults } : {}),
    response: {
      clientDataJSON: encodeBase64Url(
        new Uint8Array(created.response.clientDataJSON)
      ),
      attestationObject: encodeBase64Url(
        new Uint8Array(created.response.attestationObject)
      ),
      ...(transports.length > 0 ? { transports } : {}),
      ...(pubKeyBuf
        ? { publicKey: encodeBase64Url(new Uint8Array(pubKeyBuf)) }
        : {}),
      ...(typeof created.response.getPublicKeyAlgorithm === 'function'
        ? { publicKeyAlgorithm: created.response.getPublicKeyAlgorithm() }
        : {}),
      ...(authDataBuf
        ? { authenticatorData: encodeBase64Url(new Uint8Array(authDataBuf)) }
        : {})
    }
  };
}

export async function startBrowserPasskeyAuthentication(
  options: OidcPasskeyAuthenticationOptions
): Promise<OidcPasskeyAssertionCredential> {
  if (!isBrowserPasskeySupported()) {
    throw new Error('当前浏览器环境不支持 WebAuthn Passkey API');
  }
  const pk = options.publicKey;
  const nav = (
    globalThis as unknown as {
      navigator: {
        credentials: {
          get: (opts: unknown) => Promise<unknown>;
        };
      };
    }
  ).navigator;

  const assertion = (await nav.credentials.get({
    publicKey: {
      challenge: toExactArrayBuffer(decodeBase64Url(pk.challenge)),
      timeout: pk.timeout,
      rpId: pk.rpId,
      userVerification: pk.userVerification ?? 'preferred',
      allowCredentials: (pk.allowCredentials ?? []).map((item) => ({
        type: 'public-key' as const,
        id: toExactArrayBuffer(decodeBase64Url(item.id)),
        ...(item.transports ? { transports: item.transports } : {})
      }))
    }
  })) as {
    id: string;
    rawId: ArrayBuffer;
    type: string;
    authenticatorAttachment?: string | null;
    getClientExtensionResults?: () => Record<string, unknown>;
    response: {
      clientDataJSON: ArrayBuffer;
      authenticatorData: ArrayBuffer;
      signature: ArrayBuffer;
      userHandle?: ArrayBuffer | null;
    };
  } | null;

  if (!assertion) {
    throw new Error('用户取消或未完成 Passkey 验证');
  }

  const rawIdB64 = encodeBase64Url(new Uint8Array(assertion.rawId));
  const extResults = assertion.getClientExtensionResults?.();
  return {
    id: rawIdB64,
    rawId: rawIdB64,
    type: 'public-key',
    authenticatorAttachment: assertion.authenticatorAttachment ?? null,
    ...(extResults ? { clientExtensionResults: extResults } : {}),
    response: {
      clientDataJSON: encodeBase64Url(
        new Uint8Array(assertion.response.clientDataJSON)
      ),
      authenticatorData: encodeBase64Url(
        new Uint8Array(assertion.response.authenticatorData)
      ),
      signature: encodeBase64Url(new Uint8Array(assertion.response.signature)),
      userHandle: assertion.response.userHandle
        ? encodeBase64Url(new Uint8Array(assertion.response.userHandle))
        : null
    }
  };
}

function concatUint8Arrays(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function trimPositiveIntegerDer(raw: Uint8Array): Uint8Array {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) {
    start += 1;
  }
  const sliced = raw.subarray(start);
  if ((sliced[0]! & 0x80) !== 0) {
    const padded = new Uint8Array(sliced.length + 1);
    padded[0] = 0;
    padded.set(sliced, 1);
    return padded;
  }
  return sliced;
}

export function p1363ToDerEcdsaSignature(p1363Sig: Uint8Array): Uint8Array {
  if (p1363Sig.length !== 64) {
    throw new Error(`Expected 64-byte P-256 P1363 signature, got ${p1363Sig.length}`);
  }
  const r = trimPositiveIntegerDer(p1363Sig.subarray(0, 32));
  const s = trimPositiveIntegerDer(p1363Sig.subarray(32, 64));
  const rSeq = new Uint8Array(2 + r.length);
  rSeq[0] = 0x02;
  rSeq[1] = r.length;
  rSeq.set(r, 2);
  const sSeq = new Uint8Array(2 + s.length);
  sSeq[0] = 0x02;
  sSeq[1] = s.length;
  sSeq.set(s, 2);
  const totalLen = rSeq.length + sSeq.length;
  const der = new Uint8Array(2 + totalLen);
  der[0] = 0x30;
  der[1] = totalLen;
  der.set(rSeq, 2);
  der.set(sSeq, 2 + rSeq.length);
  return der;
}

function encodeCoseEc2P256Key(xBytes: Uint8Array, yBytes: Uint8Array): Uint8Array {
  if (xBytes.length !== 32 || yBytes.length !== 32) {
    throw new Error('ECDSA P-256 x/y coordinates must be 32 bytes each');
  }
  // CBOR map(5): { 1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32) }
  return concatUint8Arrays([
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    xBytes,
    new Uint8Array([0x22, 0x58, 0x20]),
    yBytes
  ]);
}

function encodeNoneAttestationCbor(authData: Uint8Array): Uint8Array {
  const bstrHeader =
    authData.length < 24
      ? new Uint8Array([0x40 | authData.length])
      : authData.length < 256
        ? new Uint8Array([0x58, authData.length])
        : new Uint8Array([
            0x59,
            (authData.length >>> 8) & 0xff,
            authData.length & 0xff
          ]);
  // CBOR map(3): { "fmt": "none", "attStmt": {}, "authData": bstr }
  return concatUint8Arrays([
    new Uint8Array([
      0xa3,
      0x63,
      0x66,
      0x6d,
      0x74,
      0x64,
      0x6e,
      0x6f,
      0x6e,
      0x65,
      0x67,
      0x61,
      0x74,
      0x74,
      0x53,
      0x74,
      0x6d,
      0x74,
      0xa0,
      0x68,
      0x61,
      0x75,
      0x74,
      0x68,
      0x44,
      0x61,
      0x74,
      0x61
    ]),
    bstrHeader,
    authData
  ]);
}

export interface VirtualPasskeyExportedState {
  credentialId: string;
  rpId: string;
  userHandle: string;
  signCount: number;
  userVerified: boolean;
  backedUp: boolean;
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

export interface VirtualPasskeyAuthenticator {
  readonly credentialId: string;
  getSignCount(): number;
  setSignCount(nextCount: number): void;
  exportState(): Promise<VirtualPasskeyExportedState>;
  createAttestation(
    options: OidcPasskeyRegistrationOptions,
    origin: string
  ): Promise<OidcPasskeyAttestationCredential>;
  signAssertion(
    options: OidcPasskeyAuthenticationOptions,
    origin: string,
    overrides?: {
      signCountOverride?: number;
      userVerifiedOverride?: boolean;
    }
  ): Promise<OidcPasskeyAssertionCredential>;
}

/**
 * Pure Web Crypto (`ECDSA P-256` + RFC 8949 CBOR/COSE) software FIDO2 Passkey authenticator
 * for headless CLI/SDK flows, non-HTTPS dev sandboxes, and automated integration tests.
 */
export async function createVirtualPasskeyAuthenticator(options?: {
  credentialId?: string;
  initialSignCount?: number;
  userVerified?: boolean;
  backupEligible?: boolean;
  backedUp?: boolean;
  transports?: OidcPasskeyTransport[];
  restoredState?: VirtualPasskeyExportedState;
}): Promise<VirtualPasskeyAuthenticator> {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle || !cryptoObj?.getRandomValues) {
    throw new Error('Web Crypto API is required for VirtualPasskeyAuthenticator');
  }

  let privateKey: CryptoKey;
  let publicKey: CryptoKey;
  let credentialId: string;
  let signCount: number;
  let rpId = options?.restoredState?.rpId || 'localhost';
  let userHandle = options?.restoredState?.userHandle || '';
  const defaultUv =
    options?.userVerified ?? options?.restoredState?.userVerified ?? true;
  const backupEligible = options?.backupEligible ?? true;
  const backedUp =
    options?.backedUp ?? options?.restoredState?.backedUp ?? true;
  const transports: OidcPasskeyTransport[] = options?.transports ?? [
    'internal',
    'hybrid'
  ];

  if (options?.restoredState) {
    credentialId = options.restoredState.credentialId;
    signCount = options.restoredState.signCount;
    privateKey = await cryptoObj.subtle.importKey(
      'jwk',
      options.restoredState.privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign']
    );
    publicKey = await cryptoObj.subtle.importKey(
      'jwk',
      options.restoredState.publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
  } else {
    const pair = await cryptoObj.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
    if (options?.credentialId) {
      credentialId = options.credentialId;
    } else {
      const rand = new Uint8Array(24);
      cryptoObj.getRandomValues(rand);
      credentialId = encodeBase64Url(rand);
    }
    signCount = options?.initialSignCount ?? 1;
  }

  return {
    get credentialId() {
      return credentialId;
    },
    getSignCount() {
      return signCount;
    },
    setSignCount(nextCount: number) {
      signCount = nextCount;
    },
    async exportState(): Promise<VirtualPasskeyExportedState> {
      const [privateJwk, publicJwk] = await Promise.all([
        cryptoObj.subtle.exportKey('jwk', privateKey),
        cryptoObj.subtle.exportKey('jwk', publicKey)
      ]);
      return {
        credentialId,
        rpId,
        userHandle,
        signCount,
        userVerified: defaultUv,
        backedUp,
        privateJwk,
        publicJwk
      };
    },
    async createAttestation(
      regOptions: OidcPasskeyRegistrationOptions,
      origin: string
    ): Promise<OidcPasskeyAttestationCredential> {
      rpId = regOptions.publicKey.rp.id;
      userHandle = regOptions.publicKey.user.id;

      const clientDataBytes = encodeUtf8(
        JSON.stringify({
          type: 'webauthn.create',
          challenge: regOptions.publicKey.challenge,
          origin,
          crossOrigin: false
        })
      );

      const rpIdHash = new Uint8Array(
        await cryptoObj.subtle.digest(
          'SHA-256',
          toExactArrayBuffer(encodeUtf8(rpId))
        )
      );

      let flags = 0x01 | 0x40; // UP + AT
      if (defaultUv) flags |= 0x04;
      if (backupEligible) flags |= 0x08;
      if (backupEligible && backedUp) flags |= 0x10;

      const countBytes = new Uint8Array(4);
      new DataView(countBytes.buffer).setUint32(0, signCount, false);

      // Aegis Virtual Passkey 16-byte AAGUID ("AegisPasskeyV101")
      const aaguid = new Uint8Array([
        0x41, 0x65, 0x67, 0x69, 0x73, 0x50, 0x61, 0x73, 0x73, 0x6b, 0x65, 0x79,
        0x56, 0x31, 0x30, 0x31
      ]);

      const credIdBytes = decodeBase64Url(credentialId);
      const credLenBytes = new Uint8Array(2);
      new DataView(credLenBytes.buffer).setUint16(0, credIdBytes.length, false);

      const pubJwk = await cryptoObj.subtle.exportKey('jwk', publicKey);
      const coseKeyBytes = encodeCoseEc2P256Key(
        decodeBase64Url(pubJwk.x!),
        decodeBase64Url(pubJwk.y!)
      );

      const authData = concatUint8Arrays([
        rpIdHash,
        new Uint8Array([flags]),
        countBytes,
        aaguid,
        credLenBytes,
        credIdBytes,
        coseKeyBytes
      ]);

      const attestationObject = encodeNoneAttestationCbor(authData);
      const spkiBuf = await cryptoObj.subtle.exportKey('spki', publicKey);

      return {
        id: credentialId,
        rawId: credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: encodeBase64Url(clientDataBytes),
          attestationObject: encodeBase64Url(attestationObject),
          authenticatorData: encodeBase64Url(authData),
          publicKey: encodeBase64Url(new Uint8Array(spkiBuf)),
          publicKeyAlgorithm: -7,
          transports
        }
      };
    },
    async signAssertion(
      authOptions: OidcPasskeyAuthenticationOptions,
      origin: string,
      overrides?: {
        signCountOverride?: number;
        userVerifiedOverride?: boolean;
      }
    ): Promise<OidcPasskeyAssertionCredential> {
      const targetRpId = authOptions.publicKey.rpId || rpId;

      if (overrides?.signCountOverride !== undefined) {
        signCount = overrides.signCountOverride;
      } else {
        signCount += 1;
      }

      const clientDataBytes = encodeUtf8(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: authOptions.publicKey.challenge,
          origin,
          crossOrigin: false
        })
      );

      const rpIdHash = new Uint8Array(
        await cryptoObj.subtle.digest(
          'SHA-256',
          toExactArrayBuffer(encodeUtf8(targetRpId))
        )
      );

      const uv = overrides?.userVerifiedOverride ?? defaultUv;
      let flags = 0x01; // UP
      if (uv) flags |= 0x04;
      if (backupEligible) flags |= 0x08;
      if (backupEligible && backedUp) flags |= 0x10;

      const countBytes = new Uint8Array(4);
      new DataView(countBytes.buffer).setUint32(0, signCount, false);

      const authData = concatUint8Arrays([
        rpIdHash,
        new Uint8Array([flags]),
        countBytes
      ]);

      const clientDataHash = new Uint8Array(
        await cryptoObj.subtle.digest(
          'SHA-256',
          toExactArrayBuffer(clientDataBytes)
        )
      );
      const signedPayload = concatUint8Arrays([authData, clientDataHash]);
      const p1363SigBuf = await cryptoObj.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        privateKey,
        toExactArrayBuffer(signedPayload)
      );
      const derSig = p1363ToDerEcdsaSignature(new Uint8Array(p1363SigBuf));

      return {
        id: credentialId,
        rawId: credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: encodeBase64Url(clientDataBytes),
          authenticatorData: encodeBase64Url(authData),
          signature: encodeBase64Url(derSig),
          userHandle: userHandle || null
        }
      };
    }
  };
}

/**
 * Decodes a 3-segment compact JWS (`header.payload.signature`) without verifying signature.
 */
export function decodeJwtUnverified<TClaims = OidcJwtClaims>(
  token: string
): {
  header: OidcJwtHeader;
  claims: TClaims;
  signingInput: string;
  signatureBytes: Uint8Array;
} {
  const parts = token.trim().split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error('Malformed JWT: expected 3 dot-separated segments');
  }
  const header = JSON.parse(
    decodeUtf8(decodeBase64Url(parts[0]))
  ) as OidcJwtHeader;
  const claims = JSON.parse(decodeUtf8(decodeBase64Url(parts[1]))) as TClaims;
  const signatureBytes = decodeBase64Url(parts[2]);
  return {
    header,
    claims,
    signingInput: `${parts[0]}.${parts[1]}`,
    signatureBytes
  };
}

export async function fetchOidcDiscovery(
  issuerBaseUrl: string,
  options?: {
    fetch?: typeof globalThis.fetch;
    timeoutMs?: number;
    signal?: AbortSignal;
  }
): Promise<OidcDiscoveryDocument> {
  const url = `${cleanIssuerUrl(issuerBaseUrl)}/.well-known/openid-configuration`;
  const resp = await fetchOidcWithTimeout(
    options?.fetch,
    url,
    {
      method: 'GET',
      headers: { Accept: 'application/json' }
    },
    { timeoutMs: options?.timeoutMs, signal: options?.signal }
  );
  if (!resp.ok) {
    throw new OidcProtocolError(
      resp.status,
      `http_${resp.status}`,
      `Failed to fetch OIDC discovery document (${resp.status})`
    );
  }
  return (await resp.json()) as OidcDiscoveryDocument;
}

export function buildOidcAuthorizeUrl(params: {
  issuerBaseUrl?: string;
  authorizationEndpoint?: string;
  clientId: string;
  redirectUri: string;
  scope?: string | string[];
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  prompt?: 'none' | 'login' | 'consent';
}): string {
  const endpoint =
    params.authorizationEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/authorize`
      : '');
  if (!endpoint) {
    throw new Error(
      'buildOidcAuthorizeUrl requires either issuerBaseUrl or authorizationEndpoint'
    );
  }
  const qs = new URLSearchParams({
    client_id: params.clientId.trim(),
    redirect_uri: params.redirectUri.trim(),
    response_type: 'code',
    scope: normalizeScopeList(params.scope)
  });
  if (params.state) qs.set('state', params.state);
  if (params.nonce) qs.set('nonce', params.nonce);
  if (params.codeChallenge) {
    qs.set('code_challenge', params.codeChallenge);
    qs.set('code_challenge_method', params.codeChallengeMethod || 'S256');
  }
  if (params.prompt) qs.set('prompt', params.prompt);
  return `${endpoint}${endpoint.includes('?') ? '&' : '?'}${qs.toString()}`;
}

async function postFormToTokenEndpoint<T>(params: {
  endpoint: string;
  form: Record<string, string | undefined>;
  clientId?: string;
  clientSecret?: string;
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded'
  };
  const formParams = new URLSearchParams();
  for (const [k, v] of Object.entries(params.form)) {
    if (v !== undefined && v !== '') {
      formParams.set(k, v);
    }
  }

  const effectiveMethod =
    params.authMethod ??
    (params.clientSecret ? 'client_secret_basic' : 'none');

  if (
    effectiveMethod === 'client_secret_basic' &&
    params.clientId &&
    params.clientSecret
  ) {
    headers.Authorization = encodeBasicClientAuth(
      params.clientId,
      params.clientSecret
    );
  } else if (params.clientId) {
    formParams.set('client_id', params.clientId);
    if (effectiveMethod === 'client_secret_post' && params.clientSecret) {
      formParams.set('client_secret', params.clientSecret);
    }
  }

  const resp = await fetchOidcWithTimeout(
    params.fetch,
    params.endpoint,
    {
      method: 'POST',
      headers,
      body: formParams.toString()
    },
    { timeoutMs: params.timeoutMs, signal: params.signal }
  );
  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = {
        error: 'invalid_response',
        error_description: truncateErrorText(text)
      };
    }
  }
  if (!resp.ok) {
    throw new OidcProtocolError(
      resp.status,
      String(parsed.error || `http_${resp.status}`),
      String(
        parsed.error_description ||
          parsed.message ||
          `OAuth error (${resp.status})`
      )
    );
  }
  return parsed as T;
}

export async function exchangeOidcAuthorizationCode(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  code: string;
  redirectUri: string;
  codeVerifier?: string;
  signingAlg?: OidcSigningAlgorithm;
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error(
      'exchangeOidcAuthorizationCode requires issuerBaseUrl or tokenEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcTokenSet>({
    endpoint,
    clientId: params.clientId.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      grant_type: 'authorization_code',
      code: params.code.trim(),
      redirect_uri: params.redirectUri.trim(),
      code_verifier: params.codeVerifier?.trim(),
      signing_alg: params.signingAlg
    }
  });
}

export async function exchangeOidcOtpToken(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  otpType: 'sms' | 'email' | 'totp' | 'recovery_code';
  code: string;
  identifier?: string;
  username?: string;
  email?: string;
  phoneCountryCode?: string;
  phone?: string;
  scope?: string | string[];
  signingAlg?: OidcSigningAlgorithm;
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error(
      'exchangeOidcOtpToken requires issuerBaseUrl or tokenEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcTokenSet>({
    endpoint,
    clientId: params.clientId.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      grant_type: 'urn:aegis:params:oauth:grant-type:otp',
      otp_type: params.otpType,
      code: params.code.trim(),
      identifier: params.identifier?.trim(),
      username: params.username?.trim(),
      email: params.email?.trim(),
      phone_country_code: params.phoneCountryCode?.trim(),
      phone: params.phone?.trim(),
      scope: params.scope ? normalizeScopeList(params.scope) : undefined,
      signing_alg: params.signingAlg
    }
  });
}

export async function exchangeOidcPasskeyToken(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  ceremonyToken: string;
  credential: OidcPasskeyAssertionCredential;
  scope?: string | string[];
  signingAlg?: OidcSigningAlgorithm;
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error(
      'exchangeOidcPasskeyToken requires issuerBaseUrl or tokenEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcTokenSet>({
    endpoint,
    clientId: params.clientId.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      grant_type: 'urn:aegis:params:oauth:grant-type:passkey',
      ceremony_token: params.ceremonyToken.trim(),
      credential: JSON.stringify(params.credential),
      scope: params.scope ? normalizeScopeList(params.scope) : undefined,
      signing_alg: params.signingAlg
    }
  });
}

export async function refreshOidcToken(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  refreshToken: string;
  scope?: string | string[];
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error('refreshOidcToken requires issuerBaseUrl or tokenEndpoint');
  }
  return postFormToTokenEndpoint<OidcTokenSet>({
    endpoint,
    clientId: params.clientId.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      grant_type: 'refresh_token',
      refresh_token: params.refreshToken.trim(),
      scope: params.scope ? normalizeScopeList(params.scope) : undefined
    }
  });
}

export async function fetchOidcClientCredentialsToken(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret: string;
  scope?: string | string[];
  signingAlg?: OidcSigningAlgorithm;
  authMethod?: 'client_secret_basic' | 'client_secret_post';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error(
      'fetchOidcClientCredentialsToken requires issuerBaseUrl or tokenEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcTokenSet>({
    endpoint,
    clientId: params.clientId.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod ?? 'client_secret_basic',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      grant_type: 'client_credentials',
      scope: params.scope ? normalizeScopeList(params.scope) : undefined,
      signing_alg: params.signingAlg
    }
  });
}

export async function startOidcDeviceAuthorization(params: {
  issuerBaseUrl?: string;
  deviceAuthorizationEndpoint?: string;
  clientId: string;
  scope?: string | string[];
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcDeviceAuthorizationResponse> {
  const endpoint =
    params.deviceAuthorizationEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/device_authorization`
      : '');
  if (!endpoint) {
    throw new Error(
      'startOidcDeviceAuthorization requires issuerBaseUrl or deviceAuthorizationEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcDeviceAuthorizationResponse>({
    endpoint,
    clientId: params.clientId.trim(),
    authMethod: 'none',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      scope: params.scope ? normalizeScopeList(params.scope) : 'openid profile'
    }
  });
}

/**
 * Polls `/oauth/token` for RFC 8628 Device Authorization completion, automatically
 * respecting `authorization_pending` and RFC 8628 `+5s` `slow_down` interval increases.
 */
export async function pollOidcDeviceToken(params: {
  issuerBaseUrl?: string;
  tokenEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  deviceCode: string;
  intervalSeconds?: number;
  timeoutMs?: number;
  requestTimeoutMs?: number;
  signal?: AbortSignal;
  onPending?: (info: {
    attempt: number;
    intervalSeconds: number;
    slowedDown: boolean;
  }) => void;
  sleep?: (ms: number) => Promise<void>;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenSet> {
  const endpoint =
    params.tokenEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/token`
      : '');
  if (!endpoint) {
    throw new Error(
      'pollOidcDeviceToken requires issuerBaseUrl or tokenEndpoint'
    );
  }

  let currentIntervalSec = Math.max(0.05, params.intervalSeconds ?? 5);
  const deadlineMs = Date.now() + Math.max(1000, params.timeoutMs ?? 600_000);
  const sleepFn =
    params.sleep ??
    ((ms: number) =>
      new Promise<void>((resolve, reject) => {
        if (params.signal?.aborted) {
          reject(new Error('Device authorization polling aborted'));
          return;
        }
        const onAbort = () => {
          clearTimeout(timer);
          reject(new Error('Device authorization polling aborted'));
        };
        const timer = setTimeout(() => {
          params.signal?.removeEventListener('abort', onAbort);
          resolve();
        }, ms);
        params.signal?.addEventListener('abort', onAbort, { once: true });
      }));

  let attempt = 0;
  while (Date.now() < deadlineMs) {
    if (params.signal?.aborted) {
      throw new Error('Device authorization polling aborted');
    }
    attempt += 1;
    try {
      return await postFormToTokenEndpoint<OidcTokenSet>({
        endpoint,
        clientId: params.clientId.trim(),
        clientSecret: params.clientSecret,
        authMethod: params.clientSecret ? 'client_secret_basic' : 'none',
        timeoutMs: params.requestTimeoutMs,
        signal: params.signal,
        fetch: params.fetch,
        form: {
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: params.deviceCode.trim()
        }
      });
    } catch (err) {
      if (params.signal?.aborted) {
        throw new Error('Device authorization polling aborted');
      }
      if (err instanceof OidcProtocolError) {
        const isPending = err.oauthError === 'authorization_pending';
        const isSlowDown = err.oauthError === 'slow_down';
        if (isPending || isSlowDown) {
          if (isSlowDown) {
            currentIntervalSec += 5;
          }
          params.onPending?.({
            attempt,
            intervalSeconds: currentIntervalSec,
            slowedDown: isSlowDown
          });
          if (params.signal?.aborted) {
            throw new Error('Device authorization polling aborted');
          }
          const remainingMs = deadlineMs - Date.now();
          if (remainingMs <= 0) {
            break;
          }
          await sleepFn(Math.min(currentIntervalSec * 1000, remainingMs));
          continue;
        }
      }
      throw err;
    }
  }

  throw new OidcProtocolError(
    408,
    'expired_token',
    'Device authorization polling timed out before user approval'
  );
}

export async function fetchOidcUserInfo(params: {
  issuerBaseUrl?: string;
  userinfoEndpoint?: string;
  accessToken: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcUserInfoClaims> {
  const endpoint =
    params.userinfoEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/userinfo`
      : '');
  if (!endpoint) {
    throw new Error(
      'fetchOidcUserInfo requires issuerBaseUrl or userinfoEndpoint'
    );
  }
  const resp = await fetchOidcWithTimeout(
    params.fetch,
    endpoint,
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${params.accessToken.trim()}`
      }
    },
    { timeoutMs: params.timeoutMs, signal: params.signal }
  );
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new OidcProtocolError(
      resp.status,
      'invalid_token',
      truncateErrorText(text) || `UserInfo request failed (${resp.status})`
    );
  }
  return (await resp.json()) as OidcUserInfoClaims;
}

export async function revokeOidcToken(params: {
  issuerBaseUrl?: string;
  revocationEndpoint?: string;
  token: string;
  tokenTypeHint?: 'access_token' | 'refresh_token';
  clientId?: string;
  clientSecret?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<void> {
  const endpoint =
    params.revocationEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/revoke`
      : '');
  if (!endpoint) {
    throw new Error(
      'revokeOidcToken requires issuerBaseUrl or revocationEndpoint'
    );
  }
  await postFormToTokenEndpoint({
    endpoint,
    clientId: params.clientId,
    clientSecret: params.clientSecret,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      token: params.token.trim(),
      token_type_hint: params.tokenTypeHint
    }
  });
}

/**
 * Introspects an OAuth 2.0 / OIDC access or refresh token (`POST /oauth/introspect`, RFC 7662).
 */
export async function introspectOidcToken(params: {
  issuerBaseUrl?: string;
  introspectionEndpoint?: string;
  token: string;
  tokenTypeHint?: 'access_token' | 'refresh_token';
  clientId?: string;
  clientSecret?: string;
  authMethod?: 'client_secret_basic' | 'client_secret_post' | 'none';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcTokenIntrospection> {
  const endpoint =
    params.introspectionEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/introspect`
      : '');
  if (!endpoint) {
    throw new Error(
      'introspectOidcToken requires issuerBaseUrl or introspectionEndpoint'
    );
  }
  return postFormToTokenEndpoint<OidcTokenIntrospection>({
    endpoint,
    clientId: params.clientId?.trim(),
    clientSecret: params.clientSecret,
    authMethod: params.authMethod,
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch,
    form: {
      token: params.token.trim(),
      token_type_hint: params.tokenTypeHint
    }
  });
}

/**
 * Terminates an OIDC RP-Initiated SSO Session (`POST /oauth/end_session`), triggering
 * back-channel logout notifications to registered relying parties.
 */
export async function endOidcSession(params: {
  issuerBaseUrl?: string;
  endSessionEndpoint?: string;
  idTokenHint?: string;
  sessionToken?: string;
  postLogoutRedirectUri?: string;
  state?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcEndSessionResult> {
  const endpoint =
    params.endSessionEndpoint?.trim() ||
    (params.issuerBaseUrl
      ? `${cleanIssuerUrl(params.issuerBaseUrl)}/oauth/end_session`
      : '');
  if (!endpoint) {
    throw new Error(
      'endOidcSession requires issuerBaseUrl or endSessionEndpoint'
    );
  }
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json'
  };
  if (params.sessionToken?.trim()) {
    headers['X-OIDC-Session'] = params.sessionToken.trim();
  }
  const resp = await fetchOidcWithTimeout(
    params.fetch,
    endpoint,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({
        ...(params.idTokenHint ? { id_token_hint: params.idTokenHint } : {}),
        ...(params.postLogoutRedirectUri
          ? { post_logout_redirect_uri: params.postLogoutRedirectUri }
          : {}),
        ...(params.state ? { state: params.state } : {})
      })
    },
    { timeoutMs: params.timeoutMs, signal: params.signal }
  );
  const parsed = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  if (!resp.ok) {
    throw new OidcProtocolError(
      resp.status,
      String(parsed.error || `http_${resp.status}`),
      String(
        parsed.error_description ||
          parsed.message ||
          `OIDC end_session failed (${resp.status})`
      )
    );
  }
  return parsed as unknown as OidcEndSessionResult;
}

// ============================================================================
// Pure Web Crypto (`crypto.subtle`) JWKS Asymmetric Verifier (ES256 & RS256)
// ============================================================================

export interface OidcJwtVerifierOptions {
  issuer: string;
  jwksUri?: string;
  audience?: string | string[];
  /** Allowed JWT `typ` header value(s) (default: `['at+jwt', 'JWT']`, case-insensitive, stripping optional `application/`) */
  expectedTyp?: string | string[];
  /** Expected OIDC authorized party (`azp` / `client_id`) when validating tokens */
  expectedAzp?: string;
  clockSkewSeconds?: number;
  cacheTtlMs?: number;
  refreshCooldownMs?: number;
  /** Timeout in milliseconds for JWKS HTTP fetches so `inflightRefresh` never hangs (default: 8000) */
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
  now?: () => number;
}

export interface OidcJwtVerifyCallOptions {
  audience?: string | string[];
  requiredScopes?: string[];
  expectedTyp?: string | string[];
  expectedNonce?: string;
  expectedAzp?: string;
}

export interface VerifiedOidcJwt<TClaims = OidcJwtClaims> {
  header: OidcJwtHeader;
  claims: TClaims;
}

interface CachedImportedKey {
  kid: string;
  alg: OidcSigningAlgorithm;
  cryptoKey: CryptoKey;
}

function normalizeJwtTyp(rawTyp: string): string {
  const trimmed = rawTyp.trim().toLowerCase();
  return trimmed.startsWith('application/')
    ? trimmed.slice('application/'.length)
    : trimmed;
}

async function importJwkForVerify(jwk: OidcJwk): Promise<CachedImportedKey | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto is required to verify OIDC JWTs');
  }

  // RFC 7517 §4.2 & §4.3: strictly reject encryption keys or non-verify key_ops
  if (jwk.use && jwk.use !== 'sig') {
    return null;
  }
  if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) {
    return null;
  }

  if (
    jwk.kty === 'EC' &&
    jwk.crv === 'P-256' &&
    (!jwk.alg || jwk.alg === 'ES256') &&
    typeof jwk.x === 'string' &&
    typeof jwk.y === 'string'
  ) {
    const cleanJwk: JsonWebKey = {
      kty: 'EC',
      crv: 'P-256',
      x: jwk.x,
      y: jwk.y,
      ext: true
    };
    const cryptoKey = await subtle.importKey(
      'jwk',
      cleanJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    return {
      kid: jwk.kid,
      alg: 'ES256',
      cryptoKey
    };
  }

  if (
    jwk.kty === 'RSA' &&
    (!jwk.alg || jwk.alg === 'RS256') &&
    typeof jwk.n === 'string' &&
    typeof jwk.e === 'string'
  ) {
    const cleanJwk: JsonWebKey = {
      kty: 'RSA',
      n: jwk.n,
      e: jwk.e,
      ext: true
    };
    const cryptoKey = await subtle.importKey(
      'jwk',
      cleanJwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    return {
      kid: jwk.kid,
      alg: 'RS256',
      cryptoKey
    };
  }

  return null;
}

export class OidcJwtVerifier {
  private readonly issuer: string;
  private readonly jwksUri: string;
  private readonly expectedAudiences: Set<string> | null;
  private readonly defaultExpectedTyps: Set<string>;
  private readonly defaultExpectedAzp?: string;
  private readonly clockSkewSeconds: number;
  private readonly cacheTtlMs: number;
  private readonly refreshCooldownMs: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly nowProvider: () => number;

  private readonly keyCache = new Map<string, CachedImportedKey>();
  private cacheExpiresAtMs = 0;
  private lastRefreshAtMs = 0;
  private inflightRefresh: Promise<void> | null = null;

  constructor(options: OidcJwtVerifierOptions) {
    this.issuer = cleanIssuerUrl(options.issuer);
    this.jwksUri =
      options.jwksUri?.trim() || `${this.issuer}/oauth/jwks.json`;
    if (options.audience) {
      const arr = Array.isArray(options.audience)
        ? options.audience
        : [options.audience];
      this.expectedAudiences = new Set(arr.map((a) => a.trim()).filter(Boolean));
    } else {
      this.expectedAudiences = null;
    }

    const rawExpectedTyp = options.expectedTyp ?? ['at+jwt', 'JWT'];
    const typArr = Array.isArray(rawExpectedTyp)
      ? rawExpectedTyp
      : [rawExpectedTyp];
    this.defaultExpectedTyps = new Set(
      typArr.map(normalizeJwtTyp).filter(Boolean)
    );
    this.defaultExpectedAzp = options.expectedAzp?.trim() || undefined;

    this.clockSkewSeconds = options.clockSkewSeconds ?? 30;
    this.cacheTtlMs = Math.max(1000, options.cacheTtlMs ?? 300_000);
    this.refreshCooldownMs = Math.max(0, options.refreshCooldownMs ?? 5000);
    this.timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_OIDC_TIMEOUT_MS);
    const fetchFn = options.fetch ?? globalThis.fetch;
    if (!fetchFn) {
      throw new Error('OidcJwtVerifier requires global fetch or options.fetch');
    }
    this.fetchImpl = fetchFn.bind(globalThis);
    this.nowProvider = options.now ?? (() => Date.now());
  }

  clearCache(): void {
    this.keyCache.clear();
    this.cacheExpiresAtMs = 0;
    this.lastRefreshAtMs = 0;
  }

  async refreshJwks(): Promise<void> {
    if (this.inflightRefresh) {
      return this.inflightRefresh;
    }
    this.inflightRefresh = (async () => {
      try {
        const resp = await fetchOidcWithTimeout(
          this.fetchImpl,
          this.jwksUri,
          {
            method: 'GET',
            headers: { Accept: 'application/json' }
          },
          { timeoutMs: this.timeoutMs }
        );
        if (!resp.ok) {
          throw new Error(`Failed to fetch JWKS from ${this.jwksUri} (${resp.status})`);
        }
        const doc = (await resp.json()) as OidcJwksDocument;
        if (!Array.isArray(doc?.keys)) {
          throw new Error('Invalid JWKS document: missing keys array');
        }
        const nextMap = new Map<string, CachedImportedKey>();
        for (const jwk of doc.keys) {
          if (!jwk?.kid || typeof jwk.kid !== 'string') continue;
          // Per-key fault isolation: unsupported/corrupt JWKs (OKP/EdDSA/RS384) never abort the whole JWKS refresh
          try {
            const imported = await importJwkForVerify(jwk);
            if (imported) {
              nextMap.set(imported.kid, imported);
            }
          } catch {
            continue;
          }
        }
        this.keyCache.clear();
        for (const [k, v] of nextMap.entries()) {
          this.keyCache.set(k, v);
        }
        const nowMs = this.nowProvider();
        this.lastRefreshAtMs = nowMs;
        this.cacheExpiresAtMs = nowMs + this.cacheTtlMs;
      } finally {
        this.inflightRefresh = null;
      }
    })();
    return this.inflightRefresh;
  }

  private async resolveSigningKey(kid: string): Promise<CachedImportedKey> {
    const nowMs = this.nowProvider();
    if (this.keyCache.size === 0 || nowMs >= this.cacheExpiresAtMs) {
      await this.refreshJwks();
    }
    let entry = this.keyCache.get(kid);
    if (
      !entry &&
      nowMs - this.lastRefreshAtMs >= this.refreshCooldownMs
    ) {
      await this.refreshJwks();
      entry = this.keyCache.get(kid);
    }
    if (!entry) {
      throw new Error(`No matching JWKS public key found for kid="${kid}"`);
    }
    return entry;
  }

  async verify<TClaims extends OidcJwtClaims = OidcJwtClaims>(
    token: string,
    callOptions?: OidcJwtVerifyCallOptions
  ): Promise<VerifiedOidcJwt<TClaims>> {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      throw new Error('Web Crypto SubtleCrypto is required to verify OIDC JWTs');
    }

    const decoded = decodeJwtUnverified<TClaims>(token);
    const { header, claims, signingInput, signatureBytes } = decoded;

    // RFC 7515 §4.1.11: Reject any unhandled critical header extensions
    if (header.crit !== undefined) {
      throw new Error('Unsupported critical JWT header extension (crit)');
    }

    if (header.alg !== 'ES256' && header.alg !== 'RS256') {
      throw new Error(`Unsupported JWT signing alg: ${header.alg}`);
    }
    if (!header.kid) {
      throw new Error('Missing JWT header kid');
    }

    const allowedTyps = callOptions?.expectedTyp
      ? new Set(
          (Array.isArray(callOptions.expectedTyp)
            ? callOptions.expectedTyp
            : [callOptions.expectedTyp]
          )
            .map(normalizeJwtTyp)
            .filter(Boolean)
        )
      : this.defaultExpectedTyps;

    if (allowedTyps.size > 0) {
      const actualTyp =
        typeof header.typ === 'string' ? normalizeJwtTyp(header.typ) : '';
      if (!actualTyp || !allowedTyps.has(actualTyp)) {
        throw new Error(
          `JWT typ mismatch: expected ${Array.from(allowedTyps).join(' | ')}, got "${String(header.typ ?? '')}"`
        );
      }
    }

    const keyEntry = await this.resolveSigningKey(header.kid);
    if (keyEntry.alg !== header.alg) {
      throw new Error(
        `JWT alg mismatch for kid="${header.kid}": expected ${keyEntry.alg}, got ${header.alg}`
      );
    }

    const signingBytes = encodeUtf8(signingInput);
    const sigValid =
      keyEntry.alg === 'ES256'
        ? await subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' },
            keyEntry.cryptoKey,
            toExactArrayBuffer(signatureBytes),
            toExactArrayBuffer(signingBytes)
          )
        : await subtle.verify(
            'RSASSA-PKCS1-v1_5',
            keyEntry.cryptoKey,
            toExactArrayBuffer(signatureBytes),
            toExactArrayBuffer(signingBytes)
          );

    if (!sigValid) {
      throw new Error('JWT cryptographic signature verification failed');
    }

    const cleanTokenIss = String(claims.iss || '').replace(/\/+$/, '');
    if (cleanTokenIss !== this.issuer) {
      throw new Error(
        `JWT issuer mismatch: expected "${this.issuer}", got "${claims.iss}"`
      );
    }

    if (typeof claims.sub !== 'string' || !claims.sub.trim()) {
      throw new Error('JWT missing required non-empty "sub" claim');
    }

    const nowSec = Math.floor(this.nowProvider() / 1000);
    if (
      typeof claims.exp !== 'number' ||
      nowSec > claims.exp + this.clockSkewSeconds
    ) {
      throw new Error('JWT has expired');
    }
    if (
      typeof claims.nbf === 'number' &&
      nowSec + this.clockSkewSeconds < claims.nbf
    ) {
      throw new Error('JWT is not yet valid (nbf)');
    }

    if (callOptions?.expectedNonce !== undefined) {
      if (claims.nonce !== callOptions.expectedNonce) {
        throw new Error('JWT nonce mismatch');
      }
    }

    const tokenAuds = Array.isArray(claims.aud)
      ? claims.aud.map(String)
      : claims.aud
        ? [String(claims.aud)]
        : [];

    const audCheckSet = callOptions?.audience
      ? new Set(
          (Array.isArray(callOptions.audience)
            ? callOptions.audience
            : [callOptions.audience]
          )
            .map((a) => a.trim())
            .filter(Boolean)
        )
      : this.expectedAudiences;

    if (audCheckSet && audCheckSet.size > 0) {
      const matchedAud = tokenAuds.some((a) => audCheckSet.has(a));
      if (!matchedAud) {
        throw new Error(
          `JWT audience mismatch: token aud=${JSON.stringify(claims.aud)}`
        );
      }
    }

    // OIDC Core 1.0 §3.1.3.7: If the token contains multiple audiences, `azp` must be present
    if (tokenAuds.length > 1) {
      if (typeof claims.azp !== 'string' || !claims.azp.trim()) {
        throw new Error(
          'JWT with multiple audiences is missing required "azp" (authorized party) claim'
        );
      }
    }

    const expectedAzp =
      callOptions?.expectedAzp?.trim() || this.defaultExpectedAzp;
    if (expectedAzp) {
      if (claims.azp !== expectedAzp) {
        throw new Error(
          `JWT azp mismatch: expected "${expectedAzp}", got "${String(claims.azp ?? '')}"`
        );
      }
    }

    if (callOptions?.requiredScopes && callOptions.requiredScopes.length > 0) {
      const tokenScopes = new Set(
        String(claims.scope || '')
          .split(/\s+/)
          .map((s) => s.trim())
          .filter(Boolean)
      );
      for (const reqScope of callOptions.requiredScopes) {
        if (!tokenScopes.has(reqScope)) {
          throw new Error(`JWT missing required scope: "${reqScope}"`);
        }
      }
    }

    return { header, claims };
  }

  /**
   * Convenience verifier strictly requiring RFC 9068 `typ: 'at+jwt'` OAuth 2.0 access tokens.
   */
  async verifyAccessToken<TClaims extends OidcJwtClaims = OidcJwtClaims>(
    token: string,
    callOptions?: Omit<OidcJwtVerifyCallOptions, 'expectedTyp'>
  ): Promise<VerifiedOidcJwt<TClaims>> {
    return this.verify<TClaims>(token, {
      ...callOptions,
      expectedTyp: 'at+jwt'
    });
  }

  /**
   * Convenience verifier strictly requiring `typ: 'JWT'` OpenID Connect 1.0 ID tokens.
   */
  async verifyIdToken<TClaims extends OidcJwtClaims = OidcJwtClaims>(
    token: string,
    callOptions?: Omit<OidcJwtVerifyCallOptions, 'expectedTyp'>
  ): Promise<VerifiedOidcJwt<TClaims>> {
    return this.verify<TClaims>(token, {
      ...callOptions,
      expectedTyp: 'JWT'
    });
  }
}

export function createOidcJwtVerifier(
  options: OidcJwtVerifierOptions
): OidcJwtVerifier {
  return new OidcJwtVerifier(options);
}

// ============================================================================
// OIDC Portal, Passkey Self-Service, Device Verification & Step-Up Helpers
// ============================================================================

function buildSelfServiceAuthHeaders(params: {
  accessToken?: string;
  sessionToken?: string;
  hasJsonBody?: boolean;
}): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/json'
  };
  if (params.hasJsonBody !== false) {
    headers['Content-Type'] = 'application/json';
  }
  if (params.accessToken?.trim()) {
    headers.Authorization = `Bearer ${params.accessToken.trim()}`;
  }
  if (params.sessionToken?.trim()) {
    headers['X-OIDC-Session'] = params.sessionToken.trim();
  }
  return headers;
}

async function requestOidcJsonEndpoint<T>(params: {
  url: string;
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  headers: Record<string, string>;
  body?: unknown;
  fallbackErrorLabel: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<T> {
  const resp = await fetchOidcWithTimeout(
    params.fetch,
    params.url,
    {
      method: params.method,
      headers: params.headers,
      ...(params.body !== undefined ? { body: JSON.stringify(params.body) } : {})
    },
    { timeoutMs: params.timeoutMs, signal: params.signal }
  );
  if (resp.status === 204) {
    return undefined as T;
  }
  const text = await resp.text().catch(() => '');
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = { message: truncateErrorText(text) };
    }
  }
  if (!resp.ok) {
    throw new OidcProtocolError(
      resp.status,
      String(parsed.error || `http_${resp.status}`),
      String(
        parsed.error_description ||
          parsed.message ||
          `${params.fallbackErrorLabel} (${resp.status})`
      )
    );
  }
  return parsed as unknown as T;
}

/**
 * Queries the OIDC International Country & E.164 Calling Code directory (`GET /api/v1/oidc/countries`).
 */
export async function listOidcCountries(params: {
  issuerBaseUrl: string;
  name?: string;
  alpha2Code?: string;
  callingCode?: string;
  isActive?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcCountryItem[]> {
  const qs = new URLSearchParams();
  if (params.name?.trim()) qs.set('name', params.name.trim());
  if (params.alpha2Code?.trim()) qs.set('alpha2Code', params.alpha2Code.trim());
  if (params.callingCode?.trim()) {
    qs.set('callingCode', params.callingCode.trim());
  }
  if (params.isActive !== undefined) {
    qs.set('isActive', String(params.isActive));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return requestOidcJsonEndpoint<OidcCountryItem[]>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/countries${suffix}`,
    method: 'GET',
    headers: { Accept: 'application/json' },
    fallbackErrorLabel: 'List OIDC countries failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Dispatches an international SMS or Email OTP verification code (`POST /api/v1/oidc/auth/send-code`).
 */
export async function sendOidcVerificationCode(params: {
  issuerBaseUrl: string;
  type: OidcOtpChannelType;
  purpose?: OidcOtpPurpose;
  mobile_array?: [string, string];
  mobileArray?: [string, string];
  phoneCountryCode?: string;
  phone?: string;
  email?: string;
  appId?: string;
  captchaToken?: string;
  captchaProviderCode?: string;
  captchaPassToken?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcSendCodeResponse> {
  return requestOidcJsonEndpoint<OidcSendCodeResponse>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/send-code`,
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json'
    },
    body: {
      type: params.type,
      purpose: params.purpose ?? 'login',
      ...(params.mobile_array ? { mobile_array: params.mobile_array } : {}),
      ...(params.mobileArray ? { mobileArray: params.mobileArray } : {}),
      ...(params.phoneCountryCode
        ? { phoneCountryCode: params.phoneCountryCode }
        : {}),
      ...(params.phone ? { phone: params.phone } : {}),
      ...(params.email ? { email: params.email } : {}),
      ...(params.appId ? { appId: params.appId } : {}),
      ...(params.captchaToken ? { captchaToken: params.captchaToken } : {}),
      ...(params.captchaProviderCode
        ? { captchaProviderCode: params.captchaProviderCode }
        : {}),
      ...(params.captchaPassToken
        ? { captchaPassToken: params.captchaPassToken }
        : {})
    },
    fallbackErrorLabel: 'Send OIDC verification code failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Requests WebAuthn Passkey registration options (`POST /api/v1/oidc/passkeys/register/options`).
 */
export async function requestOidcPasskeyRegistrationOptions(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  name?: string;
  authenticatorAttachment?: 'platform' | 'cross-platform';
  residentKey?: 'preferred' | 'required';
  userVerification?: 'preferred' | 'required';
  rpId?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPasskeyRegistrationOptions> {
  return requestOidcJsonEndpoint<OidcPasskeyRegistrationOptions>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/passkeys/register/options`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      ...(params.name ? { name: params.name } : {}),
      ...(params.authenticatorAttachment
        ? { authenticatorAttachment: params.authenticatorAttachment }
        : {}),
      residentKey: params.residentKey ?? 'preferred',
      userVerification: params.userVerification ?? 'preferred',
      ...(params.rpId ? { rpId: params.rpId } : {})
    },
    fallbackErrorLabel: 'Passkey registration options failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Verifies and binds a newly attested WebAuthn Passkey (`POST /api/v1/oidc/passkeys/register/verify`).
 */
export async function verifyOidcPasskeyRegistration(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  ceremonyToken: string;
  name?: string;
  credential: OidcPasskeyAttestationCredential;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPasskeyCredential> {
  return requestOidcJsonEndpoint<OidcPasskeyCredential>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/passkeys/register/verify`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      ceremonyToken: params.ceremonyToken.trim(),
      ...(params.name ? { name: params.name.trim() } : {}),
      credential: params.credential
    },
    fallbackErrorLabel: 'Passkey registration verify failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Lists the authenticated user's registered WebAuthn Passkeys (`GET /api/v1/oidc/passkeys`).
 */
export async function listOidcUserPasskeys(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPasskeyCredential[]> {
  return requestOidcJsonEndpoint<OidcPasskeyCredential[]>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/passkeys`,
    method: 'GET',
    headers: buildSelfServiceAuthHeaders({ ...params, hasJsonBody: false }),
    fallbackErrorLabel: 'List user passkeys failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Requests WebAuthn Passkey authentication challenge options (`POST /api/v1/oidc/auth/passkey/options`).
 */
export async function requestOidcPasskeyAuthenticationOptions(params: {
  issuerBaseUrl: string;
  identifier?: string;
  username?: string;
  email?: string;
  mobile_array?: [string, string];
  mobileArray?: [string, string];
  phoneCountryCode?: string;
  phone?: string;
  twoFactorToken?: string;
  userVerification?: 'preferred' | 'required';
  rpId?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPasskeyAuthenticationOptions> {
  return requestOidcJsonEndpoint<OidcPasskeyAuthenticationOptions>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/passkey/options`,
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json'
    },
    body: {
      ...(params.identifier ? { identifier: params.identifier } : {}),
      ...(params.username ? { username: params.username } : {}),
      ...(params.email ? { email: params.email } : {}),
      ...(params.mobile_array ? { mobile_array: params.mobile_array } : {}),
      ...(params.mobileArray ? { mobileArray: params.mobileArray } : {}),
      ...(params.phoneCountryCode
        ? { phoneCountryCode: params.phoneCountryCode }
        : {}),
      ...(params.phone ? { phone: params.phone } : {}),
      ...(params.twoFactorToken
        ? { twoFactorToken: params.twoFactorToken }
        : {}),
      userVerification: params.userVerification ?? 'preferred',
      ...(params.rpId ? { rpId: params.rpId } : {})
    },
    fallbackErrorLabel: 'Passkey authentication options failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Completes passwordless / one-tap WebAuthn Passkey portal login (`POST /api/v1/oidc/auth/passkey/verify`).
 */
export async function verifyOidcPasskeyAuthentication(params: {
  issuerBaseUrl: string;
  ceremonyToken: string;
  credential: OidcPasskeyAssertionCredential;
  issueDirectTokensForClientId?: string;
  captchaToken?: string;
  captchaProviderCode?: string;
  captchaPassToken?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPortalLoginResult> {
  return requestOidcJsonEndpoint<OidcPortalLoginResult>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/passkey/verify`,
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json'
    },
    body: {
      ceremonyToken: params.ceremonyToken.trim(),
      credential: params.credential,
      ...(params.issueDirectTokensForClientId
        ? { issueDirectTokensForClientId: params.issueDirectTokensForClientId }
        : {}),
      ...(params.captchaToken ? { captchaToken: params.captchaToken } : {}),
      ...(params.captchaProviderCode
        ? { captchaProviderCode: params.captchaProviderCode }
        : {}),
      ...(params.captchaPassToken
        ? { captchaPassToken: params.captchaPassToken }
        : {})
    },
    fallbackErrorLabel: 'Passkey authentication verify failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Inspects an RFC 8628 8-character device verification `user_code` (`GET /api/v1/oidc/device/inspect`).
 */
export async function inspectOidcDeviceCode(params: {
  issuerBaseUrl: string;
  userCode: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcDeviceCodeInspection> {
  const qs = new URLSearchParams({ userCode: params.userCode.trim() });
  return requestOidcJsonEndpoint<OidcDeviceCodeInspection>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/device/inspect?${qs.toString()}`,
    method: 'GET',
    headers: { Accept: 'application/json' },
    fallbackErrorLabel: 'Inspect OIDC device code failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

/**
 * Approves or denies an RFC 8628 device verification `user_code` (`POST /api/v1/oidc/device/verify`).
 */
export async function verifyOidcDeviceCode(params: {
  issuerBaseUrl: string;
  userCode: string;
  approved?: boolean;
  accessToken?: string;
  sessionToken?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcDeviceCodeInspection> {
  return requestOidcJsonEndpoint<OidcDeviceCodeInspection>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/device/verify`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      userCode: params.userCode.trim(),
      approved: params.approved ?? true
    },
    fallbackErrorLabel: 'Verify OIDC device code failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

export async function requestOidcStepUpOtp(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  channel?: 'sms' | 'email';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<{
  sent: boolean;
  channel: 'sms' | 'email';
  maskedTarget: string;
  expiresInSeconds: number;
  cooldownSeconds: number;
  sandboxCodePreview?: string;
}> {
  return requestOidcJsonEndpoint({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/otp/step-up/send`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: { channel: params.channel ?? 'sms' },
    fallbackErrorLabel: 'Step-Up OTP send failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

export async function verifyOidcStepUpOtp(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  method?: 'totp' | 'sms_otp' | 'email_otp' | 'recovery_code';
  code: string;
  action: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<{
  verified: boolean;
  stepUpToken: string;
  jti?: string;
  method: 'totp' | 'sms_otp' | 'email_otp' | 'recovery_code' | 'passkey';
  action: string;
  expiresAt: string;
  expiresInSeconds: number;
}> {
  return requestOidcJsonEndpoint({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/otp/step-up`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      method: params.method ?? 'totp',
      code: params.code.trim(),
      action: params.action.trim()
    },
    fallbackErrorLabel: 'Step-Up OTP verify failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

export async function requestOidcStepUpPasskeyOptions(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  rpId?: string;
  userVerification?: 'preferred' | 'required';
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<OidcPasskeyAuthenticationOptions> {
  return requestOidcJsonEndpoint<OidcPasskeyAuthenticationOptions>({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/passkey/step-up/options`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      ...(params.rpId ? { rpId: params.rpId } : {}),
      userVerification: params.userVerification ?? 'preferred'
    },
    fallbackErrorLabel: 'Step-Up Passkey options failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}

export async function verifyOidcStepUpPasskey(params: {
  issuerBaseUrl: string;
  accessToken?: string;
  sessionToken?: string;
  ceremonyToken: string;
  credential: OidcPasskeyAssertionCredential;
  action: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}): Promise<{
  verified: boolean;
  stepUpToken: string;
  jti?: string;
  method: 'passkey';
  action: string;
  expiresAt: string;
  expiresInSeconds: number;
}> {
  return requestOidcJsonEndpoint({
    url: `${cleanIssuerUrl(params.issuerBaseUrl)}/api/v1/oidc/auth/passkey/step-up`,
    method: 'POST',
    headers: buildSelfServiceAuthHeaders(params),
    body: {
      ceremonyToken: params.ceremonyToken.trim(),
      credential: params.credential,
      action: params.action.trim()
    },
    fallbackErrorLabel: 'Step-Up Passkey verify failed',
    timeoutMs: params.timeoutMs,
    signal: params.signal,
    fetch: params.fetch
  });
}
