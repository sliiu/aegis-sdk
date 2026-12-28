import { encodeUtf8ToBase64 } from './base64.js';
import type { StorageNetworkZone } from './types.js';

export type CaptchaProviderType =
  | 'cloudflare_turnstile'
  | 'hcaptcha'
  | 'google_recaptcha_v3'
  | 'geetest_v4'
  | 'aliyun_captcha'
  | 'tencent_captcha'
  | 'altcha_pow';

export type CaptchaPolicyMode = 'REQUIRED' | 'RISK_TRIGGERED' | 'DISABLED';

export type CaptchaVerifyDecision =
  | 'PASSED'
  | 'BYPASSED_POLICY_DISABLED'
  | 'BYPASSED_RISK_CLEAN'
  | 'BYPASSED_FAIL_OPEN'
  | 'REJECTED'
  | 'REPLAY_BLOCKED'
  | 'SCORE_TOO_LOW'
  | 'HOSTNAME_MISMATCH'
  | 'ACTION_MISMATCH'
  | 'PROVIDER_ERROR';

export interface AltchaPowChallenge {
  algorithm: 'SHA-256';
  challenge: string;
  maxnumber: number;
  salt: string;
  signature: string;
  expiresAt: string;
}

export interface AltchaSolvedPayload {
  algorithm: 'SHA-256';
  challenge: string;
  maxnumber: number;
  number: number;
  salt: string;
  signature: string;
}

export interface SolveAltchaPowOptions {
  signal?: AbortSignal;
  /** Yield back to event loop every N hashes in browsers so UI stays 60fps responsive (default: 1000) */
  yieldEvery?: number;
}

export interface SolveAltchaPowResult {
  token: string;
  number: number;
  elapsedMs: number;
  payload: AltchaSolvedPayload;
}

export interface CaptchaPublicWidgetItem {
  providerId: string;
  providerCode: string;
  provider: CaptchaProviderType;
  label: string;
  networkZone: StorageNetworkZone;
  siteKey: string;
  widgetScriptUrl: string;
  sandboxMode: boolean;
  isPrimary: boolean;
  powChallenge?: AltchaPowChallenge;
}

export interface CaptchaWidgetBootstrap {
  appCode?: string | null;
  sceneCode: string;
  mode: CaptchaPolicyMode;
  required: boolean;
  riskTriggered: boolean;
  expectedAction: string;
  selected: CaptchaPublicWidgetItem | null;
  candidates: CaptchaPublicWidgetItem[];
}

export interface VerifyCaptchaRequest {
  appId?: string;
  sceneCode?: string;
  providerCode?: string;
  /** Primary CAPTCHA response token (`cf-turnstile-response`, `h-captcha-response`, `g-recaptcha-response`, Aliyun `CaptchaVerifyParam`, Tencent `Ticket`, or Base64 ALTCHA payload) */
  token?: string;
  cfTurnstileResponse?: string;
  /** GeeTest v4 secondary verification parameters */
  lotNumber?: string;
  captchaOutput?: string;
  passToken?: string;
  genTime?: string;
  /** Tencent Captcha random nonce */
  randstr?: string;
  /** Pre-verified single-use `cpt1.*` pass token */
  captchaPassToken?: string;
  remoteIp?: string;
  idempotencyKey?: string;
  expectedAction?: string;
  expectedHostname?: string;
  riskTriggered?: boolean;
  riskSubjectKey?: string;
  issuePassToken?: boolean;
}

export interface CaptchaVerifyResult {
  success: boolean;
  verified: boolean;
  decision: CaptchaVerifyDecision;
  bypassed: boolean;
  failoverUsed: boolean;
  appId?: string | null;
  appCode?: string | null;
  sceneCode: string;
  providerCode?: string | null;
  provider?: CaptchaProviderType | null;
  score?: number | null;
  hostname?: string | null;
  action?: string | null;
  challengeTs?: string | null;
  errorCodes: string[];
  message: string;
  latencyMs: number;
  verificationId: string;
  captchaPassToken?: string;
  passTokenExpiresAt?: string;
}

export interface ConsumeCaptchaPassTokenRequest {
  captchaPassToken: string;
  appId?: string;
  sceneCode?: string;
}

export interface CaptchaPassTokenConsumeResult {
  valid: boolean;
  consumed: boolean;
  reason?: string;
  appId?: string | null;
  sceneCode?: string;
  provider?: CaptchaProviderType;
  verifiedAt?: string;
  expiresAt?: string;
}

export interface CaptchaVerificationLog {
  id: string;
  appId?: string | null;
  appCode?: string | null;
  appName?: string | null;
  sceneCode: string;
  providerId?: string | null;
  providerCode?: string | null;
  provider?: CaptchaProviderType | null;
  success: boolean;
  decision: CaptchaVerifyDecision;
  failoverUsed: boolean;
  score?: number | null;
  hostname?: string | null;
  action?: string | null;
  remoteIp?: string | null;
  errorCodes: string[];
  latencyMs: number;
  createdAt: string;
}

const powEncoder = /*#__PURE__*/ new TextEncoder();

function decodeHex32(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error('Invalid ALTCHA SHA-256 challenge: expected 64-char hex digest');
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Yields to the macrotask queue without HTML5 `setTimeout(..., 0)` 4ms clamping.
 */
function yieldToMacrotask(): Promise<void> {
  const g = globalThis as unknown as {
    scheduler?: { yield?: () => Promise<void> };
    setImmediate?: (cb: () => void) => void;
  };
  if (typeof g.scheduler?.yield === 'function') {
    return g.scheduler.yield();
  }
  if (typeof g.setImmediate === 'function') {
    return new Promise((resolve) => g.setImmediate!(resolve));
  }
  if (typeof MessageChannel !== 'undefined') {
    return new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = () => {
        ch.port1.close();
        ch.port2.close();
        resolve();
      };
      ch.port2.postMessage(null);
    });
  }
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function buildSolvedResult(
  challenge: AltchaPowChallenge,
  solvedNumber: number,
  elapsedMs: number
): SolveAltchaPowResult {
  const payload: AltchaSolvedPayload = {
    algorithm: 'SHA-256',
    challenge: challenge.challenge,
    maxnumber: challenge.maxnumber,
    number: solvedNumber,
    salt: challenge.salt,
    signature: challenge.signature
  };
  return {
    token: encodeUtf8ToBase64(JSON.stringify(payload)),
    number: solvedNumber,
    elapsedMs: Math.max(1, elapsedMs),
    payload
  };
}

/**
 * Solves a self-hosted ALTCHA `SHA-256` Proof-of-Work challenge using native
 * Web Crypto (`crypto.subtle.digest`) with zero external dependencies and
 * zero per-iteration hex string allocations:
 * - Pre-decodes the 32-byte target digest once
 * - Reuses a single scratch `ArrayBuffer` via `TextEncoder.encodeInto`
 * - Compares raw 32-byte `SHA-256` digests directly
 * - Yields via `scheduler.yield()` / `setImmediate` / `MessageChannel` (avoiding 4ms timer clamping)
 */
export async function solveAltchaPowChallenge(
  challenge: AltchaPowChallenge,
  options?: SolveAltchaPowOptions
): Promise<SolveAltchaPowResult> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'Web Crypto SubtleCrypto is required to solve ALTCHA SHA-256 challenge'
    );
  }

  const startedAt = Date.now();
  const targetBytes = decodeHex32(challenge.challenge);
  const max = Math.max(0, Math.floor(challenge.maxnumber));
  const yieldEvery = Math.max(100, options?.yieldEvery ?? 1000);

  const prefixBytes = powEncoder.encode(`${challenge.salt}:`);
  const prefixLen = prefixBytes.byteLength;
  const scratchBuffer = new ArrayBuffer(prefixLen + 24);
  const scratchBytes = new Uint8Array(scratchBuffer);
  scratchBytes.set(prefixBytes, 0);
  const suffixSlice = scratchBytes.subarray(prefixLen);

  for (let n = 0; n <= max; n++) {
    if (options?.signal?.aborted) {
      throw new Error('ALTCHA Proof-of-Work solver was aborted');
    }
    if (n > 0 && n % yieldEvery === 0) {
      await yieldToMacrotask();
      if (options?.signal?.aborted) {
        throw new Error('ALTCHA Proof-of-Work solver was aborted');
      }
    }

    const encoded = powEncoder.encodeInto(String(n), suffixSlice);
    const view = new Uint8Array(scratchBuffer, 0, prefixLen + encoded.written);
    const digest = await subtle.digest('SHA-256', view);
    const digestBytes = new Uint8Array(digest);

    let matched = digestBytes.byteLength === 32;
    if (matched) {
      for (let i = 0; i < 32; i++) {
        if (digestBytes[i] !== targetBytes[i]) {
          matched = false;
          break;
        }
      }
    }

    if (matched) {
      return buildSolvedResult(challenge, n, Date.now() - startedAt);
    }
  }

  throw new Error(
    `Unable to solve ALTCHA SHA-256 challenge within maxnumber=${challenge.maxnumber}`
  );
}

const ALTCHA_WORKER_SOURCE = `self.onmessage = async (ev) => {
  try {
    const { salt, challenge, maxnumber } = ev.data;
    const startedAt = Date.now();
    const target = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      target[i] = parseInt(challenge.slice(i * 2, i * 2 + 2), 16);
    }
    const enc = new TextEncoder();
    const prefix = enc.encode(salt + ':');
    const prefixLen = prefix.byteLength;
    const buf = new ArrayBuffer(prefixLen + 24);
    const scratch = new Uint8Array(buf);
    scratch.set(prefix, 0);
    const suffix = scratch.subarray(prefixLen);
    const max = Math.max(0, Math.floor(maxnumber));
    for (let n = 0; n <= max; n++) {
      const { written } = enc.encodeInto(String(n), suffix);
      const digest = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new Uint8Array(buf, 0, prefixLen + written))
      );
      let ok = digest.byteLength === 32;
      if (ok) {
        for (let i = 0; i < 32; i++) {
          if (digest[i] !== target[i]) {
            ok = false;
            break;
          }
        }
      }
      if (ok) {
        self.postMessage({ ok: true, number: n, elapsedMs: Math.max(1, Date.now() - startedAt) });
        return;
      }
    }
    self.postMessage({ ok: false, error: 'Unable to solve ALTCHA SHA-256 challenge within maxnumber=' + maxnumber });
  } catch (err) {
    self.postMessage({ ok: false, error: err && err.message ? err.message : String(err) });
  }
};`;

/**
 * Offloads ALTCHA `SHA-256` Proof-of-Work solving to an inline `Blob` Web Worker
 * in browser environments so the main UI thread experiences zero hashing load,
 * automatically falling back to `solveAltchaPowChallenge` in Node.js, Workers,
 * or strict CSP environments where `blob:` Workers are disallowed.
 */
export async function solveAltchaPowInWorker(
  challenge: AltchaPowChallenge,
  options?: SolveAltchaPowOptions
): Promise<SolveAltchaPowResult> {
  if (options?.signal?.aborted) {
    throw new Error('ALTCHA Proof-of-Work solver was aborted');
  }

  // Validate challenge format upfront so invalid challenges throw consistently
  decodeHex32(challenge.challenge);

  const canUseInlineWorker =
    typeof Worker === 'function' &&
    typeof Blob === 'function' &&
    typeof URL !== 'undefined' &&
    typeof URL.createObjectURL === 'function' &&
    typeof URL.revokeObjectURL === 'function';

  if (!canUseInlineWorker) {
    return solveAltchaPowChallenge(challenge, options);
  }

  let objectUrl: string | null = null;
  let worker: Worker | null = null;

  try {
    const blob = new Blob([ALTCHA_WORKER_SOURCE], {
      type: 'application/javascript'
    });
    objectUrl = URL.createObjectURL(blob);
    worker = new Worker(objectUrl);
  } catch {
    if (objectUrl) {
      try {
        URL.revokeObjectURL(objectUrl);
      } catch {
        // ignore
      }
    }
    return solveAltchaPowChallenge(challenge, options);
  }

  const activeWorker = worker;
  const activeUrl = objectUrl;

  return new Promise<SolveAltchaPowResult>((resolve, reject) => {
    let settled = false;

    const cleanup = () => {
      options?.signal?.removeEventListener('abort', onAbort);
      try {
        activeWorker.terminate();
      } catch {
        // ignore
      }
      try {
        URL.revokeObjectURL(activeUrl);
      } catch {
        // ignore
      }
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('ALTCHA Proof-of-Work solver was aborted'));
    };

    if (options?.signal) {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    activeWorker.onmessage = (
      ev: MessageEvent<{ ok: boolean; number?: number; elapsedMs?: number; error?: string }>
    ) => {
      if (settled) return;
      settled = true;
      cleanup();
      const data = ev.data;
      if (data?.ok && typeof data.number === 'number') {
        resolve(
          buildSolvedResult(challenge, data.number, data.elapsedMs ?? 1)
        );
      } else {
        reject(
          new Error(
            data?.error ||
              `Unable to solve ALTCHA SHA-256 challenge within maxnumber=${challenge.maxnumber}`
          )
        );
      }
    };

    activeWorker.onerror = () => {
      if (settled) return;
      settled = true;
      cleanup();
      // Fallback gracefully to main-thread solver if CSP blocks blob: worker execution
      solveAltchaPowChallenge(challenge, options).then(resolve, reject);
    };

    activeWorker.postMessage({
      salt: challenge.salt,
      challenge: challenge.challenge,
      maxnumber: challenge.maxnumber
    });
  });
}
