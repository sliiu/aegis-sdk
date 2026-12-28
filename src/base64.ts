const utf8Encoder = /*#__PURE__*/ new TextEncoder();
const utf8Decoder = /*#__PURE__*/ new TextDecoder();

const STRICT_BASE64URL_REGEX = /^[A-Za-z0-9_-]*$/;

interface GlobalBase64Runtime {
  Buffer?: {
    from(input: Uint8Array | string, encoding?: 'base64'): {
      readonly buffer: ArrayBufferLike;
      readonly byteOffset: number;
      readonly byteLength: number;
      toString(encoding: 'base64' | 'utf8'): string;
    };
  };
  btoa?: (binary: string) => string;
  atob?: (base64: string) => string;
}

export function encodeUtf8(text: string): Uint8Array {
  return utf8Encoder.encode(text);
}

export function decodeUtf8(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes);
}

/**
 * Returns an exact-length `ArrayBuffer` view without copying when `bytes` already
 * spans its entire backing `ArrayBuffer`, or copies into a tight `ArrayBuffer` otherwise.
 */
export function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength &&
    bytes.buffer instanceof ArrayBuffer
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Encodes raw bytes to standard padded Base64 (`+`, `/`, `=`).
 */
export function encodeBytesToBase64(bytes: Uint8Array): string {
  const g = globalThis as unknown as GlobalBase64Runtime;
  if (g.Buffer) {
    return g.Buffer.from(bytes).toString('base64');
  }
  if (g.btoa) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return g.btoa(binary);
  }
  throw new Error('No Base64 encoder available in current runtime');
}

/**
 * Encodes a UTF-8 string to standard padded Base64 (`+`, `/`, `=`).
 */
export function encodeUtf8ToBase64(text: string): string {
  return encodeBytesToBase64(utf8Encoder.encode(text));
}

/**
 * Encodes raw bytes to RFC 4648 §5 / RFC 7515 unpadded Base64URL (`-`, `_`).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Decodes an RFC 4648 §5 / RFC 7515 Base64URL string into raw bytes,
 * enforcing identical strict alphabet (`/^[A-Za-z0-9_-]*$/`) and length (`len % 4 !== 1`)
 * validation across Node.js and browser runtimes.
 */
export function decodeBase64Url(b64url: string): Uint8Array {
  if (typeof b64url !== 'string') {
    throw new Error('Invalid Base64URL input: expected string');
  }
  if (!STRICT_BASE64URL_REGEX.test(b64url) || b64url.length % 4 === 1) {
    throw new Error('Invalid Base64URL string: illegal characters or length');
  }
  if (b64url.length === 0) {
    return new Uint8Array(0);
  }

  const clean = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + '='.repeat(padLen);

  const g = globalThis as unknown as GlobalBase64Runtime;
  if (g.Buffer) {
    const buf = g.Buffer.from(padded, 'base64');
    const copy = new Uint8Array(buf.byteLength);
    copy.set(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
    return copy;
  }
  if (g.atob) {
    const binary = g.atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }
  throw new Error('No Base64 decoder available in current runtime');
}
