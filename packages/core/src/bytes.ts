import { fillRandom } from "./webcrypto.ts";
import type { BytesLike } from "./types.ts";

const encoder = new TextEncoder();

/** WebCrypto refuses `getRandomValues` calls above 65,536 bytes on most runtimes. */
export const RANDOM_CHUNK_BYTES = 65_536;

/** A high surrogate not followed by a low one, or a low surrogate not preceded by a high one. */
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * The bytes of `value`: a `Uint8Array` as is, a string as UTF-8.
 * @throws {TypeError} If `value` is neither, or a string holds a lone surrogate.
 */
export function toBytes(value: BytesLike, what: string): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (typeof value !== "string") {
    throw new TypeError(`${what} must be a Uint8Array or a string`);
  }
  const at = value.search(LONE_SURROGATE);
  if (at !== -1) {
    throw new TypeError(`${what} holds a lone surrogate at index ${at}, which UTF-8 cannot encode`);
  }
  return encoder.encode(value);
}

/** `value` when it is a `Uint8Array`; throws a `TypeError` naming `what` otherwise. */
export function assertBytes(value: unknown, what: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  return value;
}

/** Checks a requested byte count. */
export function assertLength(length: unknown): number {
  if (!Number.isSafeInteger(length) || (length as number) < 0) {
    throw new RangeError(`length must be a safe integer of at least 0, got ${String(length)}`);
  }
  return length as number;
}

/** `length` secure random bytes, drawn in chunks of at most `RANDOM_CHUNK_BYTES`. */
export function secureRandomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let start = 0; start < length; start += RANDOM_CHUNK_BYTES) {
    fillRandom(bytes.subarray(start, Math.min(start + RANDOM_CHUNK_BYTES, length)));
  }
  return bytes;
}

/** Copies an `ArrayBuffer` result into a `Uint8Array`. */
export const fromBuffer = (buffer: ArrayBuffer): Uint8Array => new Uint8Array(buffer);

/** Reads base64url without padding. */
export function fromBase64Url(text: string): Uint8Array {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

/** Writes base64url without padding. */
export function toBase64Url(bytes: Uint8Array): string {
  const binary = Array.from(bytes, (byte) => String.fromCharCode(byte)).join("");
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
