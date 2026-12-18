// Deterministic ECDSA (RFC 6979) over P-256 with SHA-256, for deterministic providers only.
// WebCrypto draws a random nonce for every ECDSA signature and offers no way to choose it, so
// a deterministic provider signs here instead. The math is plain and NOT constant-time: it
// never runs in a system provider, and production signatures always come from WebCrypto.

import { fromBuffer } from "./bytes.ts";
import { P256_ORDER, lowS, toBigInt, toFixedBytes } from "./algorithms.ts";
import { subtle } from "./webcrypto.ts";

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = P256_ORDER;
/** The P-256 base point. */
export const G: Point = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};

/** An affine point; `undefined` stands for the point at infinity. */
export interface Point {
  x: bigint;
  y: bigint;
}

const mod = (value: bigint, modulus: bigint): bigint => ((value % modulus) + modulus) % modulus;

/** Inverse of `value` modulo a prime `modulus` (extended Euclid). */
function invert(value: bigint, modulus: bigint): bigint {
  let [low, high] = [mod(value, modulus), modulus];
  let [lowCoefficient, highCoefficient] = [1n, 0n];
  while (low > 1n) {
    const ratio = high / low;
    [low, high] = [high - ratio * low, low];
    [lowCoefficient, highCoefficient] = [highCoefficient - ratio * lowCoefficient, lowCoefficient];
  }
  return mod(lowCoefficient, modulus);
}

/** Slope of the line through `a` and `b`, or of the tangent at `a` when they are equal. */
const slopeOf = (a: Point, b: Point): bigint =>
  a.x === b.x
    ? mod((3n * a.x * a.x - 3n) * invert(2n * a.y, P), P) // curve a = -3
    : mod((b.y - a.y) * invert(b.x - a.x, P), P);

/** `a + b` on P-256. */
export function addPoints(a: Point | undefined, b: Point | undefined): Point | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  if (a.x === b.x && mod(a.y + b.y, P) === 0n) return undefined;
  const slope = slopeOf(a, b);
  const x = mod(slope * slope - a.x - b.x, P);
  return { x, y: mod(slope * (a.x - x) - a.y, P) };
}

/** `scalar * G`, by double-and-add. */
export function multiplyBase(scalar: bigint): Point | undefined {
  let result: Point | undefined;
  let addend: Point | undefined = G;
  for (let rest = scalar; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = addPoints(result, addend);
    addend = addPoints(addend, addend);
  }
  return result;
}

async function hmacSha256(key: Uint8Array, ...parts: Uint8Array[]): Promise<Uint8Array> {
  const data = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    data.set(part, offset);
    offset += part.length;
  }
  const hmacKey = await subtle().importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return fromBuffer(await subtle().sign("HMAC", hmacKey, data));
}

/** `r || s` signed with `nonce`, or `undefined` when the nonce is out of range or gives r or s = 0. */
function signatureWith(nonce: bigint, d: bigint, e: bigint): Uint8Array | undefined {
  if (nonce < 1n || nonce >= N) return undefined;
  const r = mod(multiplyBase(nonce)!.x, N);
  const s = mod(invert(nonce, N) * (e + r * d), N);
  if (r === 0n || s === 0n) return undefined;
  const signature = new Uint8Array(64);
  signature.set(toFixedBytes(r, 32));
  signature.set(toFixedBytes(s, 32), 32);
  return signature;
}

/**
 * Signs with the first nonce `next` gives that makes a valid signature, calling `retry` before
 * asking again (RFC 6979 section 3.2, step h), and returns `r || s` with `s` normalized to low-S.
 */
export async function signWithNonces(
  d: bigint,
  e: bigint,
  next: () => Promise<bigint>,
  retry: () => Promise<void>,
): Promise<Uint8Array> {
  for (;;) {
    const signature = signatureWith(await next(), d, e);
    if (signature !== undefined) return lowS(signature);
    await retry();
  }
}

/**
 * Signs `data` with the P-256 private scalar `d`, as RFC 6979 section 3.2 specifies with
 * SHA-256, and returns `r || s` with `s` normalized to low-S.
 */
export async function signRfc6979(d: bigint, data: Uint8Array): Promise<Uint8Array> {
  const hash = fromBuffer(await subtle().digest("SHA-256", data));
  // With a 256-bit hash and a 256-bit order, bits2int is the plain big-endian integer.
  const e = toBigInt(hash);
  const x = toFixedBytes(d, 32);
  const h1 = toFixedBytes(mod(e, N), 32);
  let v: Uint8Array = new Uint8Array(32).fill(0x01);
  let k: Uint8Array = new Uint8Array(32);
  k = await hmacSha256(k, v, Uint8Array.of(0x00), x, h1);
  v = await hmacSha256(k, v);
  k = await hmacSha256(k, v, Uint8Array.of(0x01), x, h1);
  v = await hmacSha256(k, v);
  return signWithNonces(
    d,
    e,
    async () => {
      v = await hmacSha256(k, v);
      return toBigInt(v);
    },
    async () => {
      k = await hmacSha256(k, v, Uint8Array.of(0x00));
      v = await hmacSha256(k, v);
    },
  );
}

/** The private scalar of a P-256 JWK (`d`, base64url). */
export function scalarOfJwk(d: string): bigint {
  const base64 = d.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return toBigInt(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
}
