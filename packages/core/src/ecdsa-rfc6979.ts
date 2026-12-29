// Deterministic ECDSA (RFC 6979) over P-256 with SHA-256 and P-384 with SHA-384, for deterministic providers only.
// WebCrypto draws a random nonce for every ECDSA signature and offers no way to choose it, so
// a deterministic provider signs here instead. The math is plain and NOT constant-time: it
// never runs in a native provider, and production signatures always come from WebCrypto.

import { fromBase64Url, fromBuffer } from "./bytes.ts";
import { P256_ORDER, P384_ORDER, lowS, toBigInt, toFixedBytes } from "./algorithms.ts";
import { subtle } from "./webcrypto.ts";

/** An affine point; `undefined` stands for the point at infinity. */
export interface Point {
  x: bigint;
  y: bigint;
}

/** A curve y² = x³ - 3x + b, with the hash its signatures use, as long as its order. */
export interface Curve {
  /** The WebCrypto name of the curve. */
  name: string;
  /** The WebCrypto name of the hash. */
  hash: string;
  /** Length of a coordinate, a scalar and a hash. */
  bytes: number;
  /** The prime of the field. */
  prime: bigint;
  /** The order of the group. */
  order: bigint;
  /** The base point. */
  base: Point;
}

/** P-256, with SHA-256. */
export const P256: Curve = {
  name: "P-256",
  hash: "SHA-256",
  bytes: 32,
  prime: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  order: P256_ORDER,
  base: {
    x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
  },
};

/** P-384, with SHA-384. */
export const P384: Curve = {
  name: "P-384",
  hash: "SHA-384",
  bytes: 48,
  prime:
    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
  order: P384_ORDER,
  base: {
    x: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
    y: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
  },
};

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
const slopeOf = (P: bigint, a: Point, b: Point): bigint =>
  a.x === b.x
    ? mod((3n * a.x * a.x - 3n) * invert(2n * a.y, P), P) // curve a = -3
    : mod((b.y - a.y) * invert(b.x - a.x, P), P);

/** `a + b` on `curve`. */
export function addPoints(
  curve: Curve,
  a: Point | undefined,
  b: Point | undefined,
): Point | undefined {
  const P = curve.prime;
  if (a === undefined) return b;
  if (b === undefined) return a;
  if (a.x === b.x && mod(a.y + b.y, P) === 0n) return undefined;
  const slope = slopeOf(P, a, b);
  const x = mod(slope * slope - a.x - b.x, P);
  return { x, y: mod(slope * (a.x - x) - a.y, P) };
}

/** `scalar` times the base point, by double-and-add. */
export function multiplyBase(curve: Curve, scalar: bigint): Point | undefined {
  let result: Point | undefined;
  let addend: Point | undefined = curve.base;
  for (let rest = scalar; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = addPoints(curve, result, addend);
    addend = addPoints(curve, addend, addend);
  }
  return result;
}

async function hmac(hash: string, key: Uint8Array, ...parts: Uint8Array[]): Promise<Uint8Array> {
  const data = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    data.set(part, offset);
    offset += part.length;
  }
  const hmacKey = await subtle().importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]);
  return fromBuffer(await subtle().sign("HMAC", hmacKey, data));
}

/** `r || s` signed with `nonce`, or `undefined` when the nonce is out of range or gives r or s = 0. */
function signatureWith(curve: Curve, nonce: bigint, d: bigint, e: bigint): Uint8Array | undefined {
  const { order: N, bytes } = curve;
  if (nonce < 1n || nonce >= N) return undefined;
  const r = mod(multiplyBase(curve, nonce)!.x, N);
  const s = mod(invert(nonce, N) * (e + r * d), N);
  if (r === 0n || s === 0n) return undefined;
  const signature = new Uint8Array(2 * bytes);
  signature.set(toFixedBytes(r, bytes));
  signature.set(toFixedBytes(s, bytes), bytes);
  return signature;
}

/**
 * Signs with the first nonce `next` gives that makes a valid signature, calling `retry` before
 * asking again (RFC 6979 section 3.2, step h), and returns `r || s` with `s` normalized to low-S.
 */
export async function signWithNonces(
  curve: Curve,
  d: bigint,
  e: bigint,
  next: () => Promise<bigint>,
  retry: () => Promise<void>,
): Promise<Uint8Array> {
  for (;;) {
    const signature = signatureWith(curve, await next(), d, e);
    if (signature !== undefined) return lowS(signature, curve.order);
    await retry();
  }
}

/**
 * Signs `data` with the private scalar `d`, as RFC 6979 section 3.2 specifies with the curve's
 * hash, and returns `r || s` with `s` normalized to low-S.
 */
export async function signRfc6979(curve: Curve, d: bigint, data: Uint8Array): Promise<Uint8Array> {
  const { bytes } = curve;
  const hmacOf = (key: Uint8Array, ...parts: Uint8Array[]) => hmac(curve.hash, key, ...parts);
  const hash = fromBuffer(await subtle().digest(curve.hash, data));
  // With a hash as long as the order, bits2int is the plain big-endian integer.
  const e = toBigInt(hash);
  const x = toFixedBytes(d, bytes);
  const h1 = toFixedBytes(mod(e, curve.order), bytes);
  let v: Uint8Array = new Uint8Array(bytes).fill(0x01);
  let k: Uint8Array = new Uint8Array(bytes);
  k = await hmacOf(k, v, Uint8Array.of(0x00), x, h1);
  v = await hmacOf(k, v);
  k = await hmacOf(k, v, Uint8Array.of(0x01), x, h1);
  v = await hmacOf(k, v);
  return signWithNonces(
    curve,
    d,
    e,
    async () => {
      v = await hmacOf(k, v);
      return toBigInt(v);
    },
    async () => {
      k = await hmacOf(k, v, Uint8Array.of(0x00));
      v = await hmacOf(k, v);
    },
  );
}

/** The private scalar of an EC JWK (`d`, base64url). */
export const scalarOfJwk = (d: string): bigint => toBigInt(fromBase64Url(d));
