// The Ed25519 public key of a seed (RFC 8032, section 5.1.5), for deterministic providers only.
// WebCrypto can't tell it on every runtime (Firefox refuses to export an imported private key
// as JWK), so a driven provider computes it here. The math is plain and NOT constant-time: it
// never runs in a native provider.

import { fromBuffer } from "./bytes.ts";
import { subtle } from "./webcrypto.ts";

const P = 2n ** 255n - 19n;
const mod = (value: bigint): bigint => ((value % P) + P) % P;

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  for (let rest = exponent, square = mod(base); rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = mod(result * square);
    square = mod(square * square);
  }
  return result;
}

const invert = (value: bigint): bigint => power(value, P - 2n);
const D2 = mod(2n * -121665n * invert(121666n));

/** A point in extended coordinates: x = X/Z, y = Y/Z, x * y = T/Z. */
type Point = readonly [x: bigint, y: bigint, z: bigint, t: bigint];

const BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BASE_Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const BASE: Point = [BASE_X, BASE_Y, 1n, mod(BASE_X * BASE_Y)];
const IDENTITY: Point = [0n, 1n, 1n, 0n];

/** `a + b` on edwards25519 (a unified formula, so it doubles too). */
function add([x1, y1, z1, t1]: Point, [x2, y2, z2, t2]: Point): Point {
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(t1 * D2 * t2);
  const d = mod(2n * z1 * z2);
  const [e, f, g, h] = [b - a, d - c, d + c, b + a];
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

/** `scalar * BASE`, by double-and-add. */
function multiplyBase(scalar: bigint): Point {
  let result = IDENTITY;
  let addend = BASE;
  for (let rest = scalar; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = add(result, addend);
    addend = add(addend, addend);
  }
  return result;
}

const littleEndian = (bytes: Uint8Array): bigint =>
  bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** The 32-byte public key of a 32-byte Ed25519 seed. */
export async function ed25519PublicKey(seed: Uint8Array): Promise<Uint8Array> {
  const hash = fromBuffer(await subtle().digest("SHA-512", seed)).subarray(0, 32);
  hash[0]! &= 248;
  hash[31]! &= 127;
  hash[31]! |= 64;
  const [x, y, z] = multiplyBase(littleEndian(hash));
  const inverse = invert(z);
  const encoded = new Uint8Array(32);
  for (let i = 0, rest = mod(y * inverse); i < 32; i++, rest >>= 8n) {
    encoded[i] = Number(rest & 0xffn);
  }
  encoded[31]! |= Number(mod(x * inverse) & 1n) << 7;
  return encoded;
}
