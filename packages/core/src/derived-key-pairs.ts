import {
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  fromHex,
  toBigInt,
  toFixedBytes,
} from "./algorithms.ts";
import { P256, P384, multiplyBase, type Curve } from "./ecdsa-rfc6979.ts";
import { ed25519PublicKey } from "./ed25519-public-key.ts";
import {
  ED25519_PKCS8,
  P256_PKCS8,
  P256_PUBLIC,
  P384_PKCS8,
  P384_PUBLIC,
  type ITestSigningKeyPair,
} from "./test-key-pairs.ts";
import type { ISigningAlgorithm } from "./types.ts";

const concat = (...parts: Uint8Array[]): Uint8Array => {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  parts.reduce((offset, part) => (bytes.set(part, offset), offset + part.length), 0);
  return bytes;
};

/** An Ed25519 key pair from a 32-byte seed: any seed is a valid private key. */
async function ed25519KeyPair(seed: Uint8Array): Promise<ITestSigningKeyPair> {
  return {
    privateKey: concat(fromHex(ED25519_PKCS8), seed),
    publicKey: await ed25519PublicKey(seed),
  };
}

/** A curve, and the PKCS#8 bytes before and after a private scalar on it. */
interface CurveEncoding {
  curve: Curve;
  beforeScalar: string;
  afterScalar: string;
}

const p256: CurveEncoding = { curve: P256, beforeScalar: P256_PKCS8, afterScalar: P256_PUBLIC };
const p384: CurveEncoding = { curve: P384, beforeScalar: P384_PKCS8, afterScalar: P384_PUBLIC };

/** The first draw that is a valid scalar (1 to n - 1), read big-endian. */
function drawScalar({ bytes, order }: Curve, draw: (length: number) => Uint8Array): bigint {
  let scalar = toBigInt(draw(bytes));
  while (scalar === 0n || scalar >= order) scalar = toBigInt(draw(bytes));
  return scalar;
}

/** An ECDSA key pair from a drawn scalar. */
function ecdsaKeyPair(
  { curve, beforeScalar, afterScalar }: CurveEncoding,
  draw: (length: number) => Uint8Array,
): ITestSigningKeyPair {
  const scalar = drawScalar(curve, draw);
  // A scalar in [1, n - 1] never gives the point at infinity.
  const point = multiplyBase(curve, scalar)!;
  const publicKey = concat(
    Uint8Array.of(0x04),
    toFixedBytes(point.x, curve.bytes),
    toFixedBytes(point.y, curve.bytes),
  );
  const privateKey = concat(
    fromHex(beforeScalar),
    toFixedBytes(scalar, curve.bytes),
    fromHex(afterScalar),
    publicKey,
  );
  return { privateKey, publicKey };
}

/**
 * A key pair derived from drawn bytes, the same in every solidora language:
 * - Ed25519: one 32-byte draw, the seed;
 * - ECDSA P-256 and P-384: 32-byte and 48-byte draws, read big-endian, until one is a valid
 *   scalar (1 to n - 1).
 * @throws {TypeError} For any other signing algorithm.
 */
export function deriveSigningKeyPair(
  algorithm: ISigningAlgorithm,
  draw: (length: number) => Uint8Array,
): Promise<ITestSigningKeyPair> | ITestSigningKeyPair {
  if (algorithm === ed25519SigningAlgorithm) return ed25519KeyPair(draw(32));
  if (algorithm === ecdsaP256SigningAlgorithm) return ecdsaKeyPair(p256, draw);
  if (algorithm === ecdsaP384SigningAlgorithm) return ecdsaKeyPair(p384, draw);
  throw new TypeError(
    `asDrivenBy() can't derive ${algorithm.name} key pairs: use asArranged() and declare them`,
  );
}
