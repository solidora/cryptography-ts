import {
  P256_ORDER,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
  fromHex,
  toBigInt,
  toFixedBytes,
} from "./algorithms.ts";
import { multiplyBase } from "./ecdsa-p256-rfc6979.ts";
import { ed25519PublicKey } from "./ed25519-public-key.ts";
import {
  ED25519_PKCS8,
  P256_PKCS8,
  P256_PUBLIC,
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

/** A P-256 key pair from a scalar in [1, n - 1]. */
function ecdsaP256KeyPair(scalar: bigint): ITestSigningKeyPair {
  // A scalar in [1, n - 1] never gives the point at infinity.
  const point = multiplyBase(scalar)!;
  const publicKey = concat(
    Uint8Array.of(0x04),
    toFixedBytes(point.x, 32),
    toFixedBytes(point.y, 32),
  );
  const privateKey = concat(
    fromHex(P256_PKCS8),
    toFixedBytes(scalar, 32),
    fromHex(P256_PUBLIC),
    publicKey,
  );
  return { privateKey, publicKey };
}

/** The first 32-byte draw that is a valid P-256 scalar (1 to n - 1), read big-endian. */
function drawP256Scalar(draw: (length: number) => Uint8Array): bigint {
  let scalar = toBigInt(draw(32));
  while (scalar === 0n || scalar >= P256_ORDER) scalar = toBigInt(draw(32));
  return scalar;
}

/**
 * A key pair derived from drawn bytes, the same in every solidora language:
 * - Ed25519: one 32-byte draw, the seed;
 * - ECDSA P-256: 32-byte draws, read big-endian, until one is a valid scalar (1 to n - 1).
 * @throws {TypeError} For any other signing algorithm.
 */
export function deriveSigningKeyPair(
  algorithm: ISigningAlgorithm,
  draw: (length: number) => Uint8Array,
): Promise<ITestSigningKeyPair> | ITestSigningKeyPair {
  if (algorithm === ed25519SigningAlgorithm) return ed25519KeyPair(draw(32));
  if (algorithm === ecdsaP256SigningAlgorithm) return ecdsaP256KeyPair(drawP256Scalar(draw));
  throw new TypeError(
    `asDrivenBy() can't derive ${algorithm.name} key pairs: use asArranged() and declare them`,
  );
}
