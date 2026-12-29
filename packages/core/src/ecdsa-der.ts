import { assertBytes } from "./bytes.ts";
import type { ISignatureVerificationAlgorithm } from "./types.ts";

/** Length of `r` and of `s`, by algorithm name. */
const COORDINATE_BYTES = { "ECDSA-P256": 32, "ECDSA-P384": 48 } as const;

const malformed = (): TypeError =>
  new TypeError("signature is not a DER-encoded ECDSA signature of this algorithm");

/** Whether `value` is the shortest DER writing of an integer of 0 or more. */
const isMinimalUnsigned = ([first, second = 0x80]: Uint8Array): boolean =>
  first < 0x80 && (first !== 0 || second >= 0x80);

/** The bytes of the DER integer at `offset`, with its leading zero if it has one. */
function readInteger(signature: Uint8Array, offset: number): Uint8Array {
  const length = signature[offset + 1] ?? 0;
  const value = signature.subarray(offset + 2, offset + 2 + length);
  if (signature[offset] !== 0x02 || length === 0 || value.length !== length) throw malformed();
  if (!isMinimalUnsigned(value)) throw malformed();
  return value;
}

/** Writes `integer` into all of `target`, padded with zeros on the left. */
function writeInteger(integer: Uint8Array, target: Uint8Array): void {
  const digits = integer[0] === 0 ? integer.subarray(1) : integer;
  if (digits.length > target.length) throw malformed();
  target.set(digits, target.length - digits.length);
}

/**
 * Converts an ECDSA signature from DER, as passkeys (WebAuthn), X.509 and OpenSSL write it, to
 * the `r || s` bytes `signing.verify()` takes.
 * @throws {TypeError} If `signature` is not a strict DER signature of the algorithm's length.
 */
export function ecdsaSignatureFromDer(
  signature: Uint8Array,
  algorithm: ISignatureVerificationAlgorithm<keyof typeof COORDINATE_BYTES>,
): Uint8Array {
  assertBytes(signature, "signature");
  const bytes = COORDINATE_BYTES[algorithm.name];
  if (bytes === undefined)
    throw new TypeError(`${String(algorithm.name)} signatures have no DER form`);
  // The longest one, on P-384, holds 102 bytes: its length always fits in one byte.
  if (signature[0] !== 0x30 || signature[1] !== signature.length - 2) throw malformed();
  const r = readInteger(signature, 2);
  const s = readInteger(signature, 4 + r.length);
  if (6 + r.length + s.length !== signature.length) throw malformed();
  const converted = new Uint8Array(2 * bytes);
  writeInteger(r, converted.subarray(0, bytes));
  writeInteger(s, converted.subarray(bytes));
  return converted;
}
