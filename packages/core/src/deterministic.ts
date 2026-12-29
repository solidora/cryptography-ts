/**
 * Deterministic cryptography providers, for tests: declare the bytes, nonces and keys they
 * return (`asArranged()`), or derive them from a byte source (`asDrivenBy()`); hashing, authentication codes, encryption, verification, import and export run the
 * real algorithms, and ECDSA signs as RFC 6979 specifies, so every output is reproducible.
 * Never use them in production: their keys and nonces are known.
 * @module
 */
export {
  aesGcm256EncryptionAlgorithm,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  rs256VerificationAlgorithm,
  sha256HashAlgorithm,
  sha384HashAlgorithm,
  sha512HashAlgorithm,
} from "./algorithms.ts";
export { ecdsaSignatureFromDer } from "./ecdsa-der.ts";
export { DecryptionError, UnsupportedAlgorithmError } from "./errors.ts";
export { createDeterministicCryptographyProvider as createCryptographyProvider } from "./deterministic-builder.ts";
export type {
  IArrangedCryptographyProviderBuilder,
  IDeterministicCryptographyProviderBuilder,
  IDrivenCryptographyProviderBuilder,
  IDrivenCryptographyOptions,
  IArrangedCryptographyOptions,
  ISourceDrivenCryptographyOptions,
} from "./deterministic-builder.ts";
export type {
  IRandomByteGenerator,
  ISequenceOptions,
  SequenceExhaustionBehavior,
} from "@solidora/core";
export { testSigningKeyPairs } from "./test-key-pairs.ts";
export type { ITestSigningKeyPair, ITestSigningKeyPairs } from "./test-key-pairs.ts";
export type * from "./types.ts";
