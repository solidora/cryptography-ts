/**
 * Injectable cryptography: secure bytes, hashing, message authentication, authenticated
 * encryption and signatures over WebCrypto, through an `ICryptographyProvider`.
 * Real in production; deterministic in tests with `@solidora/cryptography/deterministic`.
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
export { createCryptographyProvider } from "./native-builder.ts";
export type {
  ICryptographyProviderBuilder,
  INativeCryptographyProviderBuilder,
} from "./native-builder.ts";
export type * from "./types.ts";
