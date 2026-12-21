import { markAsSecureRandomSource } from "@solidora/core/internal";
import {
  aesGcm256EncryptionAlgorithm,
  ed25519SigningAlgorithm,
  sha256HashAlgorithm,
} from "./algorithms.ts";
import { secureRandomBytes } from "./bytes.ts";
import {
  CryptographyProvider,
  type ProviderConfiguration,
  type ProviderSources,
} from "./provider.ts";
import type {
  IBestEffort,
  ICryptographyProvider,
  IEncryptionAlgorithm,
  INativeCryptographyProvider,
  IHashAlgorithm,
  ISigningAlgorithm,
} from "./types.ts";
import { hasWebCrypto } from "./webcrypto.ts";

/** Starts a cryptography provider: pick its mode. */
export interface ICryptographyProviderBuilder {
  /** Real randomness and keys from the runtime's WebCrypto. */
  asNative(): INativeCryptographyProviderBuilder;
}

/** Builds a native cryptography provider. */
export interface INativeCryptographyProviderBuilder {
  /** Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default. */
  withHashAlgorithm(algorithm: IHashAlgorithm): INativeCryptographyProviderBuilder;
  /** Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default. */
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): INativeCryptographyProviderBuilder;
  /** Sets the signing algorithm; `ed25519SigningAlgorithm` by default. */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): INativeCryptographyProviderBuilder;
  /** Sets fallbacks, tried in order when the runtime lacks the configured algorithm. None by default. */
  withBestEffort(bestEffort: IBestEffort): INativeCryptographyProviderBuilder;
  /**
   * Builds the provider. Algorithm support is resolved later, on first use or on
   * `assertUsable()`.
   * @throws {TypeError} If the runtime has no `crypto.subtle` and `crypto.getRandomValues`.
   */
  create(): INativeCryptographyProvider;
}

/** The configuration every builder starts from. */
function defaultConfiguration(): ProviderConfiguration {
  return {
    hash: sha256HashAlgorithm,
    encryption: aesGcm256EncryptionAlgorithm,
    signing: ed25519SigningAlgorithm,
    signingFallbacks: [],
  };
}

/** Validates and applies `withBestEffort`'s argument. */
function bestEffortFallbacks(bestEffort: IBestEffort): readonly ISigningAlgorithm[] {
  if (typeof bestEffort !== "object" || bestEffort === null) {
    throw new TypeError(
      "withBestEffort takes an object, e.g. { signing: [ecdsaP256SigningAlgorithm] }",
    );
  }
  const signing = bestEffort.signing ?? [];
  if (!Array.isArray(signing))
    throw new TypeError("bestEffort.signing must be an array of signing algorithms");
  return [...signing];
}

/** Throws unless the runtime has WebCrypto. */
export function assertWebCrypto(): void {
  if (!hasWebCrypto()) {
    throw new TypeError("This runtime has no WebCrypto (crypto.subtle and crypto.getRandomValues)");
  }
}

const systemSources: ProviderSources = {
  randomBytes: secureRandomBytes,
  nonce: (algorithm) => secureRandomBytes(algorithm.nonceBytes),
  encryptionKey: (algorithm, exportable) => algorithm.generateKey(exportable),
  authenticationKey: (algorithm, exportable) => algorithm.generateAuthenticationKey(exportable),
  signingKeyPair: (algorithm, exportable) => algorithm.generateKeyPair(exportable),
  privateKeyImported: () => {},
  sign: (algorithm, privateKey, data) => algorithm.sign(privateKey, data),
  isSupported: (algorithm) => algorithm.isSupported(),
};

/** The algorithm settings every builder offers, whatever its mode. */
interface IAlgorithmSettings {
  withHashAlgorithm(algorithm: IHashAlgorithm): this;
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): this;
  withSigningAlgorithm(algorithm: ISigningAlgorithm): this;
  withBestEffort(bestEffort: IBestEffort): this;
  create(): ICryptographyProvider;
}

/** The algorithm settings every builder shares; each adds its own `create()`. */
export abstract class AlgorithmsBuilder implements IAlgorithmSettings {
  protected readonly configuration: ProviderConfiguration = defaultConfiguration();

  withHashAlgorithm(algorithm: IHashAlgorithm): this {
    this.configuration.hash = algorithm;
    return this;
  }

  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): this {
    this.configuration.encryption = algorithm;
    return this;
  }

  withSigningAlgorithm(algorithm: ISigningAlgorithm): this {
    this.configuration.signing = algorithm;
    return this;
  }

  withBestEffort(bestEffort: IBestEffort): this {
    this.configuration.signingFallbacks = bestEffortFallbacks(bestEffort);
    return this;
  }

  abstract create(): ICryptographyProvider;
}

class NativeCryptographyProviderBuilder
  extends AlgorithmsBuilder
  implements INativeCryptographyProviderBuilder
{
  create(): INativeCryptographyProvider {
    assertWebCrypto();
    const provider = new CryptographyProvider({ ...this.configuration }, systemSources);
    // The mark that tells real secure bytes apart: set here only, never on a deterministic provider.
    markAsSecureRandomSource(provider.secureRandomness);
    return provider as unknown as INativeCryptographyProvider;
  }
}

/**
 * Starts building a cryptography provider: `asNative()` for real randomness and keys from
 * WebCrypto. Defaults: SHA-256, HMAC-SHA-256, AES-256-GCM and Ed25519.
 */
export function createCryptographyProvider(): ICryptographyProviderBuilder {
  return { asNative: () => new NativeCryptographyProviderBuilder() };
}
