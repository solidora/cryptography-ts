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
  /**
   * Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withHashAlgorithm(algorithm: IHashAlgorithm): INativeCryptographyProviderBuilder;
  /**
   * Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): INativeCryptographyProviderBuilder;
  /**
   * Sets the signing algorithm; `ed25519SigningAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): INativeCryptographyProviderBuilder;
  /**
   * Sets fallbacks, tried in order when the runtime lacks the configured algorithm. None by default.
   * @returns A new builder; this one is unchanged.
   */
  withBestEffort(bestEffort: IBestEffort): INativeCryptographyProviderBuilder;
  /**
   * Builds the provider. Algorithm support is resolved later, on first use or on
   * `assertUsable()`.
   * @throws {TypeError} If the runtime has no `crypto.subtle` and `crypto.getRandomValues`.
   */
  create(): ICryptographyProvider;
}

/** The configuration every builder starts from. */
const defaultConfiguration: ProviderConfiguration = {
  hash: sha256HashAlgorithm,
  encryption: aesGcm256EncryptionAlgorithm,
  signing: ed25519SigningAlgorithm,
  signingFallbacks: [],
};

/** Validates and copies `withBestEffort`'s argument. */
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

const nativeSources: ProviderSources = {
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
interface IAlgorithmSettings<TBuilder> {
  withHashAlgorithm(algorithm: IHashAlgorithm): TBuilder;
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): TBuilder;
  withSigningAlgorithm(algorithm: ISigningAlgorithm): TBuilder;
  withBestEffort(bestEffort: IBestEffort): TBuilder;
}

/** The algorithm settings every builder shares. Immutable: each returns a new `TBuilder`. */
export abstract class AlgorithmsBuilder<TBuilder> implements IAlgorithmSettings<TBuilder> {
  protected readonly configuration: ProviderConfiguration;

  constructor(configuration: ProviderConfiguration = defaultConfiguration) {
    this.configuration = configuration;
  }

  /** The same builder with another configuration. */
  protected abstract withConfiguration(configuration: ProviderConfiguration): TBuilder;

  withHashAlgorithm(algorithm: IHashAlgorithm): TBuilder {
    return this.withConfiguration({ ...this.configuration, hash: algorithm });
  }

  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): TBuilder {
    return this.withConfiguration({ ...this.configuration, encryption: algorithm });
  }

  withSigningAlgorithm(algorithm: ISigningAlgorithm): TBuilder {
    return this.withConfiguration({ ...this.configuration, signing: algorithm });
  }

  withBestEffort(bestEffort: IBestEffort): TBuilder {
    const signingFallbacks = bestEffortFallbacks(bestEffort);
    return this.withConfiguration({ ...this.configuration, signingFallbacks });
  }
}

class NativeCryptographyProviderBuilder
  extends AlgorithmsBuilder<INativeCryptographyProviderBuilder>
  implements INativeCryptographyProviderBuilder
{
  protected withConfiguration(
    configuration: ProviderConfiguration,
  ): INativeCryptographyProviderBuilder {
    return new NativeCryptographyProviderBuilder(configuration);
  }

  create(): ICryptographyProvider {
    assertWebCrypto();
    return new CryptographyProvider(this.configuration, nativeSources);
  }
}

/**
 * Starts building a cryptography provider: `asNative()` for real randomness and keys from
 * WebCrypto. Defaults: SHA-256, HMAC-SHA-256, AES-256-GCM and Ed25519.
 */
export function createCryptographyProvider(): ICryptographyProviderBuilder {
  return { asNative: () => new NativeCryptographyProviderBuilder() };
}
