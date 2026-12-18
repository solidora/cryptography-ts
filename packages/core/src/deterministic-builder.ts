import { ecdsaP256SigningAlgorithm } from "./algorithms.ts";
import { assertBytes } from "./bytes.ts";
import { scalarOfJwk, signRfc6979 } from "./ecdsa-p256-rfc6979.ts";
import { CryptographyProvider, type ProviderSources } from "./provider.ts";
import { assertWebCrypto, bestEffortFallbacks, defaultConfiguration } from "./system-builder.ts";
import type { ITestSigningKeyPair } from "./test-key-pairs.ts";
import type {
  IBestEffort,
  ICryptographyProvider,
  ICryptoKey,
  IEncryptionAlgorithm,
  IHashAlgorithm,
  IJsonWebKey,
  ISigningAlgorithm,
  SigningPrivateKeySource,
} from "./types.ts";
import { subtle } from "./webcrypto.ts";

/**
 * Builds a deterministic cryptography provider, for tests. Each value that replaces randomness
 * is declared either as Fixed, the same value on every call, or as a Sequence, each value once
 * in order, one more call throwing a `RangeError` so nothing is reused by accident. Declaring a
 * value again replaces its previous declaration. Hashing, authentication codes, decryption,
 * verification, import and export always run the real algorithm.
 */
export interface IDeterministicCryptographyProviderBuilder {
  /** Every `bytes.generate()` returns these bytes; the call's length must match. */
  withFixedBytes(bytes: Uint8Array): IDeterministicCryptographyProviderBuilder;
  /** Each `bytes.generate()` returns the next bytes; the call's length must match. */
  withBytesSequence(sequence: readonly Uint8Array[]): IDeterministicCryptographyProviderBuilder;
  /** Every `encryption.encrypt()` uses this nonce. */
  withFixedNonce(nonce: Uint8Array): IDeterministicCryptographyProviderBuilder;
  /** Each `encryption.encrypt()` uses the next nonce. */
  withNonceSequence(sequence: readonly Uint8Array[]): IDeterministicCryptographyProviderBuilder;
  /** Every `encryption.generateKey()` returns a key with this raw material. */
  withFixedEncryptionKey(key: Uint8Array): IDeterministicCryptographyProviderBuilder;
  /** Each `encryption.generateKey()` returns a key with the next raw material. */
  withEncryptionKeySequence(
    sequence: readonly Uint8Array[],
  ): IDeterministicCryptographyProviderBuilder;
  /** Every `messageAuthentication.generateKey()` returns a key with this raw material. */
  withFixedAuthenticationKey(key: Uint8Array): IDeterministicCryptographyProviderBuilder;
  /** Each `messageAuthentication.generateKey()` returns a key with the next raw material. */
  withAuthenticationKeySequence(
    sequence: readonly Uint8Array[],
  ): IDeterministicCryptographyProviderBuilder;
  /** Every `signing.generateKeyPair()` returns this key pair, e.g. from `testSigningKeyPairs`. */
  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): IDeterministicCryptographyProviderBuilder;
  /** Each `signing.generateKeyPair()` returns the next key pair. */
  withSigningKeyPairSequence(
    sequence: readonly ITestSigningKeyPair[],
  ): IDeterministicCryptographyProviderBuilder;
  /** Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default. */
  withHashAlgorithm(algorithm: IHashAlgorithm): IDeterministicCryptographyProviderBuilder;
  /** Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default. */
  withEncryptionAlgorithm(
    algorithm: IEncryptionAlgorithm,
  ): IDeterministicCryptographyProviderBuilder;
  /** Sets the signing algorithm; `ed25519SigningAlgorithm` by default. */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): IDeterministicCryptographyProviderBuilder;
  /** Sets fallbacks, tried in order when the configured algorithm is unsupported. */
  withBestEffort(bestEffort: IBestEffort): IDeterministicCryptographyProviderBuilder;
  /** Behaves as if the runtime lacked these algorithms, to test fallbacks and errors anywhere. */
  withUnsupportedAlgorithms(
    algorithms: readonly (IHashAlgorithm | IEncryptionAlgorithm | ISigningAlgorithm)[],
  ): IDeterministicCryptographyProviderBuilder;
  /**
   * Builds the provider.
   * @throws {TypeError} If the runtime has no `crypto.subtle` and `crypto.getRandomValues`.
   */
  create(): ICryptographyProvider;
}

/** `1st`, `2nd`, `3rd`, `4th`, … `11th`, `21st`. */
export const ordinal = (n: number): string => {
  const tens = n % 100;
  const suffix = tens >= 11 && tens <= 13 ? "th" : (["th", "st", "nd", "rd"][n % 10] ?? "th");
  return `${n}${suffix}`;
};

/** A declared value: Fixed (always the same) or a Sequence (each once). */
class Declared<T> {
  readonly #name: string;
  readonly #fixed: boolean;
  readonly #values: readonly T[];
  #index = 0;

  constructor(name: string, fixed: boolean, values: readonly T[]) {
    this.#name = name;
    this.#fixed = fixed;
    this.#values = values;
  }

  take(): T {
    if (this.#fixed) return this.#values[0];
    if (this.#index >= this.#values.length) {
      throw new RangeError(
        `${ordinal(this.#index + 1)} ${this.#name} requested, ${this.#values.length} declared`,
      );
    }
    return this.#values[this.#index++];
  }
}

/** What the deterministic builder declared, by role. */
interface Declarations {
  bytes?: Declared<Uint8Array>;
  nonce?: Declared<Uint8Array>;
  encryptionKey?: Declared<Uint8Array>;
  authenticationKey?: Declared<Uint8Array>;
  signingKeyPair?: Declared<ITestSigningKeyPair>;
}

function declared<T>(
  declaration: Declared<T> | undefined,
  method: string,
  fixed: string,
  sequence: string,
): T {
  if (declaration === undefined) {
    throw new TypeError(
      `${method} needs a declared value: call ${fixed}() or ${sequence}() on the builder`,
    );
  }
  return declaration.take();
}

const copy = (bytes: Uint8Array): Uint8Array => new Uint8Array(bytes);

function assertSequence<T>(
  sequence: unknown,
  what: string,
  check: (value: unknown, what: string) => T,
): T[] {
  if (!Array.isArray(sequence)) throw new TypeError(`${what} sequence must be an array`);
  return sequence.map((value, index) => check(value, `${what} [${index}]`));
}

function assertKeyPair(value: unknown, what: string): ITestSigningKeyPair {
  if (typeof value !== "object" || value === null) {
    throw new TypeError(`${what} must be { privateKey, publicKey }, e.g. from testSigningKeyPairs`);
  }
  const { privateKey, publicKey } = value as ITestSigningKeyPair;
  return {
    privateKey: copy(assertBytes(privateKey, `${what}.privateKey`)),
    publicKey: copy(assertBytes(publicKey, `${what}.publicKey`)),
  };
}

const assertCopy = (value: unknown, what: string): Uint8Array => copy(assertBytes(value, what));

/** The private scalar behind an ECDSA P-256 private key, for RFC 6979 signing. */
async function scalarOf(source: SigningPrivateKeySource): Promise<bigint> {
  if (source.format === "jwk") return scalarOfJwk(String(source.data.d));
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const key = await subtle().importKey("pkcs8", source.data, algorithm, true, ["sign"]);
  return scalarOfJwk(String(((await subtle().exportKey("jwk", key)) as IJsonWebKey).d));
}

function deterministicSources(
  declarations: Declarations,
  unsupported: ReadonlySet<unknown>,
): ProviderSources {
  // RFC 6979 needs the private scalar, which a non-exportable key hides: remember it for
  // every key this provider made or imported.
  const scalars = new WeakMap<ICryptoKey, Promise<bigint>>();
  const remember: ProviderSources["privateKeyImported"] = (algorithm, key, source) => {
    if (algorithm === ecdsaP256SigningAlgorithm) scalars.set(key, scalarOf(source));
  };
  return {
    bytes(length) {
      const bytes = declared(
        declarations.bytes,
        "bytes.generate()",
        "withFixedBytes",
        "withBytesSequence",
      );
      if (bytes.length !== length) {
        throw new RangeError(
          `bytes.generate() asked for ${length} bytes, the declared bytes hold ${bytes.length}`,
        );
      }
      return copy(bytes);
    },
    nonce(algorithm) {
      const nonce = declared(
        declarations.nonce,
        "encryption.encrypt()",
        "withFixedNonce",
        "withNonceSequence",
      );
      if (nonce.length !== algorithm.nonceBytes) {
        throw new RangeError(
          `${algorithm.name} nonces are ${algorithm.nonceBytes} bytes, the declared nonce holds ${nonce.length}`,
        );
      }
      return copy(nonce);
    },
    encryptionKey(algorithm, exportable) {
      const data = declared(
        declarations.encryptionKey,
        "encryption.generateKey()",
        "withFixedEncryptionKey",
        "withEncryptionKeySequence",
      );
      return algorithm.importKey({ format: "raw", data }, exportable);
    },
    authenticationKey(algorithm, exportable) {
      const data = declared(
        declarations.authenticationKey,
        "messageAuthentication.generateKey()",
        "withFixedAuthenticationKey",
        "withAuthenticationKeySequence",
      );
      return algorithm.importAuthenticationKey({ format: "raw", data }, exportable);
    },
    async signingKeyPair(algorithm, exportable) {
      const pair = declared(
        declarations.signingKeyPair,
        "signing.generateKeyPair()",
        "withFixedSigningKeyPair",
        "withSigningKeyPairSequence",
      );
      const source = { format: "pkcs8", data: pair.privateKey } as const;
      const privateKey = await algorithm.importPrivateKey(source, exportable);
      remember(algorithm, privateKey, source);
      return {
        privateKey,
        publicKey: await algorithm.importPublicKey({ format: "raw", data: pair.publicKey }),
      };
    },
    privateKeyImported: remember,
    async sign(algorithm, privateKey, data) {
      if (algorithm !== ecdsaP256SigningAlgorithm) return algorithm.sign(privateKey, data);
      let scalar = scalars.get(privateKey);
      if (scalar === undefined) {
        if (!privateKey.extractable) {
          throw new TypeError(
            "A deterministic ECDSA signature needs the private key's material: get the key from this provider, " +
              "declare it with withFixedSigningKeyPair(), or make it exportable",
          );
        }
        scalar = algorithm
          .exportPrivateKey(privateKey, "jwk")
          .then((jwk) => scalarOfJwk(String((jwk as IJsonWebKey).d)));
      }
      return signRfc6979(await scalar, data);
    },
    isSupported: async (algorithm) =>
      !unsupported.has(algorithm) && (await algorithm.isSupported()),
  };
}

class DeterministicCryptographyProviderBuilder implements IDeterministicCryptographyProviderBuilder {
  #configuration = defaultConfiguration();
  #declarations: Declarations = {};
  #unsupported = new Set<unknown>();

  #declare<K extends keyof Declarations>(
    role: K,
    name: string,
    fixed: boolean,
    values: NonNullable<Declarations[K]> extends Declared<infer T> ? T[] : never,
  ): this {
    this.#declarations[role] = new Declared(name, fixed, values) as Declarations[K];
    return this;
  }

  withFixedBytes(bytes: Uint8Array): this {
    return this.#declare("bytes", "bytes", true, [assertCopy(bytes, "bytes")]);
  }

  withBytesSequence(sequence: readonly Uint8Array[]): this {
    return this.#declare("bytes", "bytes", false, assertSequence(sequence, "bytes", assertCopy));
  }

  withFixedNonce(nonce: Uint8Array): this {
    return this.#declare("nonce", "nonce", true, [assertCopy(nonce, "nonce")]);
  }

  withNonceSequence(sequence: readonly Uint8Array[]): this {
    return this.#declare("nonce", "nonce", false, assertSequence(sequence, "nonce", assertCopy));
  }

  withFixedEncryptionKey(key: Uint8Array): this {
    return this.#declare("encryptionKey", "encryption key", true, [
      assertCopy(key, "encryption key"),
    ]);
  }

  withEncryptionKeySequence(sequence: readonly Uint8Array[]): this {
    return this.#declare(
      "encryptionKey",
      "encryption key",
      false,
      assertSequence(sequence, "encryption key", assertCopy),
    );
  }

  withFixedAuthenticationKey(key: Uint8Array): this {
    return this.#declare("authenticationKey", "authentication key", true, [
      assertCopy(key, "authentication key"),
    ]);
  }

  withAuthenticationKeySequence(sequence: readonly Uint8Array[]): this {
    return this.#declare(
      "authenticationKey",
      "authentication key",
      false,
      assertSequence(sequence, "authentication key", assertCopy),
    );
  }

  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): this {
    return this.#declare("signingKeyPair", "signing key pair", true, [
      assertKeyPair(keyPair, "signing key pair"),
    ]);
  }

  withSigningKeyPairSequence(sequence: readonly ITestSigningKeyPair[]): this {
    return this.#declare(
      "signingKeyPair",
      "signing key pair",
      false,
      assertSequence(sequence, "signing key pair", assertKeyPair),
    );
  }

  withHashAlgorithm(algorithm: IHashAlgorithm): this {
    this.#configuration.hash = algorithm;
    return this;
  }

  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): this {
    this.#configuration.encryption = algorithm;
    return this;
  }

  withSigningAlgorithm(algorithm: ISigningAlgorithm): this {
    this.#configuration.signing = algorithm;
    return this;
  }

  withBestEffort(bestEffort: IBestEffort): this {
    this.#configuration.signingFallbacks = bestEffortFallbacks(bestEffort);
    return this;
  }

  withUnsupportedAlgorithms(
    algorithms: readonly (IHashAlgorithm | IEncryptionAlgorithm | ISigningAlgorithm)[],
  ): this {
    if (!Array.isArray(algorithms))
      throw new TypeError("withUnsupportedAlgorithms takes an array of algorithms");
    this.#unsupported = new Set(algorithms);
    return this;
  }

  create(): ICryptographyProvider {
    assertWebCrypto();
    return new CryptographyProvider(
      { ...this.#configuration },
      deterministicSources({ ...this.#declarations }, new Set(this.#unsupported)),
    );
  }
}

/**
 * Starts building a deterministic cryptography provider, for tests: declare the bytes, nonces
 * and keys it returns; everything else runs the real algorithms. ECDSA P-256 signatures follow
 * RFC 6979, so they are reproducible too.
 */
export function createDeterministicCryptographyProvider(): IDeterministicCryptographyProviderBuilder {
  return new DeterministicCryptographyProviderBuilder();
}
