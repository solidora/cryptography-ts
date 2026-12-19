import {
  createSequenceReader,
  declareSequence,
  type ISequenceDeclaration,
  type ISequenceOptions,
  type ISequenceReader,
} from "@solidora/core";
import { ecdsaP256SigningAlgorithm } from "./algorithms.ts";
import { assertBytes } from "./bytes.ts";
import { scalarOfJwk, signRfc6979 } from "./ecdsa-p256-rfc6979.ts";
import { CryptographyProvider, type ProviderSources } from "./provider.ts";
import { AlgorithmsBuilder, assertWebCrypto } from "./system-builder.ts";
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
 * Starts a deterministic cryptography provider, for tests: pick how its values are produced.
 */
export interface IDeterministicCryptographyProviderBuilder {
  /** You declare every random bytes, nonce and key value the provider returns. */
  asArranged(): IArrangedCryptographyProviderBuilder;
}

/**
 * Builds a deterministic cryptography provider whose values you declare. Each value that
 * replaces randomness is declared either as Fixed, the same value on every call, or as a
 * Sequence, each value once in order, then what its `whenExhausted` option says (by default one more
 * call throws a `RangeError`, so nothing is reused by accident). Declaring a value again
 * replaces its previous declaration. Hashing, authentication codes, decryption, verification,
 * import and export always run the real algorithm.
 */
export interface IArrangedCryptographyProviderBuilder {
  /** Every `secureRandomness.generateBytes()` returns these bytes; the call's length must match. */
  withFixedRandomBytes(bytes: Uint8Array): IArrangedCryptographyProviderBuilder;
  /** Each `secureRandomness.generateBytes()` returns the next bytes; the call's length must match. */
  withRandomBytesSequence(
    byteArrays: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyProviderBuilder;
  /** Every `encryption.encrypt()` uses this nonce. */
  withFixedNonce(nonce: Uint8Array): IArrangedCryptographyProviderBuilder;
  /** Each `encryption.encrypt()` uses the next nonce. */
  withNonceSequence(
    nonces: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyProviderBuilder;
  /** Every `encryption.generateKey()` returns a key with this raw material. */
  withFixedEncryptionKey(key: Uint8Array): IArrangedCryptographyProviderBuilder;
  /** Each `encryption.generateKey()` returns a key with the next raw material. */
  withEncryptionKeySequence(
    keys: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyProviderBuilder;
  /** Every `messageAuthentication.generateKey()` returns a key with this raw material. */
  withFixedAuthenticationKey(key: Uint8Array): IArrangedCryptographyProviderBuilder;
  /** Each `messageAuthentication.generateKey()` returns a key with the next raw material. */
  withAuthenticationKeySequence(
    keys: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyProviderBuilder;
  /** Every `signing.generateKeyPair()` returns this key pair, e.g. from `testSigningKeyPairs`. */
  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): IArrangedCryptographyProviderBuilder;
  /** Each `signing.generateKeyPair()` returns the next key pair. */
  withSigningKeyPairSequence(
    keyPairs: readonly ITestSigningKeyPair[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyProviderBuilder;
  /** Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default. */
  withHashAlgorithm(algorithm: IHashAlgorithm): IArrangedCryptographyProviderBuilder;
  /** Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default. */
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): IArrangedCryptographyProviderBuilder;
  /** Sets the signing algorithm; `ed25519SigningAlgorithm` by default. */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): IArrangedCryptographyProviderBuilder;
  /** Sets fallbacks, tried in order when the configured algorithm is unsupported. */
  withBestEffort(bestEffort: IBestEffort): IArrangedCryptographyProviderBuilder;
  /** Behaves as if the runtime lacked these algorithms, to test fallbacks and errors anywhere. */
  withUnsupportedAlgorithms(
    algorithms: readonly (IHashAlgorithm | IEncryptionAlgorithm | ISigningAlgorithm)[],
  ): IArrangedCryptographyProviderBuilder;
  /**
   * Builds the provider.
   * @throws {TypeError} If the runtime has no `crypto.subtle` and `crypto.getRandomValues`.
   */
  create(): ICryptographyProvider;
}

/** What the deterministic builder declared, by role. */
interface Declarations {
  randomBytes?: ISequenceDeclaration<Uint8Array>;
  nonce?: ISequenceDeclaration<Uint8Array>;
  encryptionKey?: ISequenceDeclaration<Uint8Array>;
  authenticationKey?: ISequenceDeclaration<Uint8Array>;
  signingKeyPair?: ISequenceDeclaration<ITestSigningKeyPair>;
}

/** A role's declared value type. */
type ValueOf<K extends keyof Declarations> =
  NonNullable<Declarations[K]> extends ISequenceDeclaration<infer T> ? T : never;

/** Each role's name in error texts, e.g. "The nonce sequence has no value left…". */
const roleNames: { readonly [K in keyof Declarations]-?: string } = {
  randomBytes: "random bytes",
  nonce: "nonce",
  encryptionKey: "encryption key",
  authenticationKey: "authentication key",
  signingKeyPair: "signing key pair",
};

/** One provider's readers, by role: each provider reads every declaration from its first value. */
type Readers = { [K in keyof Declarations]?: ISequenceReader<ValueOf<K>> };

function readersOf(declarations: Declarations): Readers {
  const readers: Record<string, ISequenceReader<unknown>> = {};
  for (const [role, declaration] of Object.entries(declarations)) {
    readers[role] = createSequenceReader(
      roleNames[role as keyof Declarations],
      declaration as ISequenceDeclaration<unknown>,
    );
  }
  return readers as Readers;
}

function declared<T>(
  reader: ISequenceReader<T> | undefined,
  method: string,
  fixed: string,
  sequence: string,
): T {
  if (reader === undefined) {
    throw new TypeError(
      `${method} needs a declared value: call ${fixed}() or ${sequence}() on the builder`,
    );
  }
  return reader.readNext();
}

const copy = (bytes: Uint8Array): Uint8Array => new Uint8Array(bytes);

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
  readers: Readers,
  unsupported: ReadonlySet<unknown>,
): ProviderSources {
  // RFC 6979 needs the private scalar, which a non-exportable key hides: remember it for
  // every key this provider made or imported.
  const scalars = new WeakMap<ICryptoKey, Promise<bigint>>();
  const remember: ProviderSources["privateKeyImported"] = (algorithm, key, source) => {
    if (algorithm === ecdsaP256SigningAlgorithm) scalars.set(key, scalarOf(source));
  };
  return {
    randomBytes(length) {
      const bytes = declared(
        readers.randomBytes,
        "secureRandomness.generateBytes()",
        "withFixedRandomBytes",
        "withRandomBytesSequence",
      );
      if (bytes.length !== length) {
        throw new RangeError(
          `secureRandomness.generateBytes() asked for ${length} bytes, the declared bytes hold ${bytes.length}`,
        );
      }
      return copy(bytes);
    },
    nonce(algorithm) {
      const nonce = declared(
        readers.nonce,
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
        readers.encryptionKey,
        "encryption.generateKey()",
        "withFixedEncryptionKey",
        "withEncryptionKeySequence",
      );
      return algorithm.importKey({ format: "raw", data }, exportable);
    },
    authenticationKey(algorithm, exportable) {
      const data = declared(
        readers.authenticationKey,
        "messageAuthentication.generateKey()",
        "withFixedAuthenticationKey",
        "withAuthenticationKeySequence",
      );
      return algorithm.importAuthenticationKey({ format: "raw", data }, exportable);
    },
    async signingKeyPair(algorithm, exportable) {
      const pair = declared(
        readers.signingKeyPair,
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

class ArrangedCryptographyProviderBuilder
  extends AlgorithmsBuilder
  implements IArrangedCryptographyProviderBuilder
{
  #declarations: Declarations = {};
  #unsupported = new Set<unknown>();

  /** Declares a Fixed value: a one-value Sequence that repeats it. */
  #declareFixed<K extends keyof Declarations>(role: K, value: ValueOf<K>): this {
    const declaration = declareSequence(roleNames[role], [value], { whenExhausted: "repeatLast" });
    this.#declarations[role] = declaration as Declarations[K];
    return this;
  }

  #declareSequence<K extends keyof Declarations>(
    role: K,
    values: readonly unknown[],
    options: ISequenceOptions | undefined,
    check: (value: unknown, what: string) => ValueOf<K>,
  ): this {
    const roleName = roleNames[role];
    const { values: given, whenExhausted } = declareSequence(roleName, values, options);
    const checked = given.map((value, index) => check(value, `${roleName} [${index}]`));
    const declaration = declareSequence(roleName, checked, { whenExhausted });
    this.#declarations[role] = declaration as Declarations[K];
    return this;
  }

  withFixedRandomBytes(bytes: Uint8Array): this {
    return this.#declareFixed("randomBytes", assertCopy(bytes, "bytes"));
  }

  withRandomBytesSequence(byteArrays: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("randomBytes", byteArrays, options, assertCopy);
  }

  withFixedNonce(nonce: Uint8Array): this {
    return this.#declareFixed("nonce", assertCopy(nonce, "nonce"));
  }

  withNonceSequence(nonces: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("nonce", nonces, options, assertCopy);
  }

  withFixedEncryptionKey(key: Uint8Array): this {
    return this.#declareFixed("encryptionKey", assertCopy(key, "encryption key"));
  }

  withEncryptionKeySequence(keys: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("encryptionKey", keys, options, assertCopy);
  }

  withFixedAuthenticationKey(key: Uint8Array): this {
    return this.#declareFixed("authenticationKey", assertCopy(key, "authentication key"));
  }

  withAuthenticationKeySequence(keys: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("authenticationKey", keys, options, assertCopy);
  }

  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): this {
    return this.#declareFixed("signingKeyPair", assertKeyPair(keyPair, "signing key pair"));
  }

  withSigningKeyPairSequence(
    keyPairs: readonly ITestSigningKeyPair[],
    options?: ISequenceOptions,
  ): this {
    return this.#declareSequence("signingKeyPair", keyPairs, options, assertKeyPair);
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
      { ...this.configuration },
      deterministicSources(readersOf(this.#declarations), new Set(this.#unsupported)),
    );
  }
}

/**
 * Starts building a deterministic cryptography provider, for tests: after `asArranged()`,
 * declare the bytes, nonces and keys it returns; everything else runs the real algorithms. ECDSA P-256 signatures follow
 * RFC 6979, so they are reproducible too.
 */
export function createDeterministicCryptographyProvider(): IDeterministicCryptographyProviderBuilder {
  return { asArranged: () => new ArrangedCryptographyProviderBuilder() };
}
