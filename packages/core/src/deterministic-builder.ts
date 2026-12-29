import {
  createSequenceReader,
  declareSequence,
  type ISequenceDeclaration,
  type ISequenceOptions,
  type ISequenceReader,
  type IRandomByteGenerator,
} from "@solidora/core";
import { ecdsaP256SigningAlgorithm, ecdsaP384SigningAlgorithm } from "./algorithms.ts";
import { assertBytes } from "./bytes.ts";
import { deriveSigningKeyPair } from "./derived-key-pairs.ts";
import { P256, P384, scalarOfJwk, signRfc6979, type Curve } from "./ecdsa-rfc6979.ts";
import {
  CryptographyProvider,
  type ProviderConfiguration,
  type ProviderSources,
} from "./provider.ts";
import { AlgorithmsBuilder, assertWebCrypto } from "./native-builder.ts";
import type { ITestSigningKeyPair } from "./test-key-pairs.ts";
import type {
  IBestEffort,
  ICryptographyProvider,
  ICryptoKey,
  IEncryptionAlgorithm,
  IHashAlgorithm,
  IJsonWebKey,
  ISignatureVerificationAlgorithm,
  ISigningAlgorithm,
  SigningPrivateKeySource,
} from "./types.ts";
import { subtle } from "./webcrypto.ts";

/**
 * Starts a deterministic cryptography provider, for tests: pick how its values are produced.
 * A mode's inputs are declared in its callback; the algorithm settings come after the mode.
 */
export interface IDeterministicCryptographyProviderBuilder {
  /**
   * You declare every random bytes, nonce and key value the provider returns, in `arrange`,
   * e.g. `asArranged((arrange) => arrange.withFixedNonce(nonce))`. An undeclared value throws
   * a `TypeError` when the provider needs it.
   * @throws {TypeError} If `arrange` is not a function or doesn't return the object it was given.
   */
  asArranged(
    arrange?: (arrange: IArrangedCryptographyOptions) => IArrangedCryptographyOptions,
  ): IArrangedCryptographyProviderBuilder;
  /**
   * Every random bytes, nonce and key value comes from the byte source set in `drive`, e.g.
   * `asDrivenBy((drive) => drive.withSource(source))`: the same source output gives the
   * same values in every solidora language.
   * @throws {TypeError} If `drive` is not a function, doesn't return the object it was given, or
   * sets no source.
   */
  asDrivenBy(
    drive: (drive: IDrivenCryptographyOptions) => ISourceDrivenCryptographyOptions,
  ): IDrivenCryptographyProviderBuilder;
}

/** Tells, in types only, which state `asDrivenBy()`'s options are in. */
declare const driveState: unique symbol;

/** `asDrivenBy()`'s options, before `withSource()` is called: a callback must call it. */
export interface IDrivenCryptographyOptions {
  /** Type-only mark: never set at runtime. */
  readonly [driveState]?: "none";
  /**
   * Where every random bytes, nonce and key value comes from (required), e.g. a seeded source or
   * the `secureRandomness` of another deterministic provider. Give a deterministic source: a
   * native one makes the values non-deterministic. Setting it again replaces it.
   * @throws {TypeError} If `source` has no `generateBytes` method.
   */
  withSource(source: IRandomByteGenerator): ISourceDrivenCryptographyOptions;
}

/** `asDrivenBy()` once `withSource()` was called: complete. */
export interface ISourceDrivenCryptographyOptions {
  /** Type-only mark: never set at runtime. */
  readonly [driveState]?: "source";
  /** {@inheritDoc IDrivenCryptographyOptions.withSource} */
  withSource(source: IRandomByteGenerator): ISourceDrivenCryptographyOptions;
}

/**
 * Builds a deterministic cryptography provider whose values come from a byte source, one
 * `generateBytes` call per value, in call order: random bytes as asked, nonces, raw encryption
 * and authentication keys of their algorithm's length, an Ed25519 key pair from a 32-byte seed,
 * and an ECDSA P-256 or P-384 key pair from 32-byte or 48-byte draws until one is a valid scalar. Other signing
 * algorithms can't be derived: `signing.generateKeyPair()` throws a `TypeError`.
 */
export interface IDrivenCryptographyProviderBuilder {
  /**
   * Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withHashAlgorithm(algorithm: IHashAlgorithm): IDrivenCryptographyProviderBuilder;
  /**
   * Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): IDrivenCryptographyProviderBuilder;
  /**
   * Sets the signing algorithm; `ed25519SigningAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): IDrivenCryptographyProviderBuilder;
  /**
   * Sets fallbacks, tried in order when the configured algorithm is unsupported.
   * @returns A new builder; this one is unchanged.
   */
  withBestEffort(bestEffort: IBestEffort): IDrivenCryptographyProviderBuilder;
  /**
   * Behaves as if the runtime lacked these algorithms, to test fallbacks and errors anywhere.
   * @returns A new builder; this one is unchanged.
   */
  withUnsupportedAlgorithms(
    algorithms: readonly (
      | IHashAlgorithm
      | IEncryptionAlgorithm
      | ISignatureVerificationAlgorithm
    )[],
  ): IDrivenCryptographyProviderBuilder;
  /**
   * Builds the provider. Each provider reads the source as it goes: two providers share it.
   * @throws {TypeError} If the runtime has no `crypto.subtle` and `crypto.getRandomValues`.
   */
  create(): ICryptographyProvider;
}

/**
 * The declarations of `asArranged()`. Each value that replaces randomness is declared either as
 * Fixed, the same value on every call, or as a Sequence, each value once in order, then what its
 * `whenExhausted` option says (by default one more call throws a `RangeError`, so nothing is
 * reused by accident). Declaring a value again replaces its previous declaration.
 */
export interface IArrangedCryptographyOptions {
  /** Every `secureRandomness.generateBytes()` returns these bytes; the call's length must match. */
  withFixedRandomBytes(bytes: Uint8Array): IArrangedCryptographyOptions;
  /** Each `secureRandomness.generateBytes()` returns the next bytes; the call's length must match. */
  withRandomBytesSequence(
    byteArrays: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyOptions;
  /** Every `encryption.encrypt()` uses this nonce. */
  withFixedNonce(nonce: Uint8Array): IArrangedCryptographyOptions;
  /** Each `encryption.encrypt()` uses the next nonce. */
  withNonceSequence(
    nonces: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyOptions;
  /** Every `encryption.generateKey()` returns a key with this raw material. */
  withFixedEncryptionKey(key: Uint8Array): IArrangedCryptographyOptions;
  /** Each `encryption.generateKey()` returns a key with the next raw material. */
  withEncryptionKeySequence(
    keys: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyOptions;
  /** Every `messageAuthentication.generateKey()` returns a key with this raw material. */
  withFixedAuthenticationKey(key: Uint8Array): IArrangedCryptographyOptions;
  /** Each `messageAuthentication.generateKey()` returns a key with the next raw material. */
  withAuthenticationKeySequence(
    keys: readonly Uint8Array[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyOptions;
  /** Every `signing.generateKeyPair()` returns this key pair, e.g. from `testSigningKeyPairs`. */
  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): IArrangedCryptographyOptions;
  /** Each `signing.generateKeyPair()` returns the next key pair. */
  withSigningKeyPairSequence(
    keyPairs: readonly ITestSigningKeyPair[],
    options?: ISequenceOptions,
  ): IArrangedCryptographyOptions;
}

/**
 * Builds a deterministic cryptography provider whose values were declared in `asArranged()`.
 * Hashing, authentication codes, decryption, verification, import and export always run the
 * real algorithm.
 */
export interface IArrangedCryptographyProviderBuilder {
  /**
   * Sets the hash algorithm, also used by HMAC; `sha256HashAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withHashAlgorithm(algorithm: IHashAlgorithm): IArrangedCryptographyProviderBuilder;
  /**
   * Sets the encryption algorithm; `aesGcm256EncryptionAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withEncryptionAlgorithm(algorithm: IEncryptionAlgorithm): IArrangedCryptographyProviderBuilder;
  /**
   * Sets the signing algorithm; `ed25519SigningAlgorithm` by default.
   * @returns A new builder; this one is unchanged.
   */
  withSigningAlgorithm(algorithm: ISigningAlgorithm): IArrangedCryptographyProviderBuilder;
  /**
   * Sets fallbacks, tried in order when the configured algorithm is unsupported.
   * @returns A new builder; this one is unchanged.
   */
  withBestEffort(bestEffort: IBestEffort): IArrangedCryptographyProviderBuilder;
  /**
   * Behaves as if the runtime lacked these algorithms, to test fallbacks and errors anywhere.
   * @returns A new builder; this one is unchanged.
   */
  withUnsupportedAlgorithms(
    algorithms: readonly (
      | IHashAlgorithm
      | IEncryptionAlgorithm
      | ISignatureVerificationAlgorithm
    )[],
  ): IArrangedCryptographyProviderBuilder;
  /**
   * Builds the provider. Each provider reads every declaration from its first value.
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

/** The curve `algorithm` signs on as RFC 6979 specifies, if it is ECDSA. */
const curves: ReadonlyMap<ISigningAlgorithm, Curve> = new Map<ISigningAlgorithm, Curve>([
  [ecdsaP256SigningAlgorithm, P256],
  [ecdsaP384SigningAlgorithm, P384],
]);

/** The private scalar behind an ECDSA private key, for RFC 6979 signing. */
async function scalarOf(curve: Curve, source: SigningPrivateKeySource): Promise<bigint> {
  if (source.format === "jwk") return scalarOfJwk(String(source.serializedKey.d));
  const algorithm = { name: "ECDSA", namedCurve: curve.name };
  const key = await subtle().importKey("pkcs8", source.serializedKey, algorithm, true, ["sign"]);
  return scalarOfJwk(String(((await subtle().exportKey("jwk", key)) as IJsonWebKey).d));
}

/**
 * Where a deterministic provider takes each value that replaces randomness: declared values
 * (`asArranged()`) or values derived from an injected byte source (`asDrivenBy()`).
 */
interface DeterministicValues {
  randomBytes(length: number): Uint8Array;
  nonce(algorithm: IEncryptionAlgorithm): Uint8Array;
  encryptionKey(algorithm: IEncryptionAlgorithm): Uint8Array;
  authenticationKey(algorithm: IHashAlgorithm): Uint8Array;
  signingKeyPair(algorithm: ISigningAlgorithm): Promise<ITestSigningKeyPair> | ITestSigningKeyPair;
}

function arrangedValues(readers: Readers): DeterministicValues {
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
    encryptionKey: () =>
      declared(
        readers.encryptionKey,
        "encryption.generateKey()",
        "withFixedEncryptionKey",
        "withEncryptionKeySequence",
      ),
    authenticationKey: () =>
      declared(
        readers.authenticationKey,
        "messageAuthentication.generateKey()",
        "withFixedAuthenticationKey",
        "withAuthenticationKeySequence",
      ),
    signingKeyPair: () =>
      declared(
        readers.signingKeyPair,
        "signing.generateKeyPair()",
        "withFixedSigningKeyPair",
        "withSigningKeyPairSequence",
      ),
  };
}

/**
 * Values drawn from `source`, one `generateBytes` call per value, in the order the provider's
 * methods are called: random bytes as asked, nonces of `nonceBytes`, encryption keys of
 * `keyBytes`, authentication keys of `authenticationKeyBits / 8`, and signing key pairs as
 * `deriveSigningKeyPair` describes.
 */
function drivenValues(source: IRandomByteGenerator): DeterministicValues {
  const draw = (length: number): Uint8Array => {
    const bytes: unknown = source.generateBytes({ length });
    if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
      throw new TypeError(
        `randomBytes.generateBytes({ length: ${length} }) must return a Uint8Array of ${length} bytes`,
      );
    }
    return copy(bytes);
  };
  return {
    randomBytes: draw,
    nonce: (algorithm) => draw(algorithm.nonceBytes),
    encryptionKey: (algorithm) => draw(algorithm.keyBytes),
    authenticationKey: (algorithm) => draw(algorithm.authenticationKeyBits / 8),
    signingKeyPair: (algorithm) => deriveSigningKeyPair(algorithm, draw),
  };
}

function deterministicSources(
  values: DeterministicValues,
  unsupported: ReadonlySet<unknown>,
): ProviderSources {
  // RFC 6979 needs the private scalar, which a non-exportable key hides: remember it for
  // every key this provider made or imported.
  const scalars = new WeakMap<ICryptoKey, Promise<bigint>>();
  const remember: ProviderSources["privateKeyImported"] = (algorithm, key, source) => {
    const curve = curves.get(algorithm);
    if (curve !== undefined) scalars.set(key, scalarOf(curve, source));
  };
  return {
    randomBytes: (length) => values.randomBytes(length),
    nonce: (algorithm) => values.nonce(algorithm),
    encryptionKey: (algorithm, exportable) =>
      algorithm.importKey(
        { format: "raw", serializedKey: values.encryptionKey(algorithm) },
        exportable,
      ),
    authenticationKey: (algorithm, exportable) =>
      algorithm.importAuthenticationKey(
        { format: "raw", serializedKey: values.authenticationKey(algorithm) },
        exportable,
      ),
    async signingKeyPair(algorithm, exportable) {
      const pair = await values.signingKeyPair(algorithm);
      const source = { format: "pkcs8", serializedKey: pair.privateKey } as const;
      const privateKey = await algorithm.importPrivateKey(source, exportable);
      remember(algorithm, privateKey, source);
      return {
        privateKey,
        publicKey: await algorithm.importPublicKey({
          format: "raw",
          serializedKey: pair.publicKey,
        }),
      };
    },
    privateKeyImported: remember,
    async sign(algorithm, privateKey, data) {
      const curve = curves.get(algorithm);
      if (curve === undefined) return algorithm.sign(privateKey, data);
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
      return signRfc6979(curve, await scalar, data);
    },
    isSupported: async (algorithm) =>
      !unsupported.has(algorithm) && (await algorithm.isSupported()),
  };
}

/** Builds the provider of either deterministic mode; `startValues` gives each one its values. */
class DeterministicCryptographyProviderBuilder
  extends AlgorithmsBuilder<DeterministicCryptographyProviderBuilder>
  implements IArrangedCryptographyProviderBuilder, IDrivenCryptographyProviderBuilder
{
  readonly #startValues: () => DeterministicValues;
  readonly #unsupported: ReadonlySet<unknown>;

  constructor(
    startValues: () => DeterministicValues,
    configuration?: ProviderConfiguration,
    unsupported: ReadonlySet<unknown> = new Set(),
  ) {
    super(configuration);
    this.#startValues = startValues;
    this.#unsupported = unsupported;
  }

  protected withConfiguration(
    configuration: ProviderConfiguration,
  ): DeterministicCryptographyProviderBuilder {
    return new DeterministicCryptographyProviderBuilder(
      this.#startValues,
      configuration,
      this.#unsupported,
    );
  }

  withUnsupportedAlgorithms(
    algorithms: readonly (
      | IHashAlgorithm
      | IEncryptionAlgorithm
      | ISignatureVerificationAlgorithm
    )[],
  ): DeterministicCryptographyProviderBuilder {
    if (!Array.isArray(algorithms))
      throw new TypeError("withUnsupportedAlgorithms takes an array of algorithms");
    return new DeterministicCryptographyProviderBuilder(
      this.#startValues,
      this.configuration,
      new Set(algorithms),
    );
  }

  create(): ICryptographyProvider {
    assertWebCrypto();
    return new CryptographyProvider(
      this.configuration,
      deterministicSources(this.#startValues(), this.#unsupported),
    );
  }
}

class ArrangedCryptographyOptions implements IArrangedCryptographyOptions {
  readonly declarations: Declarations = {};

  /** Declares a Fixed value: a one-value Sequence that repeats it. */
  #declareFixed<K extends keyof Declarations>(role: K, value: ValueOf<K>): this {
    const declaration = declareSequence(roleNames[role], [value], { whenExhausted: "repeatLast" });
    this.declarations[role] = declaration as Declarations[K];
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
    this.declarations[role] = declaration as Declarations[K];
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
}

class DrivenCryptographyOptions implements ISourceDrivenCryptographyOptions {
  source?: IRandomByteGenerator;

  withSource(source: IRandomByteGenerator): this {
    if (typeof source?.generateBytes !== "function") {
      throw new TypeError("withSource() needs a source with a generateBytes({ length }) method");
    }
    this.source = source;
    return this;
  }
}

/** Runs a mode's callback on fresh options and checks it hands them back. */
function configured<T>(mode: string, configure: (options: T) => unknown, options: T): T {
  if (typeof configure !== "function") {
    throw new TypeError(`${mode} takes a callback, e.g. ${mode}((options) => options.with…())`);
  }
  if (configure(options) !== options) {
    throw new TypeError(`${mode}'s callback must return the object it was given`);
  }
  return options;
}

/**
 * Starts building a deterministic cryptography provider, for tests: pick a mode,
 * `asArranged((arrange) => …)` to declare the bytes, nonces and keys it returns, or
 * `asDrivenBy((drive) => drive.withSource(source))` to derive them from a byte source;
 * everything else runs the real algorithms. ECDSA signatures follow RFC 6979, so they are
 * reproducible too.
 */
export function createDeterministicCryptographyProvider(): IDeterministicCryptographyProviderBuilder {
  return {
    asArranged: (arrange = (options) => options) => {
      const options = configured<ArrangedCryptographyOptions>(
        "asArranged",
        arrange,
        new ArrangedCryptographyOptions(),
      );
      // Copied: the options may be kept, and changed later.
      const declarations = { ...options.declarations };
      return new DeterministicCryptographyProviderBuilder(() =>
        arrangedValues(readersOf(declarations)),
      );
    },
    asDrivenBy: (drive) => {
      const { source } = configured<DrivenCryptographyOptions>(
        "asDrivenBy",
        drive,
        new DrivenCryptographyOptions(),
      );
      if (source === undefined) {
        throw new TypeError("asDrivenBy() needs a source: call drive.withSource(source)");
      }
      return new DeterministicCryptographyProviderBuilder(() => drivenValues(source));
    },
  };
}
