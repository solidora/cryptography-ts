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

/** What a Sequence does once its values are used up: `"throw"` a `RangeError` (the default),
 * `"cycle"` back to its first value, or `"repeatLast"` value forever. */
export type SequenceEnd = "throw" | "cycle" | "repeatLast";

/** Options of a `with<Role>Sequence()` declaration. */
export interface ISequenceOptions {
  /** What happens once every value was used; `"throw"` by default, so nothing is reused by accident. */
  readonly whenExhausted?: SequenceEnd;
}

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

const sequenceEnds: readonly unknown[] = ["throw", "cycle", "repeatLast"] satisfies SequenceEnd[];

function assertSequenceEnd(options: unknown, what: string): SequenceEnd {
  if (options === undefined) return "throw";
  if (typeof options !== "object" || options === null) {
    throw new TypeError(`${what} sequence options must be an object`);
  }
  const { whenExhausted = "throw" } = options as ISequenceOptions;
  if (!sequenceEnds.includes(whenExhausted)) {
    throw new TypeError(
      `The ${what} sequence option whenExhausted must be "throw", "cycle" or "repeatLast", not ${String(whenExhausted)}`,
    );
  }
  return whenExhausted;
}

/** A declared Sequence; Fixed is a one-value Sequence that repeats its last value. */
class Declared<T> {
  readonly #name: string;
  readonly #values: readonly T[];
  readonly #end: SequenceEnd;
  #index = 0;

  constructor(name: string, values: readonly T[], end: SequenceEnd) {
    if (values.length === 0 && end !== "throw") {
      throw new RangeError(`An empty ${name} sequence can't use whenExhausted "${end}"`);
    }
    this.#name = name;
    this.#values = values;
    this.#end = end;
  }

  take(): T {
    const count = this.#values.length;
    if (this.#index >= count && this.#end === "throw") {
      throw new RangeError(
        `The ${this.#name} sequence has no value left after ${count} calls; ` +
          'pass { whenExhausted: "cycle" } or { whenExhausted: "repeatLast" } to keep going',
      );
    }
    const index = this.#index++;
    if (index < count) return this.#values[index];
    return this.#end === "cycle" ? this.#values[index % count] : this.#values[count - 1];
  }
}

/** A role's declared value type. */
type ValueOf<K extends keyof Declarations> =
  NonNullable<Declarations[K]> extends Declared<infer T> ? T : never;

/** What the deterministic builder declared, by role. */
interface Declarations {
  randomBytes?: Declared<Uint8Array>;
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
    randomBytes(length) {
      const bytes = declared(
        declarations.randomBytes,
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

class ArrangedCryptographyProviderBuilder
  extends AlgorithmsBuilder
  implements IArrangedCryptographyProviderBuilder
{
  #declarations: Declarations = {};
  #unsupported = new Set<unknown>();

  #declare<K extends keyof Declarations>(
    role: K,
    name: string,
    values: ValueOf<K>[],
    end: SequenceEnd,
  ): this {
    this.#declarations[role] = new Declared(name, values, end) as Declarations[K];
    return this;
  }

  #declareSequence<K extends keyof Declarations>(
    role: K,
    name: string,
    sequence: unknown,
    options: unknown,
    check: (
      value: unknown,
      what: string,
    ) => NonNullable<Declarations[K]> extends Declared<infer T> ? T : never,
  ): this {
    const values = assertSequence(sequence, name, check);
    return this.#declare(role, name, values, assertSequenceEnd(options, name));
  }

  withFixedRandomBytes(bytes: Uint8Array): this {
    return this.#declare("randomBytes", "random bytes", [assertCopy(bytes, "bytes")], "repeatLast");
  }

  withRandomBytesSequence(byteArrays: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("randomBytes", "random bytes", byteArrays, options, assertCopy);
  }

  withFixedNonce(nonce: Uint8Array): this {
    return this.#declare("nonce", "nonce", [assertCopy(nonce, "nonce")], "repeatLast");
  }

  withNonceSequence(nonces: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("nonce", "nonce", nonces, options, assertCopy);
  }

  withFixedEncryptionKey(key: Uint8Array): this {
    return this.#declare(
      "encryptionKey",
      "encryption key",
      [assertCopy(key, "encryption key")],
      "repeatLast",
    );
  }

  withEncryptionKeySequence(keys: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence("encryptionKey", "encryption key", keys, options, assertCopy);
  }

  withFixedAuthenticationKey(key: Uint8Array): this {
    return this.#declare(
      "authenticationKey",
      "authentication key",
      [assertCopy(key, "authentication key")],
      "repeatLast",
    );
  }

  withAuthenticationKeySequence(keys: readonly Uint8Array[], options?: ISequenceOptions): this {
    return this.#declareSequence(
      "authenticationKey",
      "authentication key",
      keys,
      options,
      assertCopy,
    );
  }

  withFixedSigningKeyPair(keyPair: ITestSigningKeyPair): this {
    return this.#declare(
      "signingKeyPair",
      "signing key pair",
      [assertKeyPair(keyPair, "signing key pair")],
      "repeatLast",
    );
  }

  withSigningKeyPairSequence(
    keyPairs: readonly ITestSigningKeyPair[],
    options?: ISequenceOptions,
  ): this {
    return this.#declareSequence(
      "signingKeyPair",
      "signing key pair",
      keyPairs,
      options,
      assertKeyPair,
    );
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
      deterministicSources({ ...this.#declarations }, new Set(this.#unsupported)),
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
