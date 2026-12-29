import { builtInAlgorithmOf } from "./algorithms.ts";
import { assertBytes, assertLength, toBytes } from "./bytes.ts";
import { DecryptionError, UnsupportedAlgorithmError } from "./errors.ts";
import type {
  AuthenticationKey,
  BytesLike,
  ICryptographyProvider,
  ICryptoKey,
  IEncrypted,
  IEncryption,
  IEncryptionAlgorithm,
  IExportableOption,
  IHashAlgorithm,
  IHashing,
  IJsonWebKey,
  IMessageAuthentication,
  ISecureRandomness,
  ISignatureVerificationAlgorithm,
  ISigning,
  ISigningAlgorithm,
  SigningPrivateKeySource,
  SigningPublicKeyFormat,
  SigningPublicKeyImport,
  SigningPublicKeySource,
  SymmetricKeySource,
} from "./types.ts";

/** A signing key pair as an algorithm returns it, before typing. */
export interface RawKeyPair {
  privateKey: ICryptoKey;
  publicKey: ICryptoKey;
}

/**
 * Where a provider takes everything that is not deterministic by nature: random bytes, nonces, new
 * keys, and signatures whose algorithm draws randomness of its own. A native provider draws
 * them from the platform; a deterministic provider replays declared values.
 */
export interface ProviderSources {
  randomBytes(length: number): Uint8Array;
  nonce(algorithm: IEncryptionAlgorithm): Uint8Array;
  encryptionKey(algorithm: IEncryptionAlgorithm, exportable: boolean): Promise<ICryptoKey>;
  authenticationKey(algorithm: IHashAlgorithm, exportable: boolean): Promise<ICryptoKey>;
  signingKeyPair(algorithm: ISigningAlgorithm, exportable: boolean): Promise<RawKeyPair>;
  /** Called with every private key the provider imports, with what it was imported from. */
  privateKeyImported(
    algorithm: ISigningAlgorithm,
    key: ICryptoKey,
    source: SigningPrivateKeySource,
  ): void;
  sign(algorithm: ISigningAlgorithm, privateKey: ICryptoKey, data: Uint8Array): Promise<Uint8Array>;
  isSupported(
    algorithm: IHashAlgorithm | IEncryptionAlgorithm | ISignatureVerificationAlgorithm,
  ): Promise<boolean>;
}

/** The algorithms a provider is built with. */
export interface ProviderConfiguration {
  readonly hash: IHashAlgorithm;
  readonly encryption: IEncryptionAlgorithm;
  readonly signing: ISigningAlgorithm;
  readonly signingFallbacks: readonly ISigningAlgorithm[];
}

/** Resolves an algorithm once: the configured one if supported, else the first supported fallback. */
class Resolution<TAlgorithm extends IHashAlgorithm | IEncryptionAlgorithm | ISigningAlgorithm> {
  readonly #configured: TAlgorithm;
  readonly #fallbacks: readonly TAlgorithm[];
  readonly #sources: ProviderSources;
  #resolved: TAlgorithm | undefined;
  #pending: Promise<TAlgorithm> | undefined;

  constructor(configured: TAlgorithm, fallbacks: readonly TAlgorithm[], sources: ProviderSources) {
    this.#configured = configured;
    this.#fallbacks = fallbacks;
    this.#sources = sources;
  }

  /** The algorithm in use; before resolution, only known when there is no fallback to choose. */
  get current(): TAlgorithm {
    if (this.#resolved !== undefined) return this.#resolved;
    if (this.#fallbacks.length === 0) return this.#configured;
    throw new Error(
      `The ${this.#configured.name} algorithm has fallbacks and is not resolved yet: call assertUsable() first`,
    );
  }

  /** The configured algorithm or fallback called `name`, whether or not it is the one in use. */
  named(name: string): TAlgorithm | undefined {
    return [this.#configured, ...this.#fallbacks].find((algorithm) => algorithm.name === name);
  }

  resolve(): Promise<TAlgorithm> {
    return (this.#pending ??= this.#find().then((algorithm) => (this.#resolved = algorithm)));
  }

  async #find(): Promise<TAlgorithm> {
    for (const algorithm of [this.#configured, ...this.#fallbacks]) {
      if (await this.#sources.isSupported(algorithm)) return algorithm;
    }
    // A later call may retry, e.g. after a test changes the runtime.
    this.#pending = undefined;
    throw new UnsupportedAlgorithmError(this.#configured, this.#fallbacks);
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

/**
 * Checks `key` is a key of the expected type allowed for `usage`, so a key of the wrong kind
 * fails with a clear `TypeError` rather than a runtime-specific WebCrypto error.
 */
function assertKey<TKey extends ICryptoKey>(
  key: unknown,
  what: string,
  type: string,
  usage: string,
): TKey {
  const candidate = key as ICryptoKey;
  if (
    !isObject(key) ||
    candidate.type !== type ||
    !Array.isArray(candidate.usages) ||
    !candidate.usages.includes(usage)
  ) {
    throw new TypeError(`${what} must be a ${type} key allowed to ${usage}`);
  }
  return key as TKey;
}

function assertExportable(key: ICryptoKey, what: string): void {
  if (!key.extractable) {
    throw new TypeError(
      `${what} is not exportable: generate or import it with { exportable: true }`,
    );
  }
}

function assertOptions(options: unknown, method: string): Record<string, unknown> {
  if (!isObject(options)) throw new TypeError(`${method} takes an options object`);
  return options;
}

function exportableOf(options: IExportableOption | undefined): boolean {
  const exportable = options?.exportable ?? false;
  if (typeof exportable !== "boolean") throw new TypeError("exportable must be a boolean");
  return exportable;
}

function assertFormat<TFormat extends string>(
  format: unknown,
  allowed: readonly TFormat[],
): TFormat {
  if (!allowed.includes(format as TFormat)) {
    throw new TypeError(`format must be ${allowed.map((name) => `"${name}"`).join(" or ")}`);
  }
  return format as TFormat;
}

function assertSource(
  options: Record<string, unknown>,
  formats: readonly string[],
): { format: string; serializedKey: unknown } {
  const format = assertFormat(options.format, formats);
  if (format === "jwk") {
    if (!isObject(options.serializedKey)) throw new TypeError("serializedKey must be a JWK object");
  } else {
    assertBytes(options.serializedKey, "serializedKey");
  }
  return { format, serializedKey: options.serializedKey };
}

/** The checked source and `exportable` option of a symmetric `importKey` call. */
function symmetricImport(options: unknown): [SymmetricKeySource, boolean] {
  const checked = assertOptions(options, "importKey");
  const source = assertSource(checked, ["raw", "jwk"]) as SymmetricKeySource;
  return [source, exportableOf(checked as IExportableOption)];
}

/** Runs a WebCrypto operation, turning its failure into a `TypeError` naming the operation. */
async function operating<T>(what: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (cause) {
    throw new TypeError(`Could not ${what}: ${(cause as Error).message}`, { cause });
  }
}

const optionalBytes = (value: BytesLike | undefined, what: string) =>
  value === undefined ? undefined : toBytes(value, what);

/** The provider behind both the native and the deterministic builders. */
export class CryptographyProvider implements ICryptographyProvider {
  readonly secureRandomness: ISecureRandomness;
  readonly hashing: IHashing;
  readonly messageAuthentication: IMessageAuthentication;
  readonly encryption: IEncryption;
  readonly signing: ISigning;
  readonly #resolutions: { resolve(): Promise<unknown> }[];

  constructor(configuration: ProviderConfiguration, sources: ProviderSources) {
    const hash = new Resolution(configuration.hash, [], sources);
    const encryption = new Resolution(configuration.encryption, [], sources);
    const signing = new Resolution(configuration.signing, configuration.signingFallbacks, sources);
    this.#resolutions = [hash, encryption, signing];

    this.secureRandomness = {
      generateBytes: (options) =>
        sources.randomBytes(assertLength(assertOptions(options, "generateBytes").length)),
    };
    this.hashing = hashingGroup(hash);
    this.messageAuthentication = messageAuthenticationGroup(hash, sources);
    this.encryption = encryptionGroup(encryption, sources);
    this.signing = signingGroup(signing, sources);
  }

  async assertUsable(): Promise<void> {
    await Promise.all(this.#resolutions.map((resolution) => resolution.resolve()));
  }
}

function hashingGroup(hash: Resolution<IHashAlgorithm>): IHashing {
  return {
    get algorithm() {
      return hash.current;
    },
    async hash(options) {
      const data = toBytes(assertOptions(options, "hash").data as BytesLike, "data");
      return (await hash.resolve()).hash(data);
    },
  };
}

function messageAuthenticationGroup(
  hash: Resolution<IHashAlgorithm>,
  sources: ProviderSources,
): IMessageAuthentication {
  const key = (value: unknown, usage: string) =>
    assertKey<AuthenticationKey>(value, "key", "secret", usage);
  return {
    get algorithm() {
      return hash.current;
    },
    async generateKey(options?: IExportableOption) {
      const exportable = exportableOf(options);
      return (await sources.authenticationKey(await hash.resolve(), exportable)) as never;
    },
    async importKey(options: SymmetricKeySource & IExportableOption) {
      const [source, exportable] = symmetricImport(options);
      return (await (await hash.resolve()).importAuthenticationKey(source, exportable)) as never;
    },
    async exportKey(options: { key: AuthenticationKey; format: "raw" | "jwk" }) {
      const { key: value, format } = assertOptions(options, "exportKey");
      const checked = key(value, "sign");
      assertExportable(checked, "key");
      return (await (
        await hash.resolve()
      ).exportAuthenticationKey(checked, assertFormat(format, ["raw", "jwk"] as const))) as never;
    },
    async create(options) {
      const { key: value, data } = assertOptions(options, "create");
      const checked = key(value, "sign");
      const bytes = toBytes(data as BytesLike, "data");
      const algorithm = await hash.resolve();
      return operating("create the authentication code", () =>
        algorithm.createAuthenticationCode(checked, bytes),
      );
    },
    async verify(options) {
      const { key: value, data, code } = assertOptions(options, "verify");
      const checked = key(value, "verify");
      const bytes = toBytes(data as BytesLike, "data");
      const algorithm = await hash.resolve();
      return algorithm
        .verifyAuthenticationCode(checked, bytes, assertBytes(code, "code"))
        .catch(() => false);
    },
  };
}

function encryptionGroup(
  encryption: Resolution<IEncryptionAlgorithm>,
  sources: ProviderSources,
): IEncryption {
  const key = (value: unknown, usage: string) =>
    assertKey<ICryptoKey>(value, "key", "secret", usage);
  return {
    get algorithm() {
      return encryption.current;
    },
    async generateKey(options?: IExportableOption) {
      const exportable = exportableOf(options);
      return (await sources.encryptionKey(await encryption.resolve(), exportable)) as never;
    },
    async importKey(options: SymmetricKeySource & IExportableOption) {
      const [source, exportable] = symmetricImport(options);
      return (await (await encryption.resolve()).importKey(source, exportable)) as never;
    },
    async exportKey(options: { key: ICryptoKey; format: "raw" | "jwk" }) {
      const { key: value, format } = assertOptions(options, "exportKey");
      const checked = key(value, "encrypt");
      assertExportable(checked, "key");
      return (await (
        await encryption.resolve()
      ).exportKey(checked, assertFormat(format, ["raw", "jwk"] as const))) as never;
    },
    async encrypt(options): Promise<IEncrypted> {
      const { key: value, data, additionalData } = assertOptions(options, "encrypt");
      const checked = key(value, "encrypt");
      const plain = toBytes(data as BytesLike, "data");
      const associated = optionalBytes(additionalData as BytesLike | undefined, "additionalData");
      const algorithm = await encryption.resolve();
      const nonce = sources.nonce(algorithm);
      const encrypted = await operating("encrypt", () =>
        algorithm.encrypt({ key: checked, nonce, data: plain, additionalData: associated }),
      );
      return { nonce, data: encrypted };
    },
    async decrypt(options) {
      const { key: value, encrypted, additionalData } = assertOptions(options, "decrypt");
      const checked = key(value, "decrypt");
      if (!isObject(encrypted)) throw new TypeError("encrypted must be what encrypt returned");
      const nonce = assertBytes(encrypted.nonce, "encrypted.nonce");
      const data = assertBytes(encrypted.data, "encrypted.data");
      const associated = optionalBytes(additionalData as BytesLike | undefined, "additionalData");
      const algorithm = await encryption.resolve();
      if (nonce.length !== algorithm.nonceBytes) {
        throw new RangeError(
          `encrypted.nonce must be ${algorithm.nonceBytes} bytes, got ${nonce.length}`,
        );
      }
      try {
        return await algorithm.decrypt({ key: checked, nonce, data, additionalData: associated });
      } catch (cause) {
        throw new DecryptionError(cause);
      }
    },
  };
}

/** Every format a public key can be imported from or exported to. */
const publicKeyFormats = [
  "raw",
  "spki",
  "jwk",
  "cose",
] as const satisfies readonly SigningPublicKeyFormat[];

/** The algorithm each signing key was generated or imported with, by any provider. */
const keyAlgorithms = new WeakMap<ICryptoKey, ISignatureVerificationAlgorithm>();

function remember<TKey extends ICryptoKey>(
  key: TKey,
  algorithm: ISignatureVerificationAlgorithm,
): TKey {
  keyAlgorithms.set(key, algorithm);
  return key;
}

/** Whether `value` has the methods an algorithm needs for the call it is passed to. */
const hasMethod = (value: unknown, method: string): boolean =>
  isObject(value) && typeof value[method] === "function";

function assertCanSign(algorithm: ISignatureVerificationAlgorithm): ISigningAlgorithm {
  if (!hasMethod(algorithm, "sign")) {
    throw new TypeError(`${algorithm.name} can only verify signatures here, not sign`);
  }
  return algorithm as ISigningAlgorithm;
}

function signingGroup(signing: Resolution<ISigningAlgorithm>, sources: ProviderSources): ISigning {
  const supported = async <T extends ISignatureVerificationAlgorithm>(algorithm: T): Promise<T> => {
    if (await sources.isSupported(algorithm)) return algorithm;
    throw new UnsupportedAlgorithmError(algorithm);
  };
  /** The algorithm an import asks for: the provider's own by default. */
  const requested = async (algorithm: unknown): Promise<ISignatureVerificationAlgorithm> => {
    if (algorithm === undefined) return signing.resolve();
    if (!hasMethod(algorithm, "importPublicKey")) {
      throw new TypeError("algorithm must be a signing algorithm, e.g. ecdsaP256SigningAlgorithm");
    }
    return supported(algorithm as ISignatureVerificationAlgorithm);
  };
  /**
   * The algorithm of `key`: the one it was made with, else (e.g. for a key read back from
   * IndexedDB) the one its WebCrypto description names, else the provider's own.
   */
  const algorithmOf = async (key: ICryptoKey): Promise<ISignatureVerificationAlgorithm> => {
    const known = keyAlgorithms.get(key);
    if (known !== undefined) return supported(known);
    const builtIn = builtInAlgorithmOf(key);
    if (builtIn === undefined) return signing.resolve();
    return supported(signing.named(builtIn.name) ?? builtIn);
  };
  const privateKey = (value: unknown) =>
    assertKey<ICryptoKey>(value, "privateKey", "private", "sign");
  const publicKey = (value: unknown) =>
    assertKey<ICryptoKey>(value, "publicKey", "public", "verify");
  return {
    get algorithm() {
      return signing.current;
    },
    async generateKeyPair(options?: IExportableOption) {
      const exportable = exportableOf(options);
      const algorithm = await signing.resolve();
      const pair = await sources.signingKeyPair(algorithm, exportable);
      return {
        privateKey: remember(pair.privateKey, algorithm),
        publicKey: remember(pair.publicKey, algorithm),
      } as never;
    },
    async importPublicKey(options: { algorithm?: unknown } & SigningPublicKeyImport) {
      const {
        algorithm: wanted,
        format = "spki",
        serializedKey,
      } = assertOptions(options, "importPublicKey");
      const source = assertSource(
        { format, serializedKey },
        publicKeyFormats,
      ) as SigningPublicKeySource;
      const algorithm = await requested(wanted);
      return remember(await algorithm.importPublicKey(source), algorithm) as never;
    },
    async importPrivateKey(
      options: { algorithm?: unknown } & SigningPrivateKeySource & IExportableOption,
    ) {
      const checked = assertOptions(options, "importPrivateKey");
      const source = assertSource(checked, ["pkcs8", "jwk"]) as SigningPrivateKeySource;
      const exportable = exportableOf(options);
      const algorithm = assertCanSign(await requested(checked.algorithm));
      const key = await algorithm.importPrivateKey(source, exportable);
      sources.privateKeyImported(algorithm, key, source);
      return remember(key, algorithm) as never;
    },
    async exportPublicKey(options: { key: ICryptoKey; format?: SigningPublicKeyFormat }) {
      const { key: value, format = "spki" } = assertOptions(options, "exportPublicKey");
      const checked = publicKey(value);
      const algorithm = await algorithmOf(checked);
      return (await algorithm.exportPublicKey(
        checked,
        assertFormat(format, publicKeyFormats),
      )) as never;
    },
    async exportPrivateKey(options: { key: ICryptoKey; format: "pkcs8" | "jwk" }) {
      const { key: value, format } = assertOptions(options, "exportPrivateKey");
      const checked = privateKey(value);
      assertExportable(checked, "key");
      const algorithm = assertCanSign(await algorithmOf(checked));
      return (await algorithm.exportPrivateKey(
        checked,
        assertFormat(format, ["pkcs8", "jwk"] as const),
      )) as IJsonWebKey as never;
    },
    async sign(options) {
      const { privateKey: value, data } = assertOptions(options, "sign");
      const checked = privateKey(value);
      const bytes = toBytes(data as BytesLike, "data");
      const algorithm = assertCanSign(await algorithmOf(checked));
      return operating("sign", () => sources.sign(algorithm, checked, bytes));
    },
    async verify(options) {
      const { publicKey: value, data, signature } = assertOptions(options, "verify");
      const checked = publicKey(value);
      const bytes = toBytes(data as BytesLike, "data");
      const algorithm = await algorithmOf(checked);
      return algorithm
        .verify(checked, bytes, assertBytes(signature, "signature"))
        .catch(() => false);
    },
  };
}
