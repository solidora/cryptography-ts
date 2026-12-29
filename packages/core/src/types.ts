import type { ISecureRandomByteGenerator as ICoreSecureRandomByteGenerator } from "@solidora/core";

/**
 * Bytes, or a string encoded as UTF-8 with no Unicode normalization: "é" as one code point and
 * as "e" followed by a combining accent give different bytes, as in every language.
 * A string holding a lone surrogate is refused with a `TypeError` rather than silently encoded
 * as U+FFFD, since languages whose strings are always UTF-8 cannot hold it.
 */
export type BytesLike = Uint8Array | string;

/** What `encrypt` returns. The nonce is not secret: it travels with the encrypted data. */
export interface IEncrypted {
  /** The nonce ("number used once") drawn for this encryption. */
  nonce: Uint8Array;
  /** The encrypted bytes, followed by the algorithm's authentication tag. */
  data: Uint8Array;
}

/**
 * The parts of a WebCrypto `CryptoKey` this library relies on. Every key it hands out is a real
 * `CryptoKey`; this shape keeps the published types free of the DOM library.
 */
export interface ICryptoKey {
  /** `"secret"`, `"private"` or `"public"`. */
  readonly type: string;
  /** Whether WebCrypto lets the key material be exported. */
  readonly extractable: boolean;
  /** The WebCrypto algorithm the key belongs to. */
  readonly algorithm: { readonly name: string };
  /** The operations the key may be used for. */
  readonly usages: readonly string[];
}

declare const keyKind: unique symbol;
/** Tells, in types only, which signing algorithm a key belongs to. */
declare const keyAlgorithm: unique symbol;

/** A key for `encryption`. */
export type EncryptionKey = ICryptoKey & { readonly [keyKind]: "encryption" };
/** A key for `messageAuthentication`. */
export type AuthenticationKey = ICryptoKey & { readonly [keyKind]: "authentication" };
/** The private half of a signing key pair: signs. */
export type SigningPrivateKey<TAlgorithmName extends string = string> = ICryptoKey & {
  readonly [keyKind]: "signing-private";
  readonly [keyAlgorithm]: TAlgorithmName;
};
/** The public half of a signing key pair: verifies. Public keys are always exportable. */
export type SigningPublicKey<TAlgorithmName extends string = string> = ICryptoKey & {
  readonly [keyKind]: "signing-public";
  readonly [keyAlgorithm]: TAlgorithmName;
};

/** A signing key pair. */
export interface ISigningKeyPair<TPrivateKey extends SigningPrivateKey = SigningPrivateKey> {
  /** Signs. */
  privateKey: TPrivateKey;
  /** Verifies. */
  publicKey: SigningPublicKey;
}

declare const exportableMark: unique symbol;

/**
 * A key whose material can be read back with `export…`. Keys are not exportable unless asked
 * for with `{ exportable: true }` when generated or imported, and exporting any other key is a
 * compile error. WebCrypto calls this flag "extractable".
 */
export type Exportable<TKey extends ICryptoKey> = TKey & { readonly [exportableMark]: true };

/** A JSON Web Key, as WebCrypto imports and exports it. */
export interface IJsonWebKey {
  /** Key type: `"oct"`, `"EC"`, `"OKP"` or `"RSA"`. */
  kty?: string;
  /** Curve of an `EC` or `OKP` key. */
  crv?: string;
  /** Algorithm name; imports accept a missing one, exports always write it. */
  alg?: string;
  /** Any other JWK member. */
  [member: string]: unknown;
}

/** Where an imported symmetric key comes from: `serializedKey` is WebCrypto's `keyData`. */
export type SymmetricKeySource =
  | { format: "raw"; serializedKey: Uint8Array }
  | { format: "jwk"; serializedKey: IJsonWebKey };

/** Where an imported signing private key comes from: `serializedKey` is WebCrypto's `keyData`. */
export type SigningPrivateKeySource =
  | { format: "pkcs8"; serializedKey: Uint8Array }
  | { format: "jwk"; serializedKey: IJsonWebKey };

/** Where an imported signing public key comes from. */
export type SigningPublicKeySource =
  | { format: "raw" | "spki" | "cose"; serializedKey: Uint8Array }
  | { format: "jwk"; serializedKey: IJsonWebKey };

/**
 * The formats a public key of an algorithm can be written in. RSA keys have no raw format, so
 * `"RS256"` excludes `"raw"`.
 */
export type SigningPublicKeyFormat<TAlgorithmName extends string = string> =
  TAlgorithmName extends "RS256" ? "spki" | "jwk" | "cose" : "raw" | "spki" | "jwk" | "cose";

/**
 * A public key to import: `format` is `"spki"` by default, and `serializedKey` is WebCrypto's
 * `keyData`.
 */
export type SigningPublicKeyImport<TAlgorithmName extends string = string> =
  | { format?: Exclude<SigningPublicKeyFormat<TAlgorithmName>, "jwk">; serializedKey: Uint8Array }
  | { format: "jwk"; serializedKey: IJsonWebKey };

/** Whether a generated or imported key may be exported, `false` by default. */
export interface IExportableOption {
  /** `true` to allow `export…` on the key. */
  exportable?: boolean;
}

// Algorithms ---------------------------------------------------------------------------------

/**
 * A hash algorithm, also used for message authentication (HMAC). Self-contained: it calls
 * WebCrypto itself, so a provider can take any implementation of it.
 */
export interface IHashAlgorithm {
  /** The algorithm name, e.g. `"SHA-256"`. */
  readonly name: string;
  /** Bits of the authentication keys `generateAuthenticationKey` makes (the hash block size). */
  readonly authenticationKeyBits: number;
  /** Tells whether this runtime can use the algorithm. */
  isSupported(): Promise<boolean>;
  /** Hashes `data`. */
  hash(data: Uint8Array): Promise<Uint8Array>;
  /** Generates an HMAC key. */
  generateAuthenticationKey(exportable: boolean): Promise<ICryptoKey>;
  /** Imports an HMAC key. */
  importAuthenticationKey(source: SymmetricKeySource, exportable: boolean): Promise<ICryptoKey>;
  /** Exports an HMAC key. */
  exportAuthenticationKey(
    key: ICryptoKey,
    format: "raw" | "jwk",
  ): Promise<Uint8Array | IJsonWebKey>;
  /** Computes the HMAC of `data`. */
  createAuthenticationCode(key: ICryptoKey, data: Uint8Array): Promise<Uint8Array>;
  /** Checks an HMAC in constant time. */
  verifyAuthenticationCode(key: ICryptoKey, data: Uint8Array, code: Uint8Array): Promise<boolean>;
}

/** Inputs of one authenticated encryption or decryption. */
export interface ICipherInput {
  /** The key. */
  key: ICryptoKey;
  /** The nonce, `nonceBytes` long. */
  nonce: Uint8Array;
  /** Plain data to encrypt, or encrypted data to decrypt. */
  data: Uint8Array;
  /** The context: authenticated, not encrypted (the AEAD "additional data"). */
  context?: Uint8Array;
}

/** An authenticated encryption algorithm, self-contained like `IHashAlgorithm`. */
export interface IEncryptionAlgorithm {
  /** The algorithm name, e.g. `"AES-256-GCM"`. */
  readonly name: string;
  /** Length of a nonce in bytes. */
  readonly nonceBytes: number;
  /** Length of a raw key in bytes. */
  readonly keyBytes: number;
  /** Tells whether this runtime can use the algorithm. */
  isSupported(): Promise<boolean>;
  /** Generates a key. */
  generateKey(exportable: boolean): Promise<ICryptoKey>;
  /** Imports a key. */
  importKey(source: SymmetricKeySource, exportable: boolean): Promise<ICryptoKey>;
  /** Exports a key. */
  exportKey(key: ICryptoKey, format: "raw" | "jwk"): Promise<Uint8Array | IJsonWebKey>;
  /** Encrypts; the result ends with the authentication tag. */
  encrypt(input: ICipherInput): Promise<Uint8Array>;
  /** Decrypts; rejects when the data, key, nonce or context don't match. */
  decrypt(input: ICipherInput): Promise<Uint8Array>;
}

/**
 * An algorithm that can only verify signatures, self-contained like `IHashAlgorithm`: choose it
 * when importing a public key. A provider signs with an `ISigningAlgorithm`.
 */
export interface ISignatureVerificationAlgorithm<TName extends string = string> {
  /** The algorithm name, e.g. `"Ed25519"`. */
  readonly name: TName;
  /** Tells whether this runtime can use the algorithm. */
  isSupported(): Promise<boolean>;
  /** Imports a public key. */
  importPublicKey(source: SigningPublicKeySource): Promise<ICryptoKey>;
  /** Exports a public key. */
  exportPublicKey(
    key: ICryptoKey,
    format: SigningPublicKeyFormat,
  ): Promise<Uint8Array | IJsonWebKey>;
  /** Verifies a signature of `data`. */
  verify(publicKey: ICryptoKey, data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

/** A signing algorithm: it verifies, and also signs and makes keys. */
export interface ISigningAlgorithm<
  TName extends string = string,
> extends ISignatureVerificationAlgorithm<TName> {
  /** Generates a key pair; `exportable` applies to the private key. */
  generateKeyPair(exportable: boolean): Promise<{ privateKey: ICryptoKey; publicKey: ICryptoKey }>;
  /** Imports a private key. */
  importPrivateKey(source: SigningPrivateKeySource, exportable: boolean): Promise<ICryptoKey>;
  /** Exports a private key. */
  exportPrivateKey(key: ICryptoKey, format: "pkcs8" | "jwk"): Promise<Uint8Array | IJsonWebKey>;
  /** Signs `data`. */
  sign(privateKey: ICryptoKey, data: Uint8Array): Promise<Uint8Array>;
}

// Roles: secure randomness ---------------------------------------------------------------------

/** Draws secure random bytes, from the platform's CSPRNG only (never `Math.random`). */
export interface ISecureRandomByteGenerator extends ICoreSecureRandomByteGenerator {
  /**
   * Draws `length` bytes, any length: drawn in 64 KiB chunks, WebCrypto's limit per call.
   * @throws {RangeError} If `length` is not a safe integer of at least 0.
   */
  generateBytes(options: { length: number }): Uint8Array;
}

/** The secure randomness group of a provider. */
export interface ISecureRandomness extends ISecureRandomByteGenerator {}

// Roles: hashing ------------------------------------------------------------------------------

/** Hashes data with the provider's hash algorithm (SHA-256 by default). */
export interface IHasher {
  /**
   * Hashes `data`.
   * @throws {TypeError} If `data` is neither a `Uint8Array` nor a well-formed string.
   */
  hash(options: { data: BytesLike }): Promise<Uint8Array>;
}

/** The hashing group of a provider. */
export interface IHashing extends IHasher {
  /** The hash algorithm in use. */
  readonly algorithm: IHashAlgorithm;
}

// Roles: message authentication ---------------------------------------------------------------

/** Makes authentication keys. */
export interface IAuthenticationKeyGenerator {
  /** Generates an exportable authentication key. */
  generateKey(options: { exportable: true }): Promise<Exportable<AuthenticationKey>>;
  /** Generates an authentication key, not exportable unless asked for. */
  generateKey(options?: IExportableOption): Promise<AuthenticationKey>;
}

/** Loads stored authentication keys. */
export interface IAuthenticationKeyImporter {
  /** Imports an authentication key as exportable. */
  importKey(
    options: SymmetricKeySource & { exportable: true },
  ): Promise<Exportable<AuthenticationKey>>;
  /**
   * Imports an authentication key, not exportable unless asked for.
   * @throws {TypeError} If the serialized key is malformed or a JWK names another algorithm.
   */
  importKey(options: SymmetricKeySource & IExportableOption): Promise<AuthenticationKey>;
}

/** Reads back exportable authentication keys. */
export interface IAuthenticationKeyExporter {
  /** Exports the raw key bytes. */
  exportKey(options: { key: Exportable<AuthenticationKey>; format: "raw" }): Promise<Uint8Array>;
  /** Exports the key as a JWK. */
  exportKey(options: { key: Exportable<AuthenticationKey>; format: "jwk" }): Promise<IJsonWebKey>;
}

/** Creates message authentication codes. */
export interface IAuthenticationCodeCreator {
  /** Creates the authentication code of `data`. */
  create(options: { key: AuthenticationKey; data: BytesLike }): Promise<Uint8Array>;
}

/** Checks message authentication codes. */
export interface IAuthenticationCodeVerifier {
  /** Tells whether `code` authenticates `data`, comparing in constant time. */
  verify(options: { key: AuthenticationKey; data: BytesLike; code: Uint8Array }): Promise<boolean>;
}

/** The message authentication group of a provider (HMAC over the hash algorithm). */
export interface IMessageAuthentication
  extends
    IAuthenticationKeyGenerator,
    IAuthenticationKeyImporter,
    IAuthenticationKeyExporter,
    IAuthenticationCodeCreator,
    IAuthenticationCodeVerifier {
  /** The hash algorithm behind HMAC. */
  readonly algorithm: IHashAlgorithm;
}

// Roles: encryption ---------------------------------------------------------------------------

/** Makes encryption keys. */
export interface IEncryptionKeyGenerator {
  /** Generates an exportable encryption key. */
  generateKey(options: { exportable: true }): Promise<Exportable<EncryptionKey>>;
  /** Generates an encryption key, not exportable unless asked for. */
  generateKey(options?: IExportableOption): Promise<EncryptionKey>;
}

/** Loads stored encryption keys. */
export interface IEncryptionKeyImporter {
  /** Imports an encryption key as exportable. */
  importKey(options: SymmetricKeySource & { exportable: true }): Promise<Exportable<EncryptionKey>>;
  /**
   * Imports an encryption key, not exportable unless asked for.
   * @throws {TypeError} If the serialized key is malformed or a JWK names another algorithm.
   */
  importKey(options: SymmetricKeySource & IExportableOption): Promise<EncryptionKey>;
}

/** Reads back exportable encryption keys. */
export interface IEncryptionKeyExporter {
  /** Exports the raw key bytes. */
  exportKey(options: { key: Exportable<EncryptionKey>; format: "raw" }): Promise<Uint8Array>;
  /** Exports the key as a JWK. */
  exportKey(options: { key: Exportable<EncryptionKey>; format: "jwk" }): Promise<IJsonWebKey>;
}

/** Encrypts. */
export interface IEncrypter {
  /**
   * Encrypts `plainData` under a fresh nonce: a nonce must never repeat with the same key.
   * `context` ties the result to where it belongs (a user id, a record id): it is authenticated
   * but NOT encrypted, it is not part of the result, and decrypting needs the same value.
   * WebCrypto calls it `additionalData`, the AEAD "associated data".
   */
  encrypt(options: {
    key: EncryptionKey;
    plainData: BytesLike;
    context?: BytesLike;
  }): Promise<IEncrypted>;
}

/** Decrypts. */
export interface IDecrypter {
  /**
   * Decrypts what `encrypt` returned, given the same `context`.
   * @throws {DecryptionError} If the data, nonce, key or context don't match
   * (tampering or a wrong key).
   */
  decrypt(options: {
    key: EncryptionKey;
    encrypted: IEncrypted;
    context?: BytesLike;
  }): Promise<Uint8Array>;
}

/** The encryption group of a provider (AES-256-GCM by default). */
export interface IEncryption
  extends
    IEncryptionKeyGenerator,
    IEncryptionKeyImporter,
    IEncryptionKeyExporter,
    IEncrypter,
    IDecrypter {
  /** The encryption algorithm in use. */
  readonly algorithm: IEncryptionAlgorithm;
}

// Roles: signing ------------------------------------------------------------------------------

/** Makes signing key pairs. */
export interface ISigningKeyPairGenerator {
  /** Generates a key pair whose private key is exportable. */
  generateKeyPair(options: {
    exportable: true;
  }): Promise<ISigningKeyPair<Exportable<SigningPrivateKey>>>;
  /** Generates a key pair; the private key is not exportable unless asked for. */
  generateKeyPair(options?: IExportableOption): Promise<ISigningKeyPair>;
}

/** Loads stored public keys: all a verifying service needs. */
export interface ISigningPublicKeyImporter {
  /**
   * Imports a public key of the given algorithm, whatever the provider's own: the key remembers
   * it. Choose the algorithm from what you stored with the key, never from the signed message.
   * @throws {TypeError} If the serialized key is malformed or names another algorithm.
   * @throws {UnsupportedAlgorithmError} If the runtime lacks the algorithm.
   */
  importPublicKey<TAlgorithmName extends string>(
    options: {
      algorithm: ISignatureVerificationAlgorithm<TAlgorithmName>;
    } & SigningPublicKeyImport<TAlgorithmName>,
  ): Promise<SigningPublicKey<TAlgorithmName>>;
  /**
   * Imports a public key of the provider's signing algorithm.
   * @throws {TypeError} If the serialized key is malformed or names another algorithm.
   */
  importPublicKey(
    options: { algorithm?: undefined } & SigningPublicKeyImport,
  ): Promise<SigningPublicKey>;
}

/** Loads stored private keys. */
export interface ISigningPrivateKeyImporter {
  /** Imports a private key of the given algorithm as exportable. */
  importPrivateKey<TAlgorithmName extends string>(
    options: SigningPrivateKeySource & {
      algorithm: ISigningAlgorithm<TAlgorithmName>;
      exportable: true;
    },
  ): Promise<Exportable<SigningPrivateKey<TAlgorithmName>>>;
  /**
   * Imports a private key of the given algorithm, whatever the provider's own: the key remembers
   * it. Not exportable unless asked for.
   * @throws {TypeError} If the serialized key is malformed or names another algorithm.
   * @throws {UnsupportedAlgorithmError} If the runtime lacks the algorithm.
   */
  importPrivateKey<TAlgorithmName extends string>(
    options: SigningPrivateKeySource & {
      algorithm: ISigningAlgorithm<TAlgorithmName>;
    } & IExportableOption,
  ): Promise<SigningPrivateKey<TAlgorithmName>>;
  /** Imports a private key of the provider's signing algorithm as exportable. */
  importPrivateKey(
    options: SigningPrivateKeySource & { algorithm?: undefined; exportable: true },
  ): Promise<Exportable<SigningPrivateKey>>;
  /**
   * Imports a private key of the provider's signing algorithm, not exportable unless asked for.
   * @throws {TypeError} If the serialized key is malformed or a JWK names another algorithm.
   */
  importPrivateKey(
    options: SigningPrivateKeySource & { algorithm?: undefined } & IExportableOption,
  ): Promise<SigningPrivateKey>;
}

/** Reads back public keys. */
export interface ISigningPublicKeyExporter {
  /** Exports the public key as bytes: SPKI DER by default. */
  exportPublicKey<TAlgorithmName extends string>(options: {
    key: SigningPublicKey<TAlgorithmName>;
    format?: Exclude<SigningPublicKeyFormat<TAlgorithmName>, "jwk">;
  }): Promise<Uint8Array>;
  /** Exports the public key as a JWK. */
  exportPublicKey(options: { key: SigningPublicKey; format: "jwk" }): Promise<IJsonWebKey>;
}

/** Reads back exportable private keys. */
export interface ISigningPrivateKeyExporter {
  /** Exports the private key as PKCS#8 DER. */
  exportPrivateKey(options: {
    key: Exportable<SigningPrivateKey>;
    format: "pkcs8";
  }): Promise<Uint8Array>;
  /** Exports the private key as a JWK. */
  exportPrivateKey(options: {
    key: Exportable<SigningPrivateKey>;
    format: "jwk";
  }): Promise<IJsonWebKey>;
}

/** Signs. */
export interface ISigner {
  /** Signs `data` with the private key, and that key's own algorithm. */
  sign(options: { privateKey: SigningPrivateKey; data: BytesLike }): Promise<Uint8Array>;
}

/** Verifies signatures: a service holding only public keys can never sign. */
export interface ISignatureVerifier {
  /**
   * Tells whether `signature` is a valid signature of `data` by the public key's owner, with
   * that key's own algorithm.
   */
  verify(options: {
    publicKey: SigningPublicKey;
    data: BytesLike;
    signature: Uint8Array;
  }): Promise<boolean>;
}

/**
 * The signing group of a provider (Ed25519 by default). Its algorithm is resolved once, on the
 * first call or on `assertUsable()`: the configured one if the runtime supports it, else the
 * first supported `withBestEffort` fallback, else an `UnsupportedAlgorithmError`. Imports can
 * name another algorithm, which the imported key then keeps.
 */
export interface ISigning
  extends
    ISigningKeyPairGenerator,
    ISigningPublicKeyImporter,
    ISigningPrivateKeyImporter,
    ISigningPublicKeyExporter,
    ISigningPrivateKeyExporter,
    ISigner,
    ISignatureVerifier {
  /**
   * The signing algorithm in use; compare it by identity, or store its `name` with keys and
   * signatures.
   * @throws {Error} If fallbacks are configured and the algorithm is not resolved yet: call
   * `assertUsable()` first.
   */
  readonly algorithm: ISigningAlgorithm;
}

// Provider ------------------------------------------------------------------------------------

/** All roles, one group each. Inject the whole provider, a group, or a single role. */
export interface ICryptographyProvider {
  /** Secure randomness. */
  readonly secureRandomness: ISecureRandomness;
  /** Hashing. */
  readonly hashing: IHashing;
  /** Message authentication codes (HMAC). */
  readonly messageAuthentication: IMessageAuthentication;
  /** Authenticated encryption. */
  readonly encryption: IEncryption;
  /** Signatures. */
  readonly signing: ISigning;
  /**
   * Resolves every algorithm now rather than on first use (e.g. at startup), so an unsupported
   * configuration fails early. Calling it again returns the known result.
   * @throws {UnsupportedAlgorithmError} If an algorithm and all its fallbacks are unsupported.
   */
  assertUsable(): Promise<void>;
}

/** Fallbacks tried in order when the configured algorithm is unsupported. Default: none. */
export interface IBestEffort {
  /** Signing algorithms to fall back to, in order. */
  signing?: readonly ISigningAlgorithm[];
}
