# @solidora/cryptography

[![npm](https://img.shields.io/npm/v/@solidora%2Fcryptography.svg?cacheSeconds=43200)](https://npmx.dev/package/@solidora/cryptography)
[![jsr](https://img.shields.io/jsr/v/@solidora/cryptography?cacheSeconds=43200)](https://jsr.io/@solidora/cryptography)
[![license](https://img.shields.io/npm/l/@solidora/cryptography?cacheSeconds=43200)](https://github.com/solidora/cryptography-ts/blob/main/LICENSE)

<p align="center">
  <a href="https://solidora.github.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://solidora.github.io/solidora-mark-dark.svg">
      <img alt="Solidora" src="https://solidora.github.io/solidora-mark-light.svg" height="128">
    </picture>
  </a>
</p>

`@solidora/cryptography` makes cryptography an injectable dependency. Code that hashes, authenticates, encrypts or signs receives a provider instead of calling `crypto.subtle` directly. WebCrypto in production. Deterministic in tests: declared keys and nonces, reproducible signatures.

ESM and CommonJS, tree-shakable, for Node, browsers, Deno, Bun and Workers.

**`@solidora/cryptography` is still in a PRE-MAJOR version and subject to BREAKING CHANGES; use it with caution!**

## Install

```bash
npm install @solidora/cryptography
```

```bash
deno add jsr:@solidora/cryptography
```

## Quick start

```ts
import { createCryptographyProvider, type ICryptographyProvider } from "@solidora/cryptography";

async function protect(cryptography: ICryptographyProvider, message: string) {
  const id = cryptography.secureRandomness.generateBytes({ length: 16 });
  const digest = await cryptography.hashing.hash({ data: message });

  const authenticationKey = await cryptography.messageAuthentication.generateKey();
  const code = await cryptography.messageAuthentication.create({
    key: authenticationKey,
    data: message,
  });

  const encryptionKey = await cryptography.encryption.generateKey();
  const encrypted = await cryptography.encryption.encrypt({ key: encryptionKey, data: message });

  const { privateKey, publicKey } = await cryptography.signing.generateKeyPair();
  const signature = await cryptography.signing.sign({ privateKey, data: message });

  return {
    id,
    digest,
    code,
    encrypted,
    signature,
    authentic: await cryptography.messageAuthentication.verify({
      key: authenticationKey,
      data: message,
      code,
    }),
    decrypted: await cryptography.encryption.decrypt({ key: encryptionKey, encrypted }),
    signed: await cryptography.signing.verify({ publicKey, data: message, signature }),
  };
}

const result = await protect(createCryptographyProvider().asNative().create(), "hello");
```

In tests, a deterministic provider declares the bytes, keys and nonce, so every output is the same on every run:

```ts
import {
  createCryptographyProvider,
  testSigningKeyPairs,
} from "@solidora/cryptography/deterministic";

const deterministic = () =>
  createCryptographyProvider()
    .asArranged((arrange) =>
      arrange
        .withFixedRandomBytes(new Uint8Array(16))
        .withFixedAuthenticationKey(new Uint8Array(64))
        .withFixedEncryptionKey(new Uint8Array(32))
        .withFixedNonce(new Uint8Array(12))
        .withFixedSigningKeyPair(testSigningKeyPairs.ed25519[0]),
    )
    .create();

expect(await protect(deterministic(), "hello")).toEqual(await protect(deterministic(), "hello"));
```

## API

`createCryptographyProvider().asNative()` builds a provider on the runtime's WebCrypto. The provider is grouped by role: `secureRandomness`, `hashing`, `messageAuthentication`, `encryption` and `signing`. Every method takes one options object. Each action also has its own interface (`ISecureRandomByteGenerator`, `IHasher`, `IEncrypter`, `IDecrypter`, `ISigner`, `ISignatureVerifier`, …), so code asks for only what it uses: a service that only verifies signatures can never sign. Inputs are a `Uint8Array` or a string, encoded as UTF-8 with no normalization; a string holding a lone surrogate is a `TypeError`.

| Group                   | Methods                                                                                                           | Default          |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------- | ---------------- |
| `secureRandomness`      | `generateBytes({ length })`                                                                                       | WebCrypto CSPRNG |
| `hashing`               | `hash({ data })`                                                                                                  | SHA-256          |
| `messageAuthentication` | `create`, `verify`, `generateKey`, `importKey`, `exportKey`                                                       | HMAC-SHA-256     |
| `encryption`            | `encrypt`, `decrypt`, `generateKey`, `importKey`, `exportKey`                                                     | AES-256-GCM      |
| `signing`               | `sign`, `verify`, `generateKeyPair`, `importPublicKey`, `importPrivateKey`, `exportPublicKey`, `exportPrivateKey` | Ed25519          |

`secureRandomness.generateBytes` has no size limit: it draws in 64 KiB chunks, the most `crypto.getRandomValues` accepts in one call.

`asNative().create()` returns an `INativeCryptographyProvider`: its `secureRandomness` is also an `ISecureRandomSource`, marked with a read-only `"solidora.secureSource": true` that no deterministic provider carries. Take an `ISecureRandomSource` where only real secure bytes may come in; take an `ICryptographyProvider` everywhere else, so tests can pass a deterministic one.

### Encryption

`encrypt({ key, data, additionalData? })` draws a fresh 12-byte nonce and returns `{ nonce, data }`; the nonce is not secret and travels with the data, which ends with the 16-byte authentication tag. `additionalData` is the AEAD "associated data": authenticated but not encrypted, and `decrypt` needs the same value. `decrypt` throws a `DecryptionError` when the data, key, nonce or associated data don't match.

### Keys

Keys are typed by role (`EncryptionKey`, `AuthenticationKey`, `SigningPrivateKey`, `SigningPublicKey`), so an encryption key passed to `messageAuthentication.create` is a compile error. Keys are not exportable unless generated or imported with `{ exportable: true }`, which types them as `Exportable<K>`; exporting any other key is a compile error, and a `TypeError` at runtime. Public keys are always exportable.

| Group                   | Import / export formats                                           |
| ----------------------- | ----------------------------------------------------------------- |
| `messageAuthentication` | `raw`, `jwk`                                                      |
| `encryption`            | `raw` (32 bytes), `jwk`                                           |
| `signing`, public keys  | `raw` (Ed25519: 32 bytes; ECDSA: 65, uncompressed), `spki`, `jwk` |
| `signing`, private keys | `pkcs8`, `jwk`                                                    |

JWK imports check `kty`, `crv` and `alg`, and ignore `ext` and `key_ops`: your own options decide. Ed25519 JWKs are accepted with `alg` `"Ed25519"`, `"EdDSA"` or none, as runtimes differ; exports always write the canonical `alg` (`Ed25519`, `ES256`, `A256GCM`, `HS256`).

### Algorithms

Each group exposes its algorithm as a readonly `algorithm` object with a `name`. The builder swaps them:

```ts
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  sha512HashAlgorithm,
} from "@solidora/cryptography";

const cryptography = createCryptographyProvider()
  .asNative()
  .withHashAlgorithm(sha512HashAlgorithm) // also HMAC-SHA-512
  .withSigningAlgorithm(ecdsaP256SigningAlgorithm) // JWT ES256
  .create();
```

Available: `sha256HashAlgorithm`, `sha384HashAlgorithm`, `sha512HashAlgorithm`, `aesGcm256EncryptionAlgorithm`, `ed25519SigningAlgorithm` and `ecdsaP256SigningAlgorithm`. ECDSA signatures are 64-byte `r || s`, always low-S.

### Unsupported algorithms

Support is checked once, on first use, or upfront with `await cryptography.assertUsable()`. An unsupported algorithm throws an `UnsupportedAlgorithmError`; nothing falls back silently. To accept a fallback, list it:

```ts
const cryptography = createCryptographyProvider()
  .asNative()
  .withBestEffort({ signing: [ecdsaP256SigningAlgorithm] })
  .create();
await cryptography.assertUsable();
cryptography.signing.algorithm.name; // "Ed25519", or "ECDSA-P256" where Ed25519 is missing
```

With fallbacks, `signing.algorithm` throws until the algorithm is resolved: store its `name` with your keys and signatures.

## Deterministic providers

`@solidora/cryptography/deterministic` builds a provider that replaces every source of randomness. Hashing, authentication codes, decryption, verification, import and export run the real algorithms. Pick a mode first: `asArranged((arrange) => …)` to declare each value, or `asDrivenBy((drive) => drive.withRandomBytes(source))` to derive them all from a byte source. A mode's inputs go in its callback; the algorithm settings (`withHashAlgorithm`, `withBestEffort`, `withUnsupportedAlgorithms`, …) come after the mode.

### Arranged

In the `arrange` callback, declare each value Fixed (the same every time) or as a Sequence; an undeclared value throws a `TypeError` naming the methods to declare it.

| Declares                                 | Fixed                        | Sequence                        |
| ---------------------------------------- | ---------------------------- | ------------------------------- |
| `secureRandomness.generateBytes` results | `withFixedRandomBytes`       | `withRandomBytesSequence`       |
| encryption nonces                        | `withFixedNonce`             | `withNonceSequence`             |
| encryption keys                          | `withFixedEncryptionKey`     | `withEncryptionKeySequence`     |
| authentication keys                      | `withFixedAuthenticationKey` | `withAuthenticationKeySequence` |
| signing key pairs                        | `withFixedSigningKeyPair`    | `withSigningKeyPairSequence`    |

A Sequence returns each value once, in order. Its `whenExhausted` option says what happens once they are used up: `"throw"` a `RangeError` (the default, so nothing is reused by accident), `"cycle"` back to the first value, or `"repeatLast"` value forever. A Fixed value is a one-value Sequence that repeats.

```ts
createCryptographyProvider()
  .asArranged(
    (arrange) => arrange.withNonceSequence([nonceA, nonceB], { whenExhausted: "cycle" }), // A, B, A, B, …
  )
  .create();
```

```ts
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  testSigningKeyPairs,
} from "@solidora/cryptography/deterministic";

const cryptography = createCryptographyProvider()
  .asArranged((arrange) => arrange.withFixedSigningKeyPair(testSigningKeyPairs.ecdsaP256[0]))
  .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
  .create();
const { privateKey } = await cryptography.signing.generateKeyPair();
await cryptography.signing.sign({ privateKey, data: "" }); // the same 64 bytes on every run
```

### Driven

`asDrivenBy((drive) => drive.withRandomBytes(source))` takes any `{ generateBytes({ length }) }` source, e.g. a seeded one, and draws every value from it, one call per value, in call order. The source is required: a callback that doesn't set it doesn't compile.

| Value                                    | Drawn                                                         |
| ---------------------------------------- | ------------------------------------------------------------- |
| `secureRandomness.generateBytes` results | the bytes asked for                                           |
| encryption nonces                        | `nonceBytes` (12 for AES-256-GCM)                             |
| encryption keys                          | `keyBytes` (32 for AES-256-GCM)                               |
| authentication keys                      | `authenticationKeyBits / 8` (64 for SHA-256, 128 for SHA-512) |
| Ed25519 key pairs                        | 32 bytes, the seed                                            |
| ECDSA P-256 key pairs                    | 32 bytes, read big-endian, again until it is a valid scalar   |

The same source output gives the same keys and outputs in every solidora language. Other signing algorithms can't be derived: `generateKeyPair()` throws a `TypeError`.

```ts
const cryptography = createCryptographyProvider()
  .asDrivenBy((drive) =>
    drive.withRandomBytes({ generateBytes: ({ length }) => mySeededBytes(length) }),
  )
  .create();
const key = await cryptography.encryption.generateKey(); // the same key on every run
```

### Both modes

Ed25519 signatures are deterministic by design. ECDSA signatures follow RFC 6979, so they are reproducible too. `testSigningKeyPairs` holds three ready-made key pairs per algorithm, the same in every solidora language; they are public and protect nothing.

`withUnsupportedAlgorithms([...])` makes the provider behave as if the runtime lacked those algorithms, to test `withBestEffort` fallbacks and `UnsupportedAlgorithmError` handling on any runtime.

Never use a deterministic provider in production: its keys and nonces are known, and its ECDSA code is not constant-time.

## Errors

- `TypeError`: a wrong argument (a key of the wrong kind, a missing option, a bad JWK) or a failed import.
- `RangeError`: a wrong length, or a deterministic Sequence used up (with `whenExhausted: "throw"`).
- `DecryptionError`: decryption failed; the runtime's error is its `cause`.
- `UnsupportedAlgorithmError`: the runtime lacks the algorithm and every fallback; `.algorithm` is the configured one.

`verify` methods never throw on a wrong signature or code: they return `false`.

## Compatibility

[See compatibility](https://solidora.github.io/typescript/#compatibility)

## Notes

Node.js 20.4 to 20.19 print one `ExperimentalWarning` the first time Ed25519 is used; Node.js 20.20 and later don't.

## License

[MIT](https://github.com/solidora/cryptography-ts/blob/main/LICENSE)
