# @solidora/cryptography

[![Open in StackBlitz](https://developer.stackblitz.com/img/open_in_stackblitz_small.svg)](https://stackblitz.com/github/solidora/cryptography-ts/tree/main/playground)
[![npm](https://img.shields.io/npm/v/@solidora%2Fcryptography.svg?cacheSeconds=43200)](https://npmx.dev/package/@solidora/cryptography)
[![jsr](https://img.shields.io/jsr/v/@solidora/cryptography?cacheSeconds=43200)](https://jsr.io/@solidora/cryptography)
[![license](https://img.shields.io/npm/l/@solidora/cryptography?cacheSeconds=43200)](https://github.com/solidora/cryptography-ts/blob/main/LICENSE)

<p align="center">
  <a href="https://solidora.github.io"><img alt="Solidora" src="https://solidora.github.io/solidora-mark.svg" height="128"></a>
</p>

## Solid cryptography. Own keys. Better tests.

`@solidora/cryptography` is a plain and DI-friendly object that replaces direct calls to `crypto.subtle` or `crypto.getRandomValues()`: hash, authenticate, encrypt, sign and generate random bytes.

WebCrypto in production, fully deterministic in tests.  
ESM and CommonJS, for Node, browsers, Deno, Bun and Workers.

**`@solidora/cryptography` is still in a PRE-MAJOR version and subject to BREAKING CHANGES!**

## Philosophy

`@solidora/cryptography` makes cryptography an explicit, injectable dependency: a single object that groups random bytes, hashing, message authentication, encryption and signing, swappable per call site.

Keys and nonces are scoped per call site and never leak into unrelated code, making tests deterministic by design. In a test, only the source of randomness is replaced: the algorithms are the real ones, so what your test encrypts can really be decrypted. No global patch, no restore or cleanup step.

Your code says what it needs ("encrypt this with that key") instead of how to compute it, and a test compares the whole result instead of ignoring the parts that change on every run.

## Features

- **Several modes**: native, arranged (keys and nonces you declare), and driven by a byte source - same API for production and tests.
- **Ready-to-use defaults**: SHA-256, HMAC-SHA-256, AES-256-GCM and Ed25519, with SHA-384, SHA-512, ECDSA P-256 and ECDSA P-384 as alternatives.
- **An algorithm per key**: one provider verifies Ed25519, ES256, ES384 and RS256 signatures, each with the algorithm its key was imported with.
- **Standard key formats**: public keys as SPKI, JWK, COSE or raw bytes, readable by any other library.
- **Safe nonces**: `encrypt` draws a fresh nonce and returns it with the data.
- **Typed keys**: a key of the wrong kind doesn't compile, and neither does exporting a key that isn't exportable.
- **No default silent fallback**: an unsupported algorithm throws unless you list the other ones to fall back to.
- **Reproducible signatures**: Ed25519 and ECDSA signatures are the same on every run in tests.
- **Narrow interfaces**: code can ask for only what it uses. A service that only gets an `ISignatureVerifier` can never sign.
- **Tree-shakable**: no deterministic cryptography providers bundled when not imported.

## Install

```bash
npm install @solidora/cryptography
```

```bash
deno add jsr:@solidora/cryptography
```

## Usage

```typescript
// PROD: import the default production cryptography provider
import {
  createCryptographyProvider,
  type EncryptionKey,
  type ICryptographyProvider,
} from "@solidora/cryptography";

class NoteVault {
  constructor(
    private readonly cryptography: ICryptographyProvider,
    private readonly key: EncryptionKey,
  ) {}

  seal(note: string) {
    return this.cryptography.encryption.encrypt({ key: this.key, plainData: note });
  }
}

// create a production cryptography provider
const cryptography = createCryptographyProvider().asNative().create();
const key = await cryptography.encryption.generateKey();
const vault = new NoteVault(cryptography, key);
```

```typescript
// TEST: import the deterministic cryptography provider
import { createCryptographyProvider } from "@solidora/cryptography/deterministic";

it("seals a note with a fresh nonce", async () => {
  const nonce = new Uint8Array(12).fill(7);
  // create a deterministic cryptography provider
  const cryptography = createCryptographyProvider()
    .asArranged((arrange) =>
      arrange.withFixedEncryptionKey(new Uint8Array(32)).withFixedNonce(nonce),
    )
    .create();
  const key = await cryptography.encryption.generateKey();

  const sealed = await new NoteVault(cryptography, key).seal("hello");

  expect(sealed.nonce).toEqual(nonce);
  const opened = await cryptography.encryption.decrypt({ key, encrypted: sealed });
  expect(new TextDecoder().decode(opened)).toBe("hello");
});
```

Similar idea for random bytes - a token service that asks only for hashing and secure bytes:

```typescript
// PROD: a token service, injected with the native cryptography provider
import { createCryptographyProvider, type ICryptographyProvider } from "@solidora/cryptography";

class TokenService {
  constructor(
    private readonly cryptography: Pick<ICryptographyProvider, "hashing" | "secureRandomness">,
  ) {}

  // gives the token to the user, and only stores its hash
  async issue() {
    const token = this.cryptography.secureRandomness.generateBytes({ length: 32 });
    return { token, hash: await this.cryptography.hashing.hash({ data: token }) };
  }
}

await new TokenService(createCryptographyProvider().asNative().create()).issue();
```

```typescript
// TEST: same service, injected with an arranged provider instead
it("issues a new token each time", async () => {
  const first = new Uint8Array(32).fill(1);
  const second = new Uint8Array(32).fill(2);
  const cryptography = createCryptographyProvider()
    .asArranged((arrange) => arrange.withRandomBytesSequence([first, second]))
    .create();
  const tokens = new TokenService(cryptography);

  expect((await tokens.issue()).token).toEqual(first);
  expect((await tokens.issue()).token).toEqual(second);
});
```

## Cryptography modes

| Mode               | Behavior                                                   | Typical use                                  | Note                                       |
| ------------------ | ---------------------------------------------------------- | -------------------------------------------- | ------------------------------------------ |
| Native             | The runtime's WebCrypto                                    | Production                                   |                                            |
| Arranged, fixed    | Always the key, nonce or bytes you declared                | Tests of a single operation                  |                                            |
| Arranged, sequence | Returns the values you declared, in order                  | Tests where each operation needs its own     | Throws once every value was returned       |
| Driven by bytes    | Derives every key, nonce and value from the bytes you give | Tests over many values, without listing them | As deterministic as the source you give it |

```typescript
createCryptographyProvider().asNative().create(); // from "@solidora/cryptography"

// from "@solidora/cryptography/deterministic"
createCryptographyProvider()
  .asArranged((arrange) => arrange.withFixedNonce(nonce))
  .create();
createCryptographyProvider()
  .asArranged((arrange) => arrange.withNonceSequence([nonceA, nonceB], { whenExhausted: "cycle" }))
  .create();
createCryptographyProvider()
  .asDrivenBy((drive) => drive.withSource(source))
  .create();
```

`whenExhausted` says what a sequence does once every value was returned: `"throw"` (the default) throws a `RangeError`, `"cycle"` starts over from the first value, `"repeatLast"` keeps returning the last one.

In an arranged provider, needing a value you didn't declare throws a `TypeError` that names the methods to declare it.

> **Never use a deterministic provider in production.** Its keys and nonces are known, and its ECDSA code is not constant-time.

## Baseline API

Every cryptography provider exposes the same surface, grouped by role:

```typescript
interface ICryptographyProvider {
  secureRandomness: ISecureRandomness; // generateBytes
  hashing: IHashing; // hash
  messageAuthentication: IMessageAuthentication; // create, verify, and keys
  encryption: IEncryption; // encrypt, decrypt, and keys
  signing: ISigning; // sign, verify, and key pairs
  assertUsable(): Promise<void>;
}
```

`secureRandomness` generates random bytes that can't be guessed, of any length.

`hashing` gives the digest of some data, with SHA-256 by default.

`messageAuthentication` creates and verifies codes that prove data comes from someone who has the key, with HMAC-SHA-256 by default.

`encryption` encrypts and decrypts data, with AES-256-GCM. An optional `context`, such as a user id, isn't encrypted, but decrypting needs the same one.

`signing` signs with a private key and verifies with the public one, with Ed25519 by default. An imported key can have another algorithm, which it keeps:

```typescript
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaSignatureFromDer,
} from "@solidora/cryptography";

const { signing } = createCryptographyProvider().asNative().create();

const algorithm = ecdsaP256SigningAlgorithm;
const publicKey = await signing.importPublicKey({ algorithm, serializedKey: spki });
// passkeys and X.509 write ECDSA signatures in DER
const signature = ecdsaSignatureFromDer(derSignature, algorithm);
const isValid = await signing.verify({ publicKey, data, signature });
```

`rs256VerificationAlgorithm` only verifies: it can't be a provider's signing algorithm.

`assertUsable()` checks upfront that the runtime supports the chosen algorithms.

Every method takes one options object, and data is a `Uint8Array` or a string, encoded as UTF-8.

## Errors

- `TypeError`: a wrong argument, such as a key of the wrong kind, or a failed import.
- `RangeError`: a wrong length, or a used-up sequence.
- `DecryptionError`: the data, key, nonce or context don't match.
- `UnsupportedAlgorithmError`: the runtime lacks the algorithm, and every fallback you listed.

The `verify` methods return `false` for a wrong signature or code: they don't throw.

## Learn more

- [Guide](https://solidora.github.io/typescript/cryptography/) - Read the guide
- [API](https://solidora.github.io/typescript/cryptography/api/) - Browse the library API
- [CONTRIBUTING.md](https://github.com/solidora/.github/blob/main/CONTRIBUTING.md) - reporting bugs/features, workflow, releases (shared by every solidora repository).
- [DEVELOPMENT.md](https://github.com/solidora/cryptography-ts/blob/main/DEVELOPMENT.md) - development setup and commands for this repository.
- [CHANGELOG.md](https://github.com/solidora/cryptography-ts/blob/main/packages/core/CHANGELOG.md) - changes log.

## Compatibility

[See compatibility](https://solidora.github.io/typescript/#compatibility)

## Notes

Node.js 20.4 to 20.19 print one `ExperimentalWarning` the first time Ed25519 is used; Node.js 20.20 and later don't.

## License

[MIT](https://github.com/solidora/cryptography-ts/blob/main/LICENSE)
