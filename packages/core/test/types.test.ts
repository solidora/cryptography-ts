import { expect, expectTypeOf, test } from "vite-plus/test";
import {
  createCryptographyProvider as createNative,
  type AuthenticationKey,
  type EncryptionKey,
  type Exportable,
  type ICryptographyProvider,
  type IDecrypter,
  type IEncrypted,
  type IEncrypter,
  type IHasher,
  type IJsonWebKey,
  type ISignatureVerifier,
  type ISigner,
  type ISigningAlgorithm,
  type SigningPrivateKey,
  type SigningPublicKey,
} from "../src/index.ts";
import {
  createCryptographyProvider,
  ed25519SigningAlgorithm,
  testSigningKeyPairs,
  type IDrivenCryptographyProviderBuilder,
  type IRandomByteGenerator,
} from "../src/deterministic.ts";

// These tests run in the type checker (`vp check`): each @ts-expect-error must stay an error.

test("every builder creates a plain provider", () => {
  expectTypeOf(createNative().asNative().create()).toEqualTypeOf<ICryptographyProvider>();
  expectTypeOf(
    createCryptographyProvider().asArranged().create(),
  ).toEqualTypeOf<ICryptographyProvider>();
  expectTypeOf(
    createNative().asNative().create().signing.algorithm,
  ).toEqualTypeOf<ISigningAlgorithm>();
});

test("keys of one role cannot be used for another", async () => {
  const provider = createNative().asNative().create();
  const encryptionKey = await provider.encryption.generateKey();
  const authenticationKey = await provider.messageAuthentication.generateKey();
  const { privateKey, publicKey } = await provider.signing.generateKeyPair();
  expectTypeOf(encryptionKey).toEqualTypeOf<EncryptionKey>();
  expectTypeOf(authenticationKey).toEqualTypeOf<AuthenticationKey>();
  expectTypeOf(privateKey).toEqualTypeOf<SigningPrivateKey>();
  expectTypeOf(publicKey).toEqualTypeOf<SigningPublicKey>();

  const { encryption, messageAuthentication, signing } = provider;
  const signature = new Uint8Array(64);
  // @ts-expect-error an authentication key does not encrypt
  const encrypted = encryption.encrypt({ key: authenticationKey, plainData: "x" });
  // @ts-expect-error an encryption key does not authenticate
  const code = messageAuthentication.create({ key: encryptionKey, data: "x" });
  // @ts-expect-error a public key does not sign
  const signed = signing.sign({ privateKey: publicKey, data: "x" });
  // @ts-expect-error a private key does not verify
  const verified = signing.verify({ publicKey: privateKey, data: "x", signature });
  for (const call of [encrypted, code, signed, verified])
    await expect(call).rejects.toThrow(TypeError);
});

test("only keys made exportable can be exported", async () => {
  const provider = createNative().asNative().create();
  const hidden = await provider.encryption.generateKey();
  const shown = await provider.encryption.generateKey({ exportable: true });
  expectTypeOf(shown).toEqualTypeOf<Exportable<EncryptionKey>>();
  expectTypeOf(
    await provider.encryption.exportKey({ key: shown, format: "raw" }),
  ).toEqualTypeOf<Uint8Array>();
  expectTypeOf(
    await provider.encryption.exportKey({ key: shown, format: "jwk" }),
  ).toEqualTypeOf<IJsonWebKey>();
  // @ts-expect-error not generated with { exportable: true }
  await expect(provider.encryption.exportKey({ key: hidden, format: "raw" })).rejects.toThrow(
    TypeError,
  );

  const imported = await provider.messageAuthentication.importKey({
    format: "raw",
    serializedKey: new Uint8Array(64),
    exportable: true,
  });
  expectTypeOf(imported).toEqualTypeOf<Exportable<AuthenticationKey>>();

  const { privateKey } = await provider.signing.generateKeyPair();
  // @ts-expect-error not generated with { exportable: true }
  const exported = provider.signing.exportPrivateKey({ key: privateKey, format: "pkcs8" });
  await expect(exported).rejects.toThrow(TypeError);
  const pair = await provider.signing.generateKeyPair({ exportable: true });
  expectTypeOf(pair.privateKey).toEqualTypeOf<Exportable<SigningPrivateKey>>();
});

test("a single role can be injected", () => {
  const provider = createNative().asNative().create();
  const hasher: IHasher = provider.hashing;
  const encrypter: IEncrypter = provider.encryption;
  const decrypter: IDecrypter = provider.encryption;
  const signer: ISigner = provider.signing;
  const verifier: ISignatureVerifier = provider.signing;
  expect([hasher, encrypter, decrypter, signer, verifier]).toHaveLength(5);
  // @ts-expect-error a verifier cannot sign
  expect(() => verifier.sign).toBeDefined();
  expectTypeOf<ReturnType<IEncrypter["encrypt"]>>().toEqualTypeOf<Promise<IEncrypted>>();
});

test("inputs are bytes or strings", async () => {
  const provider = createNative().asNative().create();
  await provider.hashing.hash({ data: "text" });
  await provider.hashing.hash({ data: new Uint8Array() });
  // @ts-expect-error numbers are not data
  await expect(provider.hashing.hash({ data: 1 })).rejects.toThrow(TypeError);
});

test("test key pairs are readonly lists", () => {
  // @ts-expect-error the list is readonly
  expect(() => testSigningKeyPairs.ed25519.push(testSigningKeyPairs.ed25519[0]!)).not.toThrow();
});

test("any provider's secure randomness can drive a deterministic provider", () => {
  const native = createNative().asNative().create();
  expect(Object.keys(native.secureRandomness)).toEqual(["generateBytes"]);
  const driven = createCryptographyProvider()
    .asDrivenBy((drive) => drive.withSource(native.secureRandomness))
    .create();
  expectTypeOf(driven.secureRandomness).toExtend<IRandomByteGenerator>();
  expect("solidora.secureSource" in native.secureRandomness).toBe(false);
});

test("a mode's callback must set its required inputs", () => {
  const start = createCryptographyProvider();
  // Type checks only: these calls would throw at runtime.
  const typeOnly = () => {
    // @ts-expect-error the driven callback must set a source
    start.asDrivenBy((drive) => drive);
    // Declarations stay in the callback, algorithm settings after the mode.
    // @ts-expect-error
    start.asArranged().withFixedNonce(new Uint8Array(12));
    // @ts-expect-error
    start.asArranged((arrange) => arrange.withSigningAlgorithm(ed25519SigningAlgorithm));
  };
  expectTypeOf(typeOnly).toBeFunction();
  expectTypeOf(
    start.asDrivenBy((drive) => drive.withSource({ generateBytes: () => new Uint8Array(0) })),
  ).toEqualTypeOf<IDrivenCryptographyProviderBuilder>();
  expectTypeOf(
    start.asArranged((arrange) => arrange.withFixedNonce(new Uint8Array(12))).create(),
  ).toEqualTypeOf<ICryptographyProvider>();
});
