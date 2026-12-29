/**
 * The deterministic providers that tests build: RFC 6979 ECDSA signing and P-256 key derivation
 * run in plain `bigint` math here, everything else in WebCrypto.
 */
import { describe, test } from "vite-plus/test";
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  testSigningKeyPairs,
} from "../src/deterministic.ts";

const DATA = new Uint8Array(64).fill(0x61);

/** A byte source that always draws the same bytes, a valid P-256 scalar when 32 bytes long. */
const source = {
  generateBytes: ({ length }: { length: number }) => new Uint8Array(length).fill(0x11),
};

const arranged = (keyPair: (typeof testSigningKeyPairs.ed25519)[number]) =>
  createCryptographyProvider().asArranged((arrange) =>
    arrange
      .withFixedRandomBytes(new Uint8Array(16))
      .withFixedAuthenticationKey(new Uint8Array(64))
      .withFixedEncryptionKey(new Uint8Array(32))
      .withFixedNonce(new Uint8Array(12))
      .withFixedSigningKeyPair(keyPair),
  );

describe("arranged", () => {
  test("create", async ({ bench }) => {
    await bench("create a provider", () => {
      arranged(testSigningKeyPairs.ed25519[0]!).create();
    }).run();
  });

  test("ECDSA P-256", async ({ bench }) => {
    const provider = arranged(testSigningKeyPairs.ecdsaP256[0]!)
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const { privateKey, publicKey } = await provider.signing.generateKeyPair();
    const signature = await provider.signing.sign({ privateKey, data: DATA });
    await bench("ECDSA P-256 RFC 6979 sign 64 B", async () => {
      await provider.signing.sign({ privateKey, data: DATA });
    }).run();
    await bench("ECDSA P-256 verify 64 B", async () => {
      await provider.signing.verify({ publicKey, data: DATA, signature });
    }).run();
  });

  test("Ed25519", async ({ bench }) => {
    const provider = arranged(testSigningKeyPairs.ed25519[0]!).create();
    const { privateKey } = await provider.signing.generateKeyPair();
    await bench("Ed25519 sign 64 B", async () => {
      await provider.signing.sign({ privateKey, data: DATA });
    }).run();
  });

  test("AES-256-GCM", async ({ bench }) => {
    const provider = arranged(testSigningKeyPairs.ed25519[0]!).create();
    const key = await provider.encryption.generateKey();
    await bench("AES-256-GCM encrypt 64 B", async () => {
      await provider.encryption.encrypt({ key, plainData: DATA });
    }).run();
  });
});

describe("driven", () => {
  test("generateKeyPair", async ({ bench }) => {
    const ecdsa = createCryptographyProvider()
      .asDrivenBy((drive) => drive.withSource(source))
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const ed25519 = createCryptographyProvider()
      .asDrivenBy((drive) => drive.withSource(source))
      .create();
    await bench("derive ECDSA P-256 key pair", async () => {
      await ecdsa.signing.generateKeyPair();
    }).run();
    await bench("derive Ed25519 key pair", async () => {
      await ed25519.signing.generateKeyPair();
    }).run();
  });
});
