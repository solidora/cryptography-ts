/**
 * The native provider: every operation goes through the provider's checks and the runtime's
 * WebCrypto, as production code calls it.
 */
import { describe, test } from "vite-plus/test";
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  sha512HashAlgorithm,
} from "../src/index.ts";

const SMALL = new Uint8Array(64).fill(0x61);
const LARGE = new Uint8Array(64 * 1024).fill(0x61);
const TEXT = "The quick brown fox jumps over the lazy dog. ".repeat(20);

const provider = createCryptographyProvider().asNative().create();
const sha512 = createCryptographyProvider()
  .asNative()
  .withHashAlgorithm(sha512HashAlgorithm)
  .create();
const ecdsa = createCryptographyProvider()
  .asNative()
  .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
  .create();

describe("secureRandomness", () => {
  test("generateBytes", async ({ bench }) => {
    await bench("generateBytes 32 B", () => {
      provider.secureRandomness.generateBytes({ length: 32 });
    }).run();
    await bench("generateBytes 256 KiB", () => {
      provider.secureRandomness.generateBytes({ length: 256 * 1024 });
    }).run();
  });
});

describe("hashing", () => {
  test("hash", async ({ bench }) => {
    await bench("SHA-256 64 B", async () => {
      await provider.hashing.hash({ data: SMALL });
    }).run();
    await bench("SHA-256 64 KiB", async () => {
      await provider.hashing.hash({ data: LARGE });
    }).run();
    await bench("SHA-256 UTF-8 string", async () => {
      await provider.hashing.hash({ data: TEXT });
    }).run();
    await bench("SHA-512 64 KiB", async () => {
      await sha512.hashing.hash({ data: LARGE });
    }).run();
  });
});

describe("messageAuthentication", () => {
  test("HMAC-SHA-256", async ({ bench }) => {
    const key = await provider.messageAuthentication.generateKey();
    const code = await provider.messageAuthentication.create({ key, data: SMALL });
    await bench("HMAC-SHA-256 create 64 B", async () => {
      await provider.messageAuthentication.create({ key, data: SMALL });
    }).run();
    await bench("HMAC-SHA-256 verify 64 B", async () => {
      await provider.messageAuthentication.verify({ key, data: SMALL, code });
    }).run();
  });
});

describe("encryption", () => {
  test("AES-256-GCM", async ({ bench }) => {
    const key = await provider.encryption.generateKey();
    const small = await provider.encryption.encrypt({ key, plainData: SMALL });
    const large = await provider.encryption.encrypt({ key, plainData: LARGE });
    await bench("AES-256-GCM encrypt 64 B", async () => {
      await provider.encryption.encrypt({ key, plainData: SMALL });
    }).run();
    await bench("AES-256-GCM decrypt 64 B", async () => {
      await provider.encryption.decrypt({ key, encrypted: small });
    }).run();
    await bench("AES-256-GCM encrypt 64 KiB", async () => {
      await provider.encryption.encrypt({ key, plainData: LARGE });
    }).run();
    await bench("AES-256-GCM decrypt 64 KiB", async () => {
      await provider.encryption.decrypt({ key, encrypted: large });
    }).run();
  });
});

describe("signing", () => {
  test("Ed25519", async ({ bench }) => {
    const { privateKey, publicKey } = await provider.signing.generateKeyPair();
    const signature = await provider.signing.sign({ privateKey, data: SMALL });
    await bench("Ed25519 sign 64 B", async () => {
      await provider.signing.sign({ privateKey, data: SMALL });
    }).run();
    await bench("Ed25519 verify 64 B", async () => {
      await provider.signing.verify({ publicKey, data: SMALL, signature });
    }).run();
  });

  test("ECDSA P-256", async ({ bench }) => {
    const { privateKey, publicKey } = await ecdsa.signing.generateKeyPair();
    const signature = await ecdsa.signing.sign({ privateKey, data: SMALL });
    await bench("ECDSA P-256 sign 64 B", async () => {
      await ecdsa.signing.sign({ privateKey, data: SMALL });
    }).run();
    await bench("ECDSA P-256 verify 64 B", async () => {
      await ecdsa.signing.verify({ publicKey, data: SMALL, signature });
    }).run();
  });
});
