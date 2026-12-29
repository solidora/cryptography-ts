import { describe, expect, test } from "vite-plus/test";
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
  sha256HashAlgorithm,
  sha384HashAlgorithm,
  sha512HashAlgorithm,
  testSigningKeyPairs,
  type IHashAlgorithm,
  type ISigningAlgorithm,
} from "../src/deterministic.ts";
import { createCryptographyProvider as createNative } from "../src/index.ts";
import { dataOf, hex, readSpec, unhex, type SpecData } from "./helpers.ts";

// The values every language port must reproduce, from solidora/_shared-spec (cryptography/).
// A failure here breaks interoperability with stored keys and signatures: fix the code, never
// the files.

const hashes: Record<string, IHashAlgorithm> = {
  "SHA-256": sha256HashAlgorithm,
  "SHA-384": sha384HashAlgorithm,
  "SHA-512": sha512HashAlgorithm,
};

describe("strings.json", () => {
  const spec = readSpec<{
    version: number;
    encoding: string;
    normalization: string;
    accepted: { text: string; utf8: string }[];
    rejected: { utf16: number[]; reason: string }[];
  }>("strings.json");
  const provider = createCryptographyProvider().asArranged().create();

  test("version 1: UTF-8, no normalization", () => {
    expect(spec).toMatchObject({ version: 1, encoding: "utf-8", normalization: "none" });
  });

  test.each(spec.accepted)("encodes $text as its UTF-8 bytes", async ({ text, utf8 }) => {
    // Hashing a string and its expected bytes gives the same hash only if the encoding matches.
    const fromText = await provider.hashing.hash({ data: text });
    expect(hex(fromText)).toBe(hex(await provider.hashing.hash({ data: unhex(utf8) })));
  });

  test.each(spec.rejected)("refuses a string with a $reason", async ({ utf16 }) => {
    const text = String.fromCharCode(...utf16);
    await expect(provider.hashing.hash({ data: text })).rejects.toThrow(TypeError);
  });
});

describe("hashing.json", () => {
  const spec = readSpec<{
    version: number;
    default: string;
    cases: { algorithm: string; data: SpecData; hash: string }[];
  }>("hashing.json");

  test("version 1, SHA-256 by default", () => {
    expect(spec.version).toBe(1);
    expect(createNative().asNative().create().hashing.algorithm.name).toBe(spec.default);
  });

  test.each(spec.cases)("$algorithm of $data", async ({ algorithm, data, hash }) => {
    const provider = createNative().asNative().withHashAlgorithm(hashes[algorithm]).create();
    expect(hex(await provider.hashing.hash({ data: dataOf(data) }))).toBe(hash);
  });
});

describe("message-authentication.json", () => {
  const spec = readSpec<{
    version: number;
    algorithm: string;
    default: string;
    generatedKeyBits: Record<string, number>;
    cases: { hash: string; key: string; data: SpecData; code: string }[];
  }>("message-authentication.json");

  test("version 1, HMAC over SHA-256 by default", () => {
    expect(spec).toMatchObject({ version: 1, algorithm: "HMAC", default: "SHA-256" });
    expect(createNative().asNative().create().messageAuthentication.algorithm.name).toBe(
      spec.default,
    );
  });

  test.each(Object.entries(spec.generatedKeyBits))(
    "generates %s keys of %i bits",
    async (name, bits) => {
      const provider = createNative().asNative().withHashAlgorithm(hashes[name]).create();
      const key = await provider.messageAuthentication.generateKey({ exportable: true });
      const raw = await provider.messageAuthentication.exportKey({ key, format: "raw" });
      expect(raw.length * 8).toBe(bits);
      expect(hashes[name].authenticationKeyBits).toBe(bits);
    },
  );

  test.each(spec.cases)("HMAC-$hash with key $key", async ({ hash, key, data, code }) => {
    const provider = createNative().asNative().withHashAlgorithm(hashes[hash]).create();
    const imported = await provider.messageAuthentication.importKey({
      format: "raw",
      serializedKey: unhex(key),
    });
    const created = await provider.messageAuthentication.create({
      key: imported,
      data: dataOf(data),
    });
    expect(hex(created)).toBe(code);
    expect(
      await provider.messageAuthentication.verify({
        key: imported,
        data: dataOf(data),
        code: unhex(code),
      }),
    ).toBe(true);
  });
});

describe("encryption.json", () => {
  const spec = readSpec<{
    version: number;
    algorithm: string;
    keyBits: number;
    nonceBytes: number;
    tagBytes: number;
    cases: {
      key: string;
      nonce: string;
      data: SpecData;
      additionalData?: SpecData;
      encrypted: string;
    }[];
  }>("encryption.json");

  test("version 1, AES-256-GCM with 12-byte nonces", () => {
    expect(spec).toMatchObject({
      version: 1,
      algorithm: "AES-GCM",
      keyBits: 256,
      nonceBytes: 12,
      tagBytes: 16,
    });
    expect(createNative().asNative().create().encryption.algorithm.nonceBytes).toBe(
      spec.nonceBytes,
    );
  });

  test.each(spec.cases)(
    "encrypts $data under key $key",
    async ({ key, nonce, data, additionalData, encrypted }) => {
      const provider = createCryptographyProvider()
        .asArranged((arrange) =>
          arrange.withFixedEncryptionKey(unhex(key)).withFixedNonce(unhex(nonce)),
        )
        .create();
      const generated = await provider.encryption.generateKey();
      const associated =
        additionalData === undefined ? {} : { additionalData: dataOf(additionalData) };
      const result = await provider.encryption.encrypt({
        key: generated,
        data: dataOf(data),
        ...associated,
      });
      expect(hex(result.nonce)).toBe(nonce);
      expect(hex(result.data)).toBe(encrypted);
      const plain = await provider.encryption.decrypt({
        key: generated,
        encrypted: result,
        ...associated,
      });
      const expected = dataOf(data);
      expect(hex(plain)).toBe(
        hex(typeof expected === "string" ? new TextEncoder().encode(expected) : expected),
      );
    },
  );
});

describe("signing.json", () => {
  interface KeyPair {
    label?: string;
    pkcs8: string;
    publicKey: string;
  }
  interface Case {
    source?: string;
    key?: KeyPair;
    testKeyPair?: number;
    data: SpecData;
    signature: string;
  }
  const spec = readSpec<{
    version: number;
    default: string;
    algorithms: Record<string, { testKeyPairs: KeyPair[]; cases: Case[]; jwkAlgExported: string }>;
  }>("signing.json");
  const algorithms: [string, ISigningAlgorithm, "ed25519" | "ecdsaP256"][] = [
    ["Ed25519", ed25519SigningAlgorithm, "ed25519"],
    ["ECDSA-P256", ecdsaP256SigningAlgorithm, "ecdsaP256"],
  ];

  test("version 1, Ed25519 by default", () => {
    expect(spec.version).toBe(1);
    expect(createNative().asNative().create().signing.algorithm.name).toBe(spec.default);
  });

  describe.each(algorithms)("%s", (name, algorithm, property) => {
    const { testKeyPairs, cases, jwkAlgExported } = spec.algorithms[name];

    test("testSigningKeyPairs are the shared test key pairs", () => {
      expect(
        testSigningKeyPairs[property].map(({ privateKey, publicKey }) => ({
          pkcs8: hex(privateKey),
          publicKey: hex(publicKey),
        })),
      ).toEqual(testKeyPairs.map(({ pkcs8, publicKey }) => ({ pkcs8, publicKey })));
    });

    test.each(cases)("signs $data ($source)", async ({ key, testKeyPair, data, signature }) => {
      const pair = key ?? testKeyPairs[testKeyPair!];
      const provider = createCryptographyProvider()
        .asArranged((arrange) =>
          arrange.withFixedSigningKeyPair({
            privateKey: unhex(pair.pkcs8),
            publicKey: unhex(pair.publicKey),
          }),
        )
        .withSigningAlgorithm(algorithm)
        .create();
      const generated = await provider.signing.generateKeyPair();
      expect(
        hex(await provider.signing.sign({ privateKey: generated.privateKey, data: dataOf(data) })),
      ).toBe(signature);

      // An imported key signs the same, and the native provider (WebCrypto) accepts the signature.
      const imported = await provider.signing.importPrivateKey({
        format: "pkcs8",
        serializedKey: unhex(pair.pkcs8),
      });
      expect(hex(await provider.signing.sign({ privateKey: imported, data: dataOf(data) }))).toBe(
        signature,
      );
      const native = createNative().asNative().withSigningAlgorithm(algorithm).create();
      const publicKey = await native.signing.importPublicKey({
        format: "raw",
        serializedKey: unhex(pair.publicKey),
      });
      expect(
        await native.signing.verify({ publicKey, data: dataOf(data), signature: unhex(signature) }),
      ).toBe(true);
    });

    test(`exports JWKs with alg ${jwkAlgExported}`, async () => {
      const provider = createNative().asNative().withSigningAlgorithm(algorithm).create();
      const { publicKey } = await provider.signing.generateKeyPair();
      expect((await provider.signing.exportPublicKey({ key: publicKey, format: "jwk" })).alg).toBe(
        jwkAlgExported,
      );
    });
  });
});
