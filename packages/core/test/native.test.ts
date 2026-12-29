import { afterEach, describe, expect, test, vi } from "vite-plus/test";
import {
  DecryptionError,
  UnsupportedAlgorithmError,
  aesGcm256EncryptionAlgorithm,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  sha256HashAlgorithm,
  sha384HashAlgorithm,
  sha512HashAlgorithm,
  type ICryptographyProvider,
  type ISigningAlgorithm,
} from "../src/index.ts";
import { hex } from "./helpers.ts";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const unsupported = (algorithm: ISigningAlgorithm, name: string): ISigningAlgorithm => ({
  ...algorithm,
  name,
  isSupported: async () => false,
});

/** Passes the provider's own checks, but WebCrypto refuses it. */
const fakeKey = (type: string, usages: string[]) =>
  ({ type, usages, extractable: true, algorithm: { name: "fake" } }) as never;

describe("createCryptographyProvider (native)", () => {
  test("starts with a mode: asNative() only", () => {
    expect(Object.keys(createCryptographyProvider())).toEqual(["asNative"]);
  });

  test("defaults to SHA-256, AES-256-GCM and Ed25519", () => {
    const provider = createCryptographyProvider().asNative().create();
    expect(provider.hashing.algorithm).toBe(sha256HashAlgorithm);
    expect(provider.messageAuthentication.algorithm).toBe(sha256HashAlgorithm);
    expect(provider.encryption.algorithm).toBe(aesGcm256EncryptionAlgorithm);
    expect(provider.signing.algorithm).toBe(ed25519SigningAlgorithm);
  });

  test("takes other algorithms", () => {
    const provider = createCryptographyProvider()
      .asNative()
      .withHashAlgorithm(sha512HashAlgorithm)
      .withEncryptionAlgorithm(aesGcm256EncryptionAlgorithm)
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    expect(provider.hashing.algorithm).toBe(sha512HashAlgorithm);
    expect(provider.signing.algorithm).toBe(ecdsaP256SigningAlgorithm);
  });

  test("each setting returns a new builder and leaves its own unchanged", () => {
    const base = createCryptographyProvider().asNative();
    const configured = base
      .withHashAlgorithm(sha384HashAlgorithm)
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm);
    const fork = configured.withHashAlgorithm(sha512HashAlgorithm);
    const algorithmsOf = ({ hashing, signing }: ICryptographyProvider): unknown[] => [
      hashing.algorithm,
      signing.algorithm,
    ];
    expect(algorithmsOf(base.create())).toEqual([sha256HashAlgorithm, ed25519SigningAlgorithm]);
    expect(algorithmsOf(configured.create())).toEqual([
      sha384HashAlgorithm,
      ecdsaP256SigningAlgorithm,
    ]);
    expect(algorithmsOf(fork.create())).toEqual([sha512HashAlgorithm, ecdsaP256SigningAlgorithm]);
  });

  test("withEncryptionAlgorithm and withBestEffort leave their builder unchanged", async () => {
    const other = { ...aesGcm256EncryptionAlgorithm };
    const missing = unsupported(ed25519SigningAlgorithm, "Missing");
    const base = createCryptographyProvider().asNative().withSigningAlgorithm(missing);
    expect(base.withEncryptionAlgorithm(other).create().encryption.algorithm).toBe(other);
    expect(base.create().encryption.algorithm).toBe(aesGcm256EncryptionAlgorithm);

    const withFallback = base.withBestEffort({ signing: [ecdsaP256SigningAlgorithm] }).create();
    await withFallback.assertUsable();
    expect(withFallback.signing.algorithm).toBe(ecdsaP256SigningAlgorithm);
    await expect(base.create().assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
  });

  test("throws a TypeError on a runtime without WebCrypto", () => {
    vi.stubGlobal("crypto", undefined);
    expect(() => createCryptographyProvider().asNative().create()).toThrow(
      new TypeError("This runtime has no WebCrypto (crypto.subtle and crypto.getRandomValues)"),
    );
  });
});

describe("secureRandomness", () => {
  const { secureRandomness } = createCryptographyProvider().asNative().create();

  test("generates the requested number of bytes", () => {
    expect(secureRandomness.generateBytes({ length: 0 })).toHaveLength(0);
    expect(secureRandomness.generateBytes({ length: 200_000 })).toHaveLength(200_000);
    expect(secureRandomness.generateBytes({ length: 16 })).not.toEqual(
      secureRandomness.generateBytes({ length: 16 }),
    );
  });

  test("refuses bad arguments", () => {
    expect(() => secureRandomness.generateBytes(undefined as never)).toThrow(
      new TypeError("generateBytes takes an options object"),
    );
    expect(() => secureRandomness.generateBytes({ length: -1 })).toThrow(RangeError);
  });
});

describe("hashing", () => {
  const { hashing } = createCryptographyProvider().asNative().create();

  test("hashes bytes and strings alike", async () => {
    const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    expect(hex(await hashing.hash({ data: "abc" }))).toBe(abc);
    expect(hex(await hashing.hash({ data: Uint8Array.of(0x61, 0x62, 0x63) }))).toBe(abc);
  });

  test("refuses bad arguments", async () => {
    await expect(hashing.hash(null as never)).rejects.toThrow(
      new TypeError("hash takes an options object"),
    );
    await expect(hashing.hash({ data: 1 as never })).rejects.toThrow(TypeError);
    await expect(hashing.hash({ data: "\ud800" })).rejects.toThrow(TypeError);
  });
});

describe("messageAuthentication", () => {
  const { messageAuthentication: mac } = createCryptographyProvider().asNative().create();

  test("creates and verifies codes", async () => {
    const key = await mac.generateKey();
    const code = await mac.create({ key, data: "message" });
    expect(code).toHaveLength(32);
    expect(await mac.verify({ key, data: "message", code })).toBe(true);
    expect(await mac.verify({ key, data: "other", code })).toBe(false);
    expect(await mac.verify({ key: await mac.generateKey(), data: "message", code })).toBe(false);
  });

  test("generates 512-bit keys, not exportable by default", async () => {
    const key = await mac.generateKey();
    expect(key.extractable).toBe(false);
    await expect(mac.exportKey({ key: key as never, format: "raw" })).rejects.toThrow(
      new TypeError("key is not exportable: generate or import it with { exportable: true }"),
    );
    const exportable = await mac.generateKey({ exportable: true });
    expect(await mac.exportKey({ key: exportable, format: "raw" })).toHaveLength(64);
  });

  test("imports and exports raw and JWK keys", async () => {
    const material = new Uint8Array(64).fill(7);
    const key = await mac.importKey({ format: "raw", serializedKey: material, exportable: true });
    expect(await mac.exportKey({ key, format: "raw" })).toEqual(material);
    const jwk = await mac.exportKey({ key, format: "jwk" });
    expect(jwk).toMatchObject({ kty: "oct", alg: "HS256" });
    const again = await mac.importKey({ format: "jwk", serializedKey: jwk });
    const code = await mac.create({ key, data: "x" });
    expect(await mac.verify({ key: again, data: "x", code })).toBe(true);
    expect(again.extractable).toBe(false);
  });

  test("checks JWKs against the algorithm", async () => {
    const jwk = { kty: "oct", k: "AAAA" };
    await expect(
      mac.importKey({ format: "jwk", serializedKey: { ...jwk, alg: "HS512" } }),
    ).rejects.toThrow(
      new TypeError("Could not import the authentication key: JWK alg is HS512, expected HS256"),
    );
    await expect(mac.importKey({ format: "jwk", serializedKey: { kty: "EC" } })).rejects.toThrow(
      new TypeError("Could not import the authentication key: JWK kty is EC, expected oct"),
    );
    // ext and key_ops are the caller's options, never the JWK's.
    const key = await mac.importKey({
      format: "jwk",
      serializedKey: { ...jwk, ext: false, key_ops: ["verify"] },
      exportable: true,
    });
    expect(key.extractable).toBe(true);
    expect(key.usages).toEqual(expect.arrayContaining(["sign", "verify"]));
  });

  test("refuses bad arguments", async () => {
    const key = await mac.generateKey();
    await expect(mac.create({ key: {} as never, data: "x" })).rejects.toThrow(
      new TypeError("key must be a secret key allowed to sign"),
    );
    await expect(
      mac.verify({ key: "key" as never, data: "x", code: new Uint8Array() }),
    ).rejects.toThrow(TypeError);
    await expect(mac.verify({ key, data: "x", code: [] as never })).rejects.toThrow(
      new TypeError("code must be a Uint8Array"),
    );
    await expect(mac.generateKey({ exportable: "yes" as never })).rejects.toThrow(
      new TypeError("exportable must be a boolean"),
    );
    await expect(
      mac.importKey({ format: "pem", serializedKey: new Uint8Array() } as never),
    ).rejects.toThrow(new TypeError('format must be "raw" or "jwk"'));
    await expect(mac.importKey({ format: "jwk", serializedKey: "{}" } as never)).rejects.toThrow(
      new TypeError("serializedKey must be a JWK object"),
    );
    await expect(mac.importKey({ format: "raw", serializedKey: "abc" } as never)).rejects.toThrow(
      new TypeError("serializedKey must be a Uint8Array"),
    );
    await expect(mac.importKey({ format: "raw", serializedKey: new Uint8Array() })).rejects.toThrow(
      /^Could not import the authentication key: /,
    );
    const exportable = await mac.generateKey({ exportable: true });
    await expect(mac.exportKey({ key: exportable, format: "pem" as never })).rejects.toThrow(
      TypeError,
    );
  });

  test("turns WebCrypto failures into TypeErrors, and false on verify", async () => {
    await expect(mac.create({ key: fakeKey("secret", ["sign"]), data: "x" })).rejects.toThrow(
      /^Could not create the authentication code: /,
    );
    expect(
      await mac.verify({ key: fakeKey("secret", ["verify"]), data: "x", code: new Uint8Array(32) }),
    ).toBe(false);
  });

  test.each([
    [sha384HashAlgorithm, 128, 48, "HS384"],
    [sha512HashAlgorithm, 128, 64, "HS512"],
  ])("follows %o: %d-byte keys, %d-byte codes", async (algorithm, keyBytes, codeBytes, alg) => {
    const { messageAuthentication } = createCryptographyProvider()
      .asNative()
      .withHashAlgorithm(algorithm)
      .create();
    const key = await messageAuthentication.generateKey({ exportable: true });
    expect(await messageAuthentication.exportKey({ key, format: "raw" })).toHaveLength(keyBytes);
    expect(await messageAuthentication.exportKey({ key, format: "jwk" })).toMatchObject({ alg });
    expect(await messageAuthentication.create({ key, data: "x" })).toHaveLength(codeBytes);
  });
});

describe("encryption", () => {
  const { encryption } = createCryptographyProvider().asNative().create();

  test("encrypts under a fresh 12-byte nonce, and decrypts", async () => {
    const key = await encryption.generateKey();
    const first = await encryption.encrypt({ key, data: "secret" });
    const second = await encryption.encrypt({ key, data: "secret" });
    expect(first.nonce).toHaveLength(12);
    expect(first.data).toHaveLength(6 + 16);
    expect(first.nonce).not.toEqual(second.nonce);
    expect(new TextDecoder().decode(await encryption.decrypt({ key, encrypted: first }))).toBe(
      "secret",
    );
  });

  test("encrypts empty data", async () => {
    const key = await encryption.generateKey();
    const encrypted = await encryption.encrypt({ key, data: new Uint8Array() });
    expect(encrypted.data).toHaveLength(16);
    expect(await encryption.decrypt({ key, encrypted })).toEqual(new Uint8Array());
  });

  test("authenticates the associated data", async () => {
    const key = await encryption.generateKey();
    const encrypted = await encryption.encrypt({ key, data: "secret", additionalData: "record 1" });
    expect(await encryption.decrypt({ key, encrypted, additionalData: "record 1" })).toHaveLength(
      6,
    );
    await expect(
      encryption.decrypt({ key, encrypted, additionalData: "record 2" }),
    ).rejects.toThrow(DecryptionError);
    await expect(encryption.decrypt({ key, encrypted })).rejects.toThrow(DecryptionError);
  });

  test("throws a DecryptionError on tampering or a wrong key", async () => {
    const key = await encryption.generateKey();
    const encrypted = await encryption.encrypt({ key, data: "secret" });
    const tampered = {
      ...encrypted,
      data: encrypted.data.map((byte, i) => (i === 0 ? byte ^ 1 : byte)),
    };
    const error = await encryption
      .decrypt({ key, encrypted: tampered })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(DecryptionError);
    expect(error).toMatchObject({
      name: "DecryptionError",
      message: "Decryption failed: the data, key, nonce or associated data do not match",
    });
    expect((error as Error).cause).toBeDefined();
    await expect(
      encryption.decrypt({ key: await encryption.generateKey(), encrypted }),
    ).rejects.toThrow(DecryptionError);
  });

  test("imports and exports raw and JWK keys", async () => {
    const material = new Uint8Array(32).fill(9);
    const key = await encryption.importKey({
      format: "raw",
      serializedKey: material,
      exportable: true,
    });
    expect(await encryption.exportKey({ key, format: "raw" })).toEqual(material);
    const jwk = await encryption.exportKey({ key, format: "jwk" });
    expect(jwk).toMatchObject({ kty: "oct", alg: "A256GCM" });
    const again = await encryption.importKey({ format: "jwk", serializedKey: jwk });
    const encrypted = await encryption.encrypt({ key, data: "x" });
    expect(await encryption.decrypt({ key: again, encrypted })).toEqual(Uint8Array.of(0x78));
    expect((await encryption.generateKey({ exportable: true })).extractable).toBe(true);
  });

  test("refuses keys that are not 256 bits", async () => {
    await expect(
      encryption.importKey({ format: "raw", serializedKey: new Uint8Array(16) }),
    ).rejects.toThrow(
      new TypeError("Could not import the encryption key: an AES-256 key is 32 bytes, got 16"),
    );
  });

  test("refuses bad arguments", async () => {
    const key = await encryption.generateKey();
    const encrypted = await encryption.encrypt({ key, data: "x" });
    await expect(
      encryption.encrypt({ key: fakeKey("secret", ["decrypt"]), data: "x" }),
    ).rejects.toThrow(new TypeError("key must be a secret key allowed to encrypt"));
    await expect(
      encryption.encrypt({ key, data: "x", additionalData: 3 as never }),
    ).rejects.toThrow(new TypeError("additionalData must be a Uint8Array or a string"));
    await expect(encryption.decrypt({ key, encrypted: undefined as never })).rejects.toThrow(
      new TypeError("encrypted must be what encrypt returned"),
    );
    await expect(
      encryption.decrypt({ key, encrypted: { nonce: "n", data: encrypted.data } as never }),
    ).rejects.toThrow(new TypeError("encrypted.nonce must be a Uint8Array"));
    await expect(
      encryption.decrypt({ key, encrypted: { nonce: encrypted.nonce, data: [] } as never }),
    ).rejects.toThrow(new TypeError("encrypted.data must be a Uint8Array"));
    await expect(
      encryption.decrypt({ key, encrypted: { nonce: new Uint8Array(16), data: encrypted.data } }),
    ).rejects.toThrow(new RangeError("encrypted.nonce must be 12 bytes, got 16"));
    await expect(
      encryption.exportKey({ key: { type: "secret", usages: "encrypt" } as never, format: "raw" }),
    ).rejects.toThrow(TypeError);
  });

  test("turns WebCrypto failures into TypeErrors", async () => {
    await expect(
      encryption.encrypt({ key: fakeKey("secret", ["encrypt"]), data: "x" }),
    ).rejects.toThrow(/^Could not encrypt: /);
  });
});

describe.each([
  ["Ed25519", ed25519SigningAlgorithm, 32, 64, "OKP", "Ed25519"],
  ["ECDSA P-256", ecdsaP256SigningAlgorithm, 65, 64, "EC", "ES256"],
  ["ECDSA P-384", ecdsaP384SigningAlgorithm, 97, 96, "EC", "ES384"],
])("signing with %s", (_, algorithm, publicKeyBytes, signatureBytes, kty, alg) => {
  const { signing } = createCryptographyProvider()
    .asNative()
    .withSigningAlgorithm(algorithm)
    .create();

  test("signs and verifies", async () => {
    const { privateKey, publicKey } = await signing.generateKeyPair();
    const signature = await signing.sign({ privateKey, data: "message" });
    expect(signature).toHaveLength(signatureBytes);
    expect(await signing.verify({ publicKey, data: "message", signature })).toBe(true);
    expect(await signing.verify({ publicKey, data: "other", signature })).toBe(false);
    expect(await signing.verify({ publicKey, data: "message", signature: new Uint8Array(3) })).toBe(
      false,
    );
    expect(privateKey.extractable).toBe(false);
    expect(publicKey.extractable).toBe(true);
  });

  test("imports and exports keys in every format", async () => {
    const { privateKey, publicKey } = await signing.generateKeyPair({ exportable: true });
    const raw = await signing.exportPublicKey({ key: publicKey, format: "raw" });
    expect(raw).toHaveLength(publicKeyBytes);
    const spki = await signing.exportPublicKey({ key: publicKey, format: "spki" });
    const publicJwk = await signing.exportPublicKey({ key: publicKey, format: "jwk" });
    expect(publicJwk).toMatchObject({ kty, alg });
    const pkcs8 = await signing.exportPrivateKey({ key: privateKey, format: "pkcs8" });
    const privateJwk = await signing.exportPrivateKey({ key: privateKey, format: "jwk" });
    expect(privateJwk).toMatchObject({ kty, alg });

    const signature = await signing.sign({
      privateKey: await signing.importPrivateKey({ format: "pkcs8", serializedKey: pkcs8 }),
      data: "x",
    });
    const fromJwk = await signing.importPrivateKey({
      format: "jwk",
      serializedKey: privateJwk,
      exportable: true,
    });
    expect(fromJwk.extractable).toBe(true);
    const second = await signing.sign({ privateKey: fromJwk, data: "x" });
    for (const source of [
      { format: "raw", serializedKey: raw },
      { format: "spki", serializedKey: spki },
      { format: "jwk", serializedKey: publicJwk },
    ] as const) {
      const imported = await signing.importPublicKey(source);
      expect(await signing.verify({ publicKey: imported, data: "x", signature })).toBe(true);
      expect(await signing.verify({ publicKey: imported, data: "x", signature: second })).toBe(
        true,
      );
    }
  });

  test("never exports a private key that is not exportable", async () => {
    const { privateKey } = await signing.generateKeyPair();
    await expect(
      signing.exportPrivateKey({ key: privateKey as never, format: "pkcs8" }),
    ).rejects.toThrow(
      new TypeError("key is not exportable: generate or import it with { exportable: true }"),
    );
  });

  test("refuses keys of the wrong kind", async () => {
    const { privateKey, publicKey } = await signing.generateKeyPair();
    await expect(signing.sign({ privateKey: publicKey as never, data: "x" })).rejects.toThrow(
      new TypeError("privateKey must be a private key allowed to sign"),
    );
    await expect(
      signing.verify({ publicKey: privateKey as never, data: "x", signature: new Uint8Array(64) }),
    ).rejects.toThrow(new TypeError("publicKey must be a public key allowed to verify"));
    await expect(
      signing.exportPublicKey({ key: privateKey as never, format: "raw" }),
    ).rejects.toThrow(TypeError);
    await expect(
      signing.importPublicKey({ format: "raw", serializedKey: new Uint8Array(5) }),
    ).rejects.toThrow(/^Could not import the public key: /);
    await expect(
      signing.importPrivateKey({ format: "pkcs8", serializedKey: new Uint8Array(5) }),
    ).rejects.toThrow(/^Could not import the private key: /);
    await expect(
      signing.importPrivateKey({ format: "raw", serializedKey: new Uint8Array(5) } as never),
    ).rejects.toThrow(new TypeError('format must be "pkcs8" or "jwk"'));
  });

  test("turns WebCrypto failures into TypeErrors, and false on verify", async () => {
    await expect(
      signing.sign({ privateKey: fakeKey("private", ["sign"]), data: "x" }),
    ).rejects.toThrow(/^Could not sign: /);
    expect(
      await signing.verify({
        publicKey: fakeKey("public", ["verify"]),
        data: "x",
        signature: new Uint8Array(64),
      }),
    ).toBe(false);
  });
});

describe("Ed25519 JWKs", () => {
  const { signing } = createCryptographyProvider().asNative().create();

  test.each(["Ed25519", "EdDSA", undefined])("accepts alg %s on import", async (alg) => {
    const { publicKey } = await signing.generateKeyPair();
    const { alg: _, ...jwk } = await signing.exportPublicKey({ key: publicKey, format: "jwk" });
    const imported = await signing.importPublicKey({
      format: "jwk",
      serializedKey: alg === undefined ? jwk : { ...jwk, alg },
    });
    expect(await signing.exportPublicKey({ key: imported, format: "raw" })).toEqual(
      await signing.exportPublicKey({ key: publicKey, format: "raw" }),
    );
  });

  test("refuses another curve or algorithm", async () => {
    const { publicKey } = await signing.generateKeyPair();
    const jwk = await signing.exportPublicKey({ key: publicKey, format: "jwk" });
    await expect(
      signing.importPublicKey({ format: "jwk", serializedKey: { ...jwk, crv: "X25519" } }),
    ).rejects.toThrow(
      new TypeError("Could not import the public key: JWK crv is X25519, expected Ed25519"),
    );
    await expect(
      signing.importPublicKey({ format: "jwk", serializedKey: { ...jwk, alg: "ES256" } }),
    ).rejects.toThrow(
      new TypeError("Could not import the public key: JWK alg is ES256, expected Ed25519 or EdDSA"),
    );
  });

  test.each([null, "{}"])("the algorithm refuses a JWK that is %j", async (data) => {
    await expect(
      ed25519SigningAlgorithm.importPublicKey({ format: "jwk", serializedKey: data as never }),
    ).rejects.toThrow(new TypeError("Could not import the public key: A JWK must be an object"));
  });
});

describe("key checks", () => {
  const { signing } = createCryptographyProvider().asNative().create();
  const message = "privateKey must be a private key allowed to sign";

  test.each([
    ["undefined", undefined],
    ["a string", "private"],
    ["a public key", { type: "public", usages: ["sign"] }],
    ["usages that are not an array", { type: "private", usages: "sign" }],
    ["a key not allowed to sign", { type: "private", usages: ["verify"] }],
  ])("refuses %s", async (_, privateKey) => {
    await expect(signing.sign({ privateKey: privateKey as never, data: "x" })).rejects.toThrow(
      new TypeError(message),
    );
  });
});

describe("algorithm resolution", () => {
  const missing = unsupported(ed25519SigningAlgorithm, "Missing");

  test("a strict provider throws UnsupportedAlgorithmError on first use", async () => {
    const provider = createCryptographyProvider().asNative().withSigningAlgorithm(missing).create();
    expect(provider.signing.algorithm).toBe(missing);
    const error = await provider.signing.generateKeyPair().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(UnsupportedAlgorithmError);
    expect(error).toMatchObject({
      name: "UnsupportedAlgorithmError",
      message: "Missing is not supported by this runtime",
      algorithm: missing,
    });
    await expect(provider.assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
  });

  test("falls back to the first supported algorithm", async () => {
    const provider = createCryptographyProvider()
      .asNative()
      .withSigningAlgorithm(missing)
      .withBestEffort({
        signing: [unsupported(ed25519SigningAlgorithm, "Also missing"), ecdsaP256SigningAlgorithm],
      })
      .create();
    expect(() => provider.signing.algorithm).toThrow(
      new Error(
        "The Missing algorithm has fallbacks and is not resolved yet: call assertUsable() first",
      ),
    );
    await provider.assertUsable();
    expect(provider.signing.algorithm).toBe(ecdsaP256SigningAlgorithm);
    const { publicKey } = await provider.signing.generateKeyPair();
    expect(publicKey.algorithm.name).toBe("ECDSA");
  });

  test("names the fallbacks when none is supported", async () => {
    const provider = createCryptographyProvider()
      .asNative()
      .withSigningAlgorithm(missing)
      .withBestEffort({ signing: [unsupported(ed25519SigningAlgorithm, "Other")] })
      .create();
    await expect(provider.assertUsable()).rejects.toThrow(
      "Missing is not supported by this runtime, nor its fallbacks Other",
    );
  });

  test("resolves once, but retries after a failure", async () => {
    let supported = false;
    const isSupported = vi.fn(async () => supported);
    const flaky: ISigningAlgorithm = { ...ed25519SigningAlgorithm, isSupported };
    const provider = createCryptographyProvider().asNative().withSigningAlgorithm(flaky).create();
    await expect(provider.assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
    supported = true;
    await provider.assertUsable();
    await provider.assertUsable();
    await provider.signing.generateKeyPair();
    expect(isSupported).toHaveBeenCalledTimes(2);
  });

  test("withBestEffort({}) means no fallback", () => {
    const provider = createCryptographyProvider().asNative().withBestEffort({}).create();
    expect(provider.signing.algorithm).toBe(ed25519SigningAlgorithm);
  });

  test.each([null, "ecdsa"])("withBestEffort refuses %s", (value) => {
    expect(() =>
      createCryptographyProvider()
        .asNative()
        .withBestEffort(value as never),
    ).toThrow(
      new TypeError(
        "withBestEffort takes an object, e.g. { signing: [ecdsaP256SigningAlgorithm] }",
      ),
    );
  });

  test("withBestEffort refuses bad arguments", () => {
    expect(() =>
      createCryptographyProvider()
        .asNative()
        .withBestEffort({ signing: ecdsaP256SigningAlgorithm as never }),
    ).toThrow(new TypeError("bestEffort.signing must be an array of signing algorithms"));
  });

  test("the built-in algorithms are supported here", async () => {
    for (const algorithm of [
      sha256HashAlgorithm,
      sha384HashAlgorithm,
      sha512HashAlgorithm,
      aesGcm256EncryptionAlgorithm,
      ed25519SigningAlgorithm,
      ecdsaP256SigningAlgorithm,
      ecdsaP384SigningAlgorithm,
    ]) {
      expect(await algorithm.isSupported()).toBe(true);
    }
    const provider: ICryptographyProvider = createCryptographyProvider().asNative().create();
    await expect(provider.assertUsable()).resolves.toBeUndefined();
  });
});
