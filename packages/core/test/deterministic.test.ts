import { afterEach, describe, expect, test, vi } from "vite-plus/test";
import {
  UnsupportedAlgorithmError,
  aesGcm256EncryptionAlgorithm,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
  sha256HashAlgorithm,
  sha512HashAlgorithm,
  testSigningKeyPairs,
  type IArrangedCryptographyOptions,
} from "../src/deterministic.ts";
import { createCryptographyProvider as createNative } from "../src/index.ts";
import { hex } from "./helpers.ts";

afterEach(() => {
  vi.unstubAllGlobals();
});

/** The object `asArranged()` hands its callback, to test declarations one by one. */
function arrangeOptions(): IArrangedCryptographyOptions {
  let captured: IArrangedCryptographyOptions | undefined;
  createCryptographyProvider().asArranged((arrange) => (captured = arrange));
  return captured!;
}

const bytes = (length: number, fill: number) => new Uint8Array(length).fill(fill);
const exhausted = (name: string, count: number) =>
  `The ${name} sequence has no value left after ${count} calls; ` +
  'pass { whenExhausted: "cycle" } or { whenExhausted: "repeatLast" } to keep going';

describe("createCryptographyProvider (deterministic)", () => {
  test("defaults to the native algorithms", () => {
    const provider = createCryptographyProvider().asArranged().create();
    expect(provider.hashing.algorithm).toBe(sha256HashAlgorithm);
    expect(provider.encryption.algorithm).toBe(aesGcm256EncryptionAlgorithm);
    expect(provider.signing.algorithm).toBe(ed25519SigningAlgorithm);
  });

  test("takes other algorithms", () => {
    const provider = createCryptographyProvider()
      .asArranged()
      .withHashAlgorithm(sha512HashAlgorithm)
      .withEncryptionAlgorithm(aesGcm256EncryptionAlgorithm)
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    expect(provider.hashing.algorithm).toBe(sha512HashAlgorithm);
    expect(provider.signing.algorithm).toBe(ecdsaP256SigningAlgorithm);
  });

  test("throws a TypeError on a runtime without WebCrypto", () => {
    vi.stubGlobal("crypto", undefined);
    expect(() => createCryptographyProvider().asArranged().create()).toThrow(TypeError);
  });

  test("names the builder methods when a value is not declared", async () => {
    const provider = createCryptographyProvider().asArranged().create();
    expect(() => provider.secureRandomness.generateBytes({ length: 1 })).toThrow(
      new TypeError(
        "secureRandomness.generateBytes() needs a declared value: call withFixedRandomBytes() or withRandomBytesSequence() on the builder",
      ),
    );
    await expect(provider.encryption.generateKey()).rejects.toThrow(
      /withFixedEncryptionKey\(\) or withEncryptionKeySequence\(\)/,
    );
    await expect(provider.messageAuthentication.generateKey()).rejects.toThrow(
      /withFixedAuthenticationKey\(\) or withAuthenticationKeySequence\(\)/,
    );
    await expect(provider.signing.generateKeyPair()).rejects.toThrow(
      /withFixedSigningKeyPair\(\) or withSigningKeyPairSequence\(\)/,
    );
    const key = await provider.encryption.importKey({ format: "raw", serializedKey: bytes(32, 1) });
    await expect(provider.encryption.encrypt({ key, plainData: "x" })).rejects.toThrow(
      /withFixedNonce\(\) or withNonceSequence\(\)/,
    );
  });
});

describe("asArranged", () => {
  test("refuses a bad callback", () => {
    const start = createCryptographyProvider();
    expect(() => start.asArranged(null as never)).toThrow(
      new TypeError("asArranged takes a callback, e.g. asArranged((options) => options.with…())"),
    );
    expect(() => start.asArranged((() => ({})) as never)).toThrow(
      new TypeError("asArranged's callback must return the object it was given"),
    );
  });
});

describe("secureRandomness", () => {
  test("Fixed: the same bytes every time, as copies", () => {
    const declared = Uint8Array.of(1, 2, 3);
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedRandomBytes(declared))
      .create();
    declared[0] = 9;
    const first = provider.secureRandomness.generateBytes({ length: 3 });
    first[1] = 9;
    expect(first).toEqual(Uint8Array.of(1, 9, 3));
    expect(provider.secureRandomness.generateBytes({ length: 3 })).toEqual(Uint8Array.of(1, 2, 3));
  });

  test("Sequence: each value once, then a RangeError", () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange.withRandomBytesSequence([Uint8Array.of(1), Uint8Array.of(2)]),
      )
      .create();
    expect(provider.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(1));
    expect(provider.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(2));
    expect(() => provider.secureRandomness.generateBytes({ length: 1 })).toThrow(
      new RangeError(exhausted("random bytes", 2)),
    );
  });

  test("each created provider reads its Sequences from the first value", () => {
    const builder = createCryptographyProvider().asArranged((arrange) =>
      arrange.withRandomBytesSequence([Uint8Array.of(1), Uint8Array.of(2)]),
    );
    const first = builder.create();
    expect(first.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(1));
    const second = builder.create();
    expect(second.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(1));
    expect(first.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(2));
  });

  test("the requested length must match the declared bytes", () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedRandomBytes(Uint8Array.of(1, 2)))
      .create();
    expect(() => provider.secureRandomness.generateBytes({ length: 3 })).toThrow(
      new RangeError(
        "secureRandomness.generateBytes() asked for 3 bytes, the declared bytes hold 2",
      ),
    );
  });

  test("a declaration made once the callback returned doesn't change the builder", () => {
    let late = (): void => {};
    const builder = createCryptographyProvider().asArranged((arrange) => {
      late = () => {
        arrange.withFixedRandomBytes(Uint8Array.of(9));
      };
      return arrange.withFixedRandomBytes(Uint8Array.of(1));
    });
    late();
    const { secureRandomness } = builder.create();
    expect(secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(1));
  });

  test("a later declaration replaces the earlier one", () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange.withRandomBytesSequence([Uint8Array.of(1)]).withFixedRandomBytes(Uint8Array.of(7)),
      )
      .create();
    expect(provider.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(7));
    expect(provider.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(7));
  });

  test("refuses bad declarations", () => {
    const builder = arrangeOptions();
    expect(() => builder.withFixedRandomBytes("abc" as never)).toThrow(
      new TypeError("bytes must be a Uint8Array"),
    );
    expect(() => builder.withRandomBytesSequence(Uint8Array.of(1) as never)).toThrow(
      new TypeError("The random bytes sequence must be an array"),
    );
    expect(() => builder.withRandomBytesSequence([Uint8Array.of(1), 2 as never])).toThrow(
      new TypeError("random bytes [1] must be a Uint8Array"),
    );
  });
});

describe("Sequence end (whenExhausted)", () => {
  const one = Uint8Array.of(1);
  const two = Uint8Array.of(2);
  const draw = (provider: {
    secureRandomness: { generateBytes(o: { length: number }): Uint8Array };
  }) => provider.secureRandomness.generateBytes({ length: 1 })[0];

  test('"cycle" starts again from the first value', () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange.withRandomBytesSequence([one, two], { whenExhausted: "cycle" }),
      )
      .create();
    expect([
      draw(provider),
      draw(provider),
      draw(provider),
      draw(provider),
      draw(provider),
    ]).toEqual([1, 2, 1, 2, 1]);
  });

  test('"repeatLast" keeps the last value', () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange.withRandomBytesSequence([one, two], { whenExhausted: "repeatLast" }),
      )
      .create();
    expect([draw(provider), draw(provider), draw(provider), draw(provider)]).toEqual([1, 2, 2, 2]);
  });

  test('"throw" is the default, and keeps throwing', () => {
    for (const options of [undefined, {}, { whenExhausted: "throw" } as const]) {
      const provider = createCryptographyProvider()
        .asArranged((arrange) => arrange.withRandomBytesSequence([one], options))
        .create();
      expect(draw(provider)).toBe(1);
      expect(() => draw(provider)).toThrow(new RangeError(exhausted("random bytes", 1)));
      expect(() => draw(provider)).toThrow(new RangeError(exhausted("random bytes", 1)));
    }
  });

  test("an empty Sequence throws on first use, or when declared to cycle or repeat", () => {
    const builder = arrangeOptions();
    expect(() =>
      draw(
        createCryptographyProvider()
          .asArranged((arrange) => arrange.withRandomBytesSequence([]))
          .create(),
      ),
    ).toThrow(new RangeError(exhausted("random bytes", 0)));
    expect(() => builder.withNonceSequence([], { whenExhausted: "cycle" })).toThrow(
      new RangeError('An empty nonce sequence can\'t use whenExhausted "cycle"'),
    );
    expect(() => builder.withSigningKeyPairSequence([], { whenExhausted: "repeatLast" })).toThrow(
      new RangeError('An empty signing key pair sequence can\'t use whenExhausted "repeatLast"'),
    );
  });

  test("every Sequence takes the option", async () => {
    const pair = testSigningKeyPairs.ed25519[0]!;
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange
          .withNonceSequence([bytes(12, 1)], { whenExhausted: "repeatLast" })
          .withEncryptionKeySequence([bytes(32, 2)], { whenExhausted: "cycle" })
          .withAuthenticationKeySequence([bytes(32, 3)], { whenExhausted: "repeatLast" })
          .withSigningKeyPairSequence([pair], { whenExhausted: "cycle" }),
      )
      .create();
    for (let call = 0; call < 2; call++) {
      const key = await provider.encryption.generateKey();
      expect((await provider.encryption.encrypt({ key, plainData: "x" })).nonce).toEqual(
        bytes(12, 1),
      );
      await provider.messageAuthentication.generateKey();
      await provider.signing.generateKeyPair();
    }
  });

  test("refuses bad options", () => {
    const builder = arrangeOptions();
    expect(() => builder.withRandomBytesSequence([one], "cycle" as never)).toThrow(
      new TypeError("The random bytes sequence options must be an object"),
    );
    expect(() => builder.withRandomBytesSequence([one], null as never)).toThrow(
      new TypeError("The random bytes sequence options must be an object"),
    );
    expect(() =>
      builder.withEncryptionKeySequence([one], { whenExhausted: "loop" as never }),
    ).toThrow(
      new TypeError(
        'The encryption key sequence option whenExhausted must be "throw", "cycle" or "repeatLast", not loop',
      ),
    );
  });

  test("asArranged() starts a fresh builder each time", () => {
    const start = createCryptographyProvider();
    const first = start.asArranged((arrange) => arrange.withFixedRandomBytes(one)).create();
    const second = start.asArranged().create();
    expect(draw(first)).toBe(1);
    expect(() => draw(second)).toThrow(TypeError);
  });
});

describe("encryption", () => {
  const key = bytes(32, 0x11);
  const nonce = bytes(12, 0x22);

  test("Fixed key and nonce give the same encrypted data every time", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedEncryptionKey(key).withFixedNonce(nonce))
      .create();
    const generated = await provider.encryption.generateKey();
    const first = await provider.encryption.encrypt({ key: generated, plainData: "secret" });
    const second = await provider.encryption.encrypt({
      key: await provider.encryption.generateKey(),
      plainData: "secret",
    });
    expect(first).toEqual(second);
    expect(first.nonce).toEqual(nonce);
    expect(await provider.encryption.decrypt({ key: generated, encrypted: first })).toEqual(
      new TextEncoder().encode("secret"),
    );
  });

  test("matches a native provider given the same key and nonce", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedEncryptionKey(key).withFixedNonce(nonce))
      .create();
    const encrypted = await provider.encryption.encrypt({
      key: await provider.encryption.generateKey(),
      plainData: "x",
    });
    const native = createNative().asNative().create();
    const nativeKey = await native.encryption.importKey({ format: "raw", serializedKey: key });
    expect(await native.encryption.decrypt({ key: nativeKey, encrypted })).toEqual(
      Uint8Array.of(0x78),
    );
  });

  test("Sequences: keys and nonces each once", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) =>
        arrange.withEncryptionKeySequence([key, bytes(32, 0x33)]).withNonceSequence([nonce]),
      )
      .create();
    const first = await provider.encryption.generateKey({ exportable: true });
    const second = await provider.encryption.generateKey({ exportable: true });
    expect(await provider.encryption.exportKey({ key: first, format: "raw" })).toEqual(key);
    expect(await provider.encryption.exportKey({ key: second, format: "raw" })).toEqual(
      bytes(32, 0x33),
    );
    await expect(provider.encryption.generateKey()).rejects.toThrow(
      new RangeError(exhausted("encryption key", 2)),
    );
    await provider.encryption.encrypt({ key: first, plainData: "x" });
    await expect(provider.encryption.encrypt({ key: first, plainData: "x" })).rejects.toThrow(
      new RangeError(exhausted("nonce", 1)),
    );
  });

  test("generated keys are not exportable by default", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedEncryptionKey(key))
      .create();
    expect((await provider.encryption.generateKey()).extractable).toBe(false);
  });

  test("the nonce length must match the algorithm", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedNonce(bytes(16, 1)))
      .create();
    const generated = await provider.encryption.importKey({ format: "raw", serializedKey: key });
    await expect(provider.encryption.encrypt({ key: generated, plainData: "x" })).rejects.toThrow(
      new RangeError("AES-256-GCM nonces are 12 bytes, the declared nonce holds 16"),
    );
  });

  test("refuses bad declarations", () => {
    const builder = arrangeOptions();
    expect(() => builder.withFixedNonce([] as never)).toThrow(
      new TypeError("nonce must be a Uint8Array"),
    );
    expect(() => builder.withNonceSequence([null as never])).toThrow(
      new TypeError("nonce [0] must be a Uint8Array"),
    );
    expect(() => builder.withFixedEncryptionKey("k" as never)).toThrow(TypeError);
    expect(() => builder.withEncryptionKeySequence("k" as never)).toThrow(TypeError);
  });
});

describe("messageAuthentication", () => {
  test("Fixed and Sequence keys", async () => {
    const key = bytes(64, 0x44);
    const fixed = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedAuthenticationKey(key))
      .create();
    const generated = await fixed.messageAuthentication.generateKey({ exportable: true });
    expect(await fixed.messageAuthentication.exportKey({ key: generated, format: "raw" })).toEqual(
      key,
    );
    const code = await fixed.messageAuthentication.create({ key: generated, data: "x" });
    const again = await fixed.messageAuthentication.generateKey();
    expect(await fixed.messageAuthentication.create({ key: again, data: "x" })).toEqual(code);

    const sequence = createCryptographyProvider()
      .asArranged((arrange) => arrange.withAuthenticationKeySequence([key]))
      .create();
    await sequence.messageAuthentication.generateKey();
    await expect(sequence.messageAuthentication.generateKey()).rejects.toThrow(
      new RangeError(exhausted("authentication key", 1)),
    );
  });

  test("refuses bad declarations", () => {
    expect(() =>
      createCryptographyProvider().asArranged((arrange) =>
        arrange.withFixedAuthenticationKey(1 as never),
      ),
    ).toThrow(TypeError);
    expect(() =>
      createCryptographyProvider().asArranged((arrange) =>
        arrange.withAuthenticationKeySequence([1 as never]),
      ),
    ).toThrow(new TypeError("authentication key [0] must be a Uint8Array"));
  });
});

describe("signing", () => {
  test("Ed25519: a Fixed key pair gives the same signature every time", async () => {
    const [pair] = testSigningKeyPairs.ed25519;
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedSigningKeyPair(pair!))
      .create();
    const { privateKey, publicKey } = await provider.signing.generateKeyPair();
    expect(await provider.signing.exportPublicKey({ key: publicKey, format: "raw" })).toEqual(
      pair!.publicKey,
    );
    const signature = await provider.signing.sign({ privateKey, data: "x" });
    expect(await provider.signing.sign({ privateKey, data: "x" })).toEqual(signature);
    expect(await provider.signing.verify({ publicKey, data: "x", signature })).toBe(true);
    expect(privateKey.extractable).toBe(false);
  });

  test("ECDSA: signatures follow RFC 6979, whatever the key's origin", async () => {
    const [pair] = testSigningKeyPairs.ecdsaP256;
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedSigningKeyPair(pair!))
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const { privateKey, publicKey } = await provider.signing.generateKeyPair({ exportable: true });
    const signature = await provider.signing.sign({ privateKey, data: "x" });
    expect(await provider.signing.sign({ privateKey, data: "x" })).toEqual(signature);
    expect(await provider.signing.verify({ publicKey, data: "x", signature })).toBe(true);

    // Imported, as PKCS#8 or JWK, exportable or not.
    const jwk = await provider.signing.exportPrivateKey({ key: privateKey, format: "jwk" });
    for (const imported of [
      await provider.signing.importPrivateKey({ format: "pkcs8", serializedKey: pair!.privateKey }),
      await provider.signing.importPrivateKey({ format: "jwk", serializedKey: jwk }),
      await provider.signing.importPrivateKey({
        format: "jwk",
        serializedKey: jwk,
        exportable: true,
      }),
    ]) {
      expect(hex(await provider.signing.sign({ privateKey: imported, data: "x" }))).toBe(
        hex(signature),
      );
    }

    // From elsewhere: only an exportable key shows its material.
    const native = createNative()
      .asNative()
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const foreign = await native.signing.importPrivateKey({
      format: "pkcs8",
      serializedKey: pair!.privateKey,
      exportable: true,
    });
    expect(hex(await provider.signing.sign({ privateKey: foreign, data: "x" }))).toBe(
      hex(signature),
    );
    const hidden = await native.signing.importPrivateKey({
      format: "pkcs8",
      serializedKey: pair!.privateKey,
    });
    await expect(provider.signing.sign({ privateKey: hidden, data: "x" })).rejects.toThrow(
      /^Could not sign: A deterministic ECDSA signature needs the private key's material/,
    );
  });

  test("Sequence of key pairs", async () => {
    const [first, second] = testSigningKeyPairs.ed25519;
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withSigningKeyPairSequence([first!, second!]))
      .create();
    const a = await provider.signing.generateKeyPair();
    const b = await provider.signing.generateKeyPair();
    expect(await provider.signing.exportPublicKey({ key: a.publicKey, format: "raw" })).toEqual(
      first!.publicKey,
    );
    expect(await provider.signing.exportPublicKey({ key: b.publicKey, format: "raw" })).toEqual(
      second!.publicKey,
    );
    await expect(provider.signing.generateKeyPair()).rejects.toThrow(
      new RangeError(exhausted("signing key pair", 2)),
    );
  });

  test("testSigningKeyPairs returns fresh copies", () => {
    const first = testSigningKeyPairs.ed25519;
    first[0]!.privateKey.fill(0);
    expect(testSigningKeyPairs.ed25519[0]!.privateKey).not.toEqual(first[0]!.privateKey);
    expect(testSigningKeyPairs.ecdsaP256).toHaveLength(3);
  });

  test("refuses bad declarations", () => {
    const builder = arrangeOptions();
    expect(() => builder.withFixedSigningKeyPair(null as never)).toThrow(TypeError);
    expect(() => builder.withFixedSigningKeyPair("pair" as never)).toThrow(
      new TypeError(
        "signing key pair must be { privateKey, publicKey }, e.g. from testSigningKeyPairs",
      ),
    );
    expect(() =>
      builder.withFixedSigningKeyPair({ privateKey: new Uint8Array() } as never),
    ).toThrow(new TypeError("signing key pair.publicKey must be a Uint8Array"));
    expect(() =>
      builder.withSigningKeyPairSequence([{ publicKey: new Uint8Array() } as never]),
    ).toThrow(new TypeError("signing key pair [0].privateKey must be a Uint8Array"));
  });
});

describe("unsupported algorithms", () => {
  test("withUnsupportedAlgorithms makes the provider throw like a runtime lacking them", async () => {
    const provider = createCryptographyProvider()
      .asArranged()
      .withUnsupportedAlgorithms([ed25519SigningAlgorithm])
      .create();
    await expect(provider.assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
    await expect(provider.signing.generateKeyPair()).rejects.toThrow(
      "Ed25519 is not supported by this runtime",
    );
  });

  test("and lets tests exercise fallbacks", async () => {
    const provider = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedSigningKeyPair(testSigningKeyPairs.ecdsaP256[0]!))
      .withUnsupportedAlgorithms([ed25519SigningAlgorithm])
      .withBestEffort({ signing: [ecdsaP256SigningAlgorithm] })
      .create();
    await provider.assertUsable();
    expect(provider.signing.algorithm).toBe(ecdsaP256SigningAlgorithm);
    const { privateKey } = await provider.signing.generateKeyPair();
    const signature = await provider.signing.sign({ privateKey, data: "x" });
    expect(await provider.signing.sign({ privateKey, data: "x" })).toEqual(signature);
  });

  test("refuses bad arguments", () => {
    expect(() =>
      createCryptographyProvider()
        .asArranged()
        .withUnsupportedAlgorithms(ed25519SigningAlgorithm as never),
    ).toThrow(new TypeError("withUnsupportedAlgorithms takes an array of algorithms"));
  });

  test.each([
    ["asArranged", () => createCryptographyProvider().asArranged()],
    [
      "asDrivenBy",
      () =>
        createCryptographyProvider().asDrivenBy((drive) =>
          drive.withSource({ generateBytes: ({ length }) => new Uint8Array(length) }),
        ),
    ],
  ])(
    "after %s, each setting returns a new builder and leaves its own unchanged",
    async (_, start) => {
      const base = start();
      const lacking = base.withUnsupportedAlgorithms([ed25519SigningAlgorithm]);
      const configured = lacking.withHashAlgorithm(sha512HashAlgorithm);
      expect(base.create().hashing.algorithm).toBe(sha256HashAlgorithm);
      expect(lacking.create().hashing.algorithm).toBe(sha256HashAlgorithm);
      expect(configured.create().hashing.algorithm).toBe(sha512HashAlgorithm);
      await expect(base.create().assertUsable()).resolves.toBeUndefined();
      await expect(lacking.create().assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
      await expect(configured.create().assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
    },
  );
});
