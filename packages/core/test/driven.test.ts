import { describe, expect, test } from "vite-plus/test";
import {
  UnsupportedAlgorithmError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  sha512HashAlgorithm,
  testSigningKeyPairs,
  type IRandomByteGenerator,
} from "../src/deterministic.ts";
import { createCryptographyProvider as createNative } from "../src/index.ts";
import { hex, unhex } from "./helpers.ts";

/** A source counting 0, 1, 2, … across calls, recording each requested length. */
function countingSource(): IRandomByteGenerator & { lengths: number[] } {
  let next = 0;
  const lengths: number[] = [];
  return {
    lengths,
    generateBytes({ length }) {
      lengths.push(length);
      return Uint8Array.from({ length }, () => next++ & 0xff);
    },
  };
}

/** A source returning `draws` in order. */
const replaying = (...draws: Uint8Array[]): IRandomByteGenerator => ({
  generateBytes: () => draws.shift() ?? new Uint8Array(0),
});

const driven = (randomBytes: IRandomByteGenerator) =>
  createCryptographyProvider().asDrivenBy((drive) => drive.withSource(randomBytes));

describe("asDrivenBy", () => {
  test("draws random bytes and nonces from the source, one call each", async () => {
    const source = countingSource();
    const provider = driven(source).create();
    expect(provider.secureRandomness.generateBytes({ length: 3 })).toEqual(Uint8Array.of(0, 1, 2));
    const key = await provider.encryption.importKey({
      format: "raw",
      serializedKey: new Uint8Array(32),
    });
    const { nonce } = await provider.encryption.encrypt({ key, plainData: "x" });
    expect(nonce).toEqual(Uint8Array.from({ length: 12 }, (_, index) => 3 + index));
    expect(source.lengths).toEqual([3, 12]);
  });

  test("derives raw keys of the algorithm's length", async () => {
    const source = countingSource();
    const provider = driven(source).withHashAlgorithm(sha512HashAlgorithm).create();
    const encryptionKey = await provider.encryption.generateKey({ exportable: true });
    expect(await provider.encryption.exportKey({ key: encryptionKey, format: "raw" })).toEqual(
      Uint8Array.from({ length: 32 }, (_, index) => index),
    );
    const authenticationKey = await provider.messageAuthentication.generateKey({
      exportable: true,
    });
    const raw = await provider.messageAuthentication.exportKey({
      key: authenticationKey,
      format: "raw",
    });
    expect(raw).toEqual(Uint8Array.from({ length: 128 }, (_, index) => 32 + index));
    expect(source.lengths).toEqual([32, 128]);
  });

  test("derives an Ed25519 key pair from a 32-byte seed", async () => {
    const expected = testSigningKeyPairs.ed25519[0]!;
    const provider = driven(replaying(expected.privateKey.subarray(16))).create();
    const { privateKey, publicKey } = await provider.signing.generateKeyPair({ exportable: true });
    expect(await provider.signing.exportPublicKey({ key: publicKey, format: "raw" })).toEqual(
      expected.publicKey,
    );
    expect(await provider.signing.exportPrivateKey({ key: privateKey, format: "pkcs8" })).toEqual(
      expected.privateKey,
    );
  });

  test.each([
    [
      ecdsaP256SigningAlgorithm,
      testSigningKeyPairs.ecdsaP256[0]!,
      [36, 68],
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ],
    [
      ecdsaP384SigningAlgorithm,
      testSigningKeyPairs.ecdsaP384[0]!,
      [35, 83],
      "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    ],
  ] as const)(
    "derives a $name key pair, skipping draws that are no valid scalar",
    async (algorithm, expected, [start, end], order) => {
      const scalar = expected.privateKey.subarray(start, end);
      const provider = driven(replaying(new Uint8Array(scalar.length), unhex(order), scalar))
        .withSigningAlgorithm(algorithm)
        .create();
      const { privateKey, publicKey } = await provider.signing.generateKeyPair({
        exportable: true,
      });
      expect(hex(await provider.signing.exportPublicKey({ key: publicKey, format: "raw" }))).toBe(
        hex(expected.publicKey),
      );
      expect(
        hex(await provider.signing.exportPrivateKey({ key: privateKey, format: "pkcs8" })),
      ).toBe(hex(expected.privateKey));

      // Signatures are reproducible (RFC 6979) and verify with a native provider.
      const signature = await provider.signing.sign({ privateKey, data: "x" });
      expect(await provider.signing.sign({ privateKey, data: "x" })).toEqual(signature);
      const native = createNative().asNative().create();
      const imported = await native.signing.importPublicKey({
        algorithm,
        format: "raw",
        serializedKey: expected.publicKey,
      });
      expect(await native.signing.verify({ publicKey: imported, data: "x", signature })).toBe(true);
    },
  );

  test("can't derive key pairs of other signing algorithms", async () => {
    const custom = { ...ed25519SigningAlgorithm, name: "Custom" };
    const provider = driven(countingSource()).withSigningAlgorithm(custom).create();
    await expect(provider.signing.generateKeyPair()).rejects.toThrow(
      new TypeError(
        "asDrivenBy() can't derive Custom key pairs: use asArranged() and declare them",
      ),
    );
  });

  test("copies what the source returns", () => {
    const shared = Uint8Array.of(1, 2);
    const provider = driven({ generateBytes: () => shared }).create();
    const drawn = provider.secureRandomness.generateBytes({ length: 2 });
    shared[0] = 9;
    expect(drawn).toEqual(Uint8Array.of(1, 2));
  });

  test("providers of one builder read the same source in turn", () => {
    const builder = driven(countingSource());
    const first = builder.create();
    const second = builder.create();
    expect(first.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(0));
    expect(second.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(1));
  });

  test("refuses a source result of the wrong kind or length", () => {
    const short = driven(replaying(Uint8Array.of(1))).create();
    expect(() => short.secureRandomness.generateBytes({ length: 2 })).toThrow(
      new TypeError("randomBytes.generateBytes({ length: 2 }) must return a Uint8Array of 2 bytes"),
    );
    const wrong = driven({ generateBytes: () => [1] as never }).create();
    expect(() => wrong.secureRandomness.generateBytes({ length: 1 })).toThrow(
      new TypeError("randomBytes.generateBytes({ length: 1 }) must return a Uint8Array of 1 bytes"),
    );
  });

  test("refuses a bad callback, a missing source or a bad source", () => {
    const start = createCryptographyProvider();
    expect(() => start.asDrivenBy(undefined as never)).toThrow(
      new TypeError("asDrivenBy takes a callback, e.g. asDrivenBy((options) => options.with…())"),
    );
    expect(() => start.asDrivenBy((() => ({})) as never)).toThrow(
      new TypeError("asDrivenBy's callback must return the object it was given"),
    );
    expect(() => start.asDrivenBy(((drive: unknown) => drive) as never)).toThrow(
      new TypeError("asDrivenBy() needs a source: call drive.withSource(source)"),
    );
    expect(() => start.asDrivenBy((drive) => drive.withSource({} as never))).toThrow(
      new TypeError("withSource() needs a source with a generateBytes({ length }) method"),
    );
  });

  test("takes the last source set", () => {
    const provider = createCryptographyProvider()
      .asDrivenBy((drive) =>
        drive.withSource(replaying(Uint8Array.of(1))).withSource(replaying(Uint8Array.of(2))),
      )
      .create();
    expect(provider.secureRandomness.generateBytes({ length: 1 })).toEqual(Uint8Array.of(2));
  });

  test("behaves as if the runtime lacked the given algorithms", async () => {
    const provider = driven(countingSource())
      .withUnsupportedAlgorithms([ed25519SigningAlgorithm])
      .create();
    await expect(provider.assertUsable()).rejects.toThrow(UnsupportedAlgorithmError);
  });
});
