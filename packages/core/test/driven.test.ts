import { describe, expect, test } from "vite-plus/test";
import {
  UnsupportedAlgorithmError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
  sha512HashAlgorithm,
  testSigningKeyPairs,
  type IRandomByteSource,
} from "../src/deterministic.ts";
import { createCryptographyProvider as createSystem } from "../src/index.ts";
import { hex, unhex } from "./helpers.ts";

/** A source counting 0, 1, 2, … across calls, recording each requested length. */
function countingSource(): IRandomByteSource & { lengths: number[] } {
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
const replaying = (...draws: Uint8Array[]): IRandomByteSource => ({
  generateBytes: () => draws.shift() ?? new Uint8Array(0),
});

const driven = (randomBytes: IRandomByteSource) =>
  createCryptographyProvider().asDrivenBy((drive) => drive.withRandomBytes(randomBytes));

describe("asDrivenBy", () => {
  test("draws random bytes and nonces from the source, one call each", async () => {
    const source = countingSource();
    const provider = driven(source).create();
    expect(provider.secureRandomness.generateBytes({ length: 3 })).toEqual(Uint8Array.of(0, 1, 2));
    const key = await provider.encryption.importKey({ format: "raw", data: new Uint8Array(32) });
    const { nonce } = await provider.encryption.encrypt({ key, data: "x" });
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

  test("derives an ECDSA P-256 key pair, skipping draws that are no valid scalar", async () => {
    const expected = testSigningKeyPairs.ecdsaP256[0]!;
    const order = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    const scalar = expected.privateKey.subarray(36, 68);
    const provider = driven(replaying(new Uint8Array(32), order, scalar))
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const { privateKey, publicKey } = await provider.signing.generateKeyPair();
    expect(hex(await provider.signing.exportPublicKey({ key: publicKey, format: "raw" }))).toBe(
      hex(expected.publicKey),
    );

    // Signatures are reproducible (RFC 6979) and verify with a native provider.
    const signature = await provider.signing.sign({ privateKey, data: "x" });
    expect(await provider.signing.sign({ privateKey, data: "x" })).toEqual(signature);
    const system = createSystem()
      .asNative()
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const imported = await system.signing.importPublicKey({
      format: "raw",
      data: expected.publicKey,
    });
    expect(await system.signing.verify({ publicKey: imported, data: "x", signature })).toBe(true);
  });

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
      new TypeError("asDrivenBy() needs a source: call drive.withRandomBytes(source)"),
    );
    expect(() => start.asDrivenBy((drive) => drive.withRandomBytes({} as never))).toThrow(
      new TypeError("withRandomBytes() needs a source with a generateBytes({ length }) method"),
    );
  });

  test("takes the last source set", () => {
    const provider = createCryptographyProvider()
      .asDrivenBy((drive) =>
        drive
          .withRandomBytes(replaying(Uint8Array.of(1)))
          .withRandomBytes(replaying(Uint8Array.of(2))),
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
