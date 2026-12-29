import { generateKeyPairSync, sign as nodeSign, type KeyObject } from "node:crypto";
import { describe, expect, expectTypeOf, test } from "vite-plus/test";
import {
  UnsupportedAlgorithmError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ecdsaSignatureFromDer,
  ed25519SigningAlgorithm,
  rs256VerificationAlgorithm,
  type Exportable,
  type ISigningAlgorithm,
  type SigningPrivateKey,
  type SigningPublicKey,
} from "../src/index.ts";
import {
  createCryptographyProvider as createDeterministic,
  testSigningKeyPairs,
} from "../src/deterministic.ts";
import { toBase64Url } from "../src/bytes.ts";
import { hex, unhex } from "./helpers.ts";

/** What `crypto.subtle.generateKey` gives for a signing algorithm. */
interface NativeKeyPair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

const { signing } = createCryptographyProvider().asNative().create();
const message = new TextEncoder().encode("message");

/** Keys and signatures made by Node's own crypto module, as another program would. */
const foreign = {
  "ECDSA-P256": generateKeyPairSync("ec", { namedCurve: "P-256" }),
  "ECDSA-P384": generateKeyPairSync("ec", { namedCurve: "P-384" }),
  RS256: generateKeyPairSync("rsa", { modulusLength: 2048 }),
};
const spkiOf = (key: KeyObject) =>
  new Uint8Array(key.export({ format: "der", type: "spki" }) as Buffer);
const signedBy = (key: KeyObject, hash = "sha256") =>
  new Uint8Array(nodeSign(hash, message, key) as Buffer);

describe("an algorithm chosen on import", () => {
  test("one provider signs and verifies with keys of every algorithm", async () => {
    const pairs = [
      [ed25519SigningAlgorithm, testSigningKeyPairs.ed25519[0]!],
      [ecdsaP256SigningAlgorithm, testSigningKeyPairs.ecdsaP256[0]!],
      [ecdsaP384SigningAlgorithm, testSigningKeyPairs.ecdsaP384[0]!],
    ] as const;
    for (const [algorithm, { privateKey: pkcs8, publicKey: raw }] of pairs) {
      const privateKey = await signing.importPrivateKey({
        algorithm: algorithm as ISigningAlgorithm,
        format: "pkcs8",
        serializedKey: pkcs8,
        exportable: true,
      });
      const publicKey = await signing.importPublicKey({
        algorithm: algorithm as ISigningAlgorithm,
        format: "raw",
        serializedKey: raw,
      });
      const signature = await signing.sign({ privateKey, data: message });
      expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);
      expect(await signing.verify({ publicKey, data: "other", signature })).toBe(false);
      expect(await signing.exportPublicKey({ key: publicKey, format: "raw" })).toEqual(raw);
      expect(await signing.exportPrivateKey({ key: privateKey, format: "pkcs8" })).toEqual(pkcs8);
    }
  });

  test("a key made by WebCrypto itself is recognized from its own description", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, [
      "sign",
      "verify",
    ])) as NativeKeyPair;
    const signature = await signing.sign({
      privateKey: pair.privateKey as never,
      data: message,
    });
    expect(signature).toHaveLength(96);
    const publicKey = structuredClone(pair.publicKey) as never;
    expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);
  });

  test("a recognized key uses the provider's own algorithm of that name", async () => {
    const signature = Uint8Array.of(1);
    const replaced: ISigningAlgorithm = {
      ...ecdsaP256SigningAlgorithm,
      sign: async () => signature,
    };
    const provider = createCryptographyProvider()
      .asNative()
      .withBestEffort({ signing: [replaced] })
      .create();
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ])) as NativeKeyPair;
    expect(
      await provider.signing.sign({ privateKey: pair.privateKey as never, data: message }),
    ).toBe(signature);
  });

  test("a key keeps the custom algorithm it was generated or imported with", async () => {
    const verify = async () => true;
    const custom: ISigningAlgorithm<"Custom"> = {
      ...ed25519SigningAlgorithm,
      name: "Custom",
      verify,
    };
    const signature = new Uint8Array(1);
    const publicKey = await signing.importPublicKey({
      algorithm: custom,
      format: "raw",
      serializedKey: testSigningKeyPairs.ed25519[0]!.publicKey,
    });
    expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);

    const provider = createCryptographyProvider().asNative().withSigningAlgorithm(custom).create();
    const generated = await provider.signing.generateKeyPair();
    expect(await signing.verify({ publicKey: generated.publicKey, data: message, signature })).toBe(
      true,
    );
  });

  test("a deterministic provider signs with an imported key's algorithm (RFC 6979)", async () => {
    const provider = createDeterministic().asArranged().create();
    const { privateKey: data, publicKey: raw } = testSigningKeyPairs.ecdsaP384[0]!;
    const algorithm = ecdsaP384SigningAlgorithm;
    const privateKey = await provider.signing.importPrivateKey({
      algorithm,
      format: "pkcs8",
      serializedKey: data,
    });
    const signature = await provider.signing.sign({ privateKey, data: message });
    expect(await provider.signing.sign({ privateKey, data: message })).toEqual(signature);
    const publicKey = await signing.importPublicKey({
      algorithm,
      format: "raw",
      serializedKey: raw,
    });
    expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);
  });

  test("throws when the runtime lacks the algorithm", async () => {
    const provider = createDeterministic()
      .asArranged()
      .withUnsupportedAlgorithms([rs256VerificationAlgorithm])
      .create();
    const data = spkiOf(foreign.RS256.publicKey);
    await expect(
      provider.signing.importPublicKey({
        algorithm: rs256VerificationAlgorithm,
        serializedKey: data,
      }),
    ).rejects.toThrow(UnsupportedAlgorithmError);
    // The same for a key imported elsewhere.
    const publicKey = await signing.importPublicKey({
      algorithm: rs256VerificationAlgorithm,
      serializedKey: data,
    });
    await expect(
      provider.signing.verify({ publicKey, data: message, signature: new Uint8Array(256) }),
    ).rejects.toThrow(UnsupportedAlgorithmError);
  });

  test.each([null, "RS256", {}])("refuses %j as an algorithm", async (algorithm) => {
    await expect(
      signing.importPublicKey({ algorithm: algorithm as never, serializedKey: new Uint8Array(32) }),
    ).rejects.toThrow(
      new TypeError("algorithm must be a signing algorithm, e.g. ecdsaP256SigningAlgorithm"),
    );
  });
});

describe("the format of a public key", () => {
  test("is SPKI by default", async () => {
    const { publicKey } = await signing.generateKeyPair();
    const spki = await signing.exportPublicKey({ key: publicKey });
    expect(spki).toEqual(await signing.exportPublicKey({ key: publicKey, format: "spki" }));
    const imported = await signing.importPublicKey({ serializedKey: spki });
    expect(await signing.exportPublicKey({ key: imported })).toEqual(spki);
  });

  test("is one of the known ones", async () => {
    await expect(
      signing.importPublicKey({ format: "pem", serializedKey: new Uint8Array(1) } as never),
    ).rejects.toThrow(/^format must be "raw" or "spki" or "jwk"/);
  });
});

describe("exports are plain native formats", () => {
  test.each([
    [ecdsaP384SigningAlgorithm, { name: "ECDSA", namedCurve: "P-384" }],
    [rs256VerificationAlgorithm, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }],
  ] as const)("$name keys round-trip through WebCrypto", async (algorithm, native) => {
    const data = spkiOf(foreign[algorithm.name].publicKey);
    const key: SigningPublicKey = await signing.importPublicKey({
      algorithm: algorithm as ISigningAlgorithm,
      serializedKey: data,
    });
    expect(await signing.exportPublicKey({ key })).toEqual(data);
    const jwk = await signing.exportPublicKey({ key, format: "jwk" });
    const imported = await crypto.subtle.importKey("jwk", jwk as never, native, true, ["verify"]);
    expect(new Uint8Array(await crypto.subtle.exportKey("spki", imported))).toEqual(data);
    const back = await signing.importPublicKey({
      algorithm: algorithm as ISigningAlgorithm,
      format: "jwk",
      serializedKey: (await crypto.subtle.exportKey("jwk", imported)) as never,
    });
    expect(await signing.exportPublicKey({ key: back })).toEqual(data);
  });
});

describe("RS256", () => {
  const algorithm = rs256VerificationAlgorithm;
  const imported = () =>
    signing.importPublicKey({ algorithm, serializedKey: spkiOf(foreign.RS256.publicKey) });

  test("verifies signatures made elsewhere", async () => {
    const publicKey = await imported();
    const signature = signedBy(foreign.RS256.privateKey);
    expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);
    expect(await signing.verify({ publicKey, data: "other", signature })).toBe(false);
    expect(await signing.exportPublicKey({ key: publicKey, format: "jwk" })).toMatchObject({
      kty: "RSA",
      alg: "RS256",
    });
  });

  test("has no raw format", async () => {
    const reason = 'RS256 public keys have no raw format: use "spki", "jwk" or "cose"';
    // @ts-expect-error RSA has no raw format
    const importing = signing.importPublicKey({ algorithm, format: "raw", serializedKey: message });
    await expect(importing).rejects.toThrow(
      new TypeError(`Could not import the public key: ${reason}`),
    );
    // @ts-expect-error RSA has no raw format
    const exporting = signing.exportPublicKey({ key: await imported(), format: "raw" });
    await expect(exporting).rejects.toThrow(new TypeError(reason));
  });

  test("refuses keys shorter than 2048 bits", async () => {
    // The key is written by hand rather than generated: CodeQL reports any code that generates an
    // RSA key this short, even in a test. It is not a real key, only the modulus length matters.
    const modulus1024 = new Uint8Array(1024 / 8).fill(0xff);
    const exponent = Uint8Array.of(1, 0, 1); // 65537, the usual one
    const serializedKey = { kty: "RSA", n: toBase64Url(modulus1024), e: toBase64Url(exponent) };

    await expect(
      signing.importPublicKey({ algorithm, format: "jwk", serializedKey }),
    ).rejects.toThrow(
      new TypeError("Could not import the public key: the RSA key is 1024 bits, shorter than 2048"),
    );
  });

  test("can't sign, in types nor at runtime", async () => {
    const typeOnly = () =>
      // @ts-expect-error RS256 only verifies
      createCryptographyProvider().asNative().withSigningAlgorithm(algorithm);
    expectTypeOf(typeOnly).toBeFunction();
    const importing = signing.importPrivateKey({
      // @ts-expect-error RS256 only verifies
      algorithm,
      format: "pkcs8",
      serializedKey: message,
    });
    await expect(importing).rejects.toThrow(
      new TypeError("RS256 can only verify signatures here, not sign"),
    );
    const native = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256",
        modulusLength: 2048,
        publicExponent: Uint8Array.of(1, 0, 1),
      },
      true,
      ["sign", "verify"],
    )) as NativeKeyPair;
    const privateKey = native.privateKey as never;
    await expect(signing.sign({ privateKey, data: message })).rejects.toThrow(TypeError);
  });
});

describe("ecdsaSignatureFromDer", () => {
  test.each([
    [ecdsaP256SigningAlgorithm, "sha256"],
    [ecdsaP384SigningAlgorithm, "sha384"],
  ] as const)("converts $name signatures made elsewhere", async (algorithm, hash) => {
    const { privateKey, publicKey: foreignKey } = foreign[algorithm.name];
    const publicKey = await signing.importPublicKey({
      algorithm: algorithm as ISigningAlgorithm,
      serializedKey: spkiOf(foreignKey),
    });
    // Enough to meet integers with a leading zero and shorter ones.
    for (let i = 0; i < 40; i++) {
      const signature = ecdsaSignatureFromDer(signedBy(privateKey, hash), algorithm);
      expect(await signing.verify({ publicKey, data: message, signature })).toBe(true);
    }
  });

  test("pads short integers and drops a leading zero", () => {
    const longest = "00" + "ff".repeat(32);
    expect(
      hex(ecdsaSignatureFromDer(unhex(`30260201010221${longest}`), ecdsaP256SigningAlgorithm)),
    ).toBe("00".repeat(31) + "01" + "ff".repeat(32));
    expect(hex(ecdsaSignatureFromDer(unhex("300702020080020100"), ecdsaP256SigningAlgorithm))).toBe(
      "00".repeat(31) + "80" + "00".repeat(32),
    );
  });

  test.each([
    ["empty", ""],
    ["another tag than a sequence", "3106020101020101"],
    ["a wrong total length", "3007020101020101"],
    ["trailing bytes in the sequence", "300702010102010100"],
    ["another tag than an integer", "3006030101020101"],
    ["a missing s", "3003020101"],
    ["an empty integer", "30050200020101"],
    ["an integer cut short", "3006020101020201"],
    ["a negative integer", "3006020180020101"],
    ["a needless leading zero", "300702020001020101"],
    ["an integer too long for the curve", `30260221${"01".repeat(33)}020101`],
  ])("refuses %s", (_, der) => {
    expect(() => ecdsaSignatureFromDer(unhex(der), ecdsaP256SigningAlgorithm)).toThrow(
      new TypeError("signature is not a DER-encoded ECDSA signature of this algorithm"),
    );
  });

  test("refuses other algorithms and values", () => {
    expect(() =>
      // @ts-expect-error Ed25519 signatures have no DER form
      ecdsaSignatureFromDer(new Uint8Array(64), ed25519SigningAlgorithm),
    ).toThrow(new TypeError("Ed25519 signatures have no DER form"));
    expect(() => ecdsaSignatureFromDer("30" as never, ecdsaP256SigningAlgorithm)).toThrow(
      new TypeError("signature must be a Uint8Array"),
    );
  });
});

test("imported keys carry their algorithm in their type", async () => {
  const { privateKey, publicKey } = testSigningKeyPairs.ecdsaP384[0]!;
  const algorithm = ecdsaP384SigningAlgorithm;
  const key = await signing.importPublicKey({ algorithm, format: "raw", serializedKey: publicKey });
  expectTypeOf(key).toEqualTypeOf<SigningPublicKey<"ECDSA-P384">>();
  expectTypeOf(key).toExtend<SigningPublicKey>();
  const source = { format: "pkcs8", serializedKey: privateKey } as const;
  expectTypeOf(await signing.importPrivateKey({ algorithm, ...source })).toEqualTypeOf<
    SigningPrivateKey<"ECDSA-P384">
  >();
  expectTypeOf(
    await signing.importPrivateKey({ algorithm, ...source, exportable: true }),
  ).toEqualTypeOf<Exportable<SigningPrivateKey<"ECDSA-P384">>>();
  const { publicKey: plain } = await signing.generateKeyPair();
  expectTypeOf(
    await signing.importPublicKey({ serializedKey: await signing.exportPublicKey({ key: plain }) }),
  ).toEqualTypeOf<SigningPublicKey>();
});
