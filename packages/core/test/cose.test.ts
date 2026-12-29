import { describe, expect, expectTypeOf, test } from "vite-plus/test";
import {
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  rs256VerificationAlgorithm,
  type ISigningAlgorithm,
} from "../src/index.ts";
import { testSigningKeyPairs } from "../src/test-key-pairs.ts";
import { hex, unhex } from "./helpers.ts";

const { signing } = createCryptographyProvider().asNative().create();

const [ed25519] = testSigningKeyPairs.ed25519;
const [p256] = testSigningKeyPairs.ecdsaP256;
const [p384] = testSigningKeyPairs.ecdsaP384;
const x = hex(ed25519!.publicKey);
const [x256, y256] = [p256!.publicKey.subarray(1, 33), p256!.publicKey.subarray(33)].map(hex);
const [x384, y384] = [p384!.publicKey.subarray(1, 49), p384!.publicKey.subarray(49)].map(hex);

/** RFC 9052 keys written by hand: map, 1: kty, 3: alg, -1: curve, then the coordinates. */
const keys = [
  [ed25519SigningAlgorithm, `a4 0101 0327 2006 215820${x}`, "0332", ed25519!],
  [ecdsaP256SigningAlgorithm, `a5 0102 0326 2001 215820${x256} 225820${y256}`, "0328", p256!],
  [ecdsaP384SigningAlgorithm, `a5 0102 033822 2002 215830${x384} 225830${y384}`, "033832", p384!],
] as const;
const bytes = (text: string) => unhex(text.replaceAll(" ", ""));

describe.each(keys)("$name", (algorithm: ISigningAlgorithm, cose, newerAlg, { publicKey }) => {
  const [map, kty, alg, ...rest] = cose.split(" ");
  const imported = async (data: string) =>
    hex(
      await signing.exportPublicKey({
        key: await signing.importPublicKey({
          algorithm,
          format: "cose",
          serializedKey: bytes(data),
        }),
        format: "raw",
      }),
    );

  test("exports the key WebAuthn authenticators write", async () => {
    const key = await signing.importPublicKey({
      algorithm,
      format: "raw",
      serializedKey: publicKey,
    });
    const exported = signing.exportPublicKey({ key, format: "cose" });
    expectTypeOf(exported).toEqualTypeOf<Promise<Uint8Array>>();
    expect(hex(await exported)).toBe(hex(bytes(cose)));
  });

  test("imports it, with either alg or none, in any order", async () => {
    const expected = hex(publicKey);
    expect(await imported(cose)).toBe(expected);
    expect(await imported([map, kty, newerAlg, ...rest].join(" "))).toBe(expected);
    expect(await imported([map, ...rest, alg, kty].join(" "))).toBe(expected);
    const oneLess = map === "a4" ? "a3" : "a4";
    expect(await imported([oneLess, kty, ...rest].join(" "))).toBe(expected);
  });

  test("refuses every truncation", async () => {
    const whole = bytes(cose);
    for (let length = 0; length < whole.length; length++) {
      await expect(
        signing.importPublicKey({
          algorithm,
          format: "cose",
          serializedKey: whole.subarray(0, length),
        }),
      ).rejects.toThrow(
        new TypeError("Could not import the public key: malformed COSE key: it is cut short"),
      );
    }
  });
});

test("RS256 keys round-trip, with their long modulus", async () => {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
      modulusLength: 2048,
      publicExponent: Uint8Array.of(1, 0, 1),
    },
    true,
    ["sign", "verify"],
  )) as { publicKey: CryptoKey };
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const algorithm = rs256VerificationAlgorithm;
  const key = await signing.importPublicKey({ algorithm, serializedKey: spki });
  const cose = await signing.exportPublicKey({ key, format: "cose" });
  // Map of 4, kty RSA, alg -257, then n: 256 bytes, and e: 65537.
  expect(hex(cose)).toMatch(/^a401030339010020590100[0-9a-f]{512}2143010001$/);
  const back = await signing.importPublicKey({ algorithm, format: "cose", serializedKey: cose });
  expect(await signing.exportPublicKey({ key: back })).toEqual(spki);
});

describe("a malformed key", () => {
  const ok = `2006 215820${x}`;
  test.each([
    ["not a map", "84 0101 0327 2006 2158", "malformed COSE key: it is not a CBOR map"],
    ["bytes after the map", `a4 0101 0327 ${ok} 00`, "malformed COSE key: bytes follow it"],
    ["a repeated label", `a5 0101 0101 0327 ${ok}`, "malformed COSE key: label 1 is repeated"],
    [
      "a text label",
      `a5 6161 01 0101 0327 ${ok}`,
      "malformed COSE key: only integers and byte strings are supported",
    ],
    [
      "a byte string label",
      `a5 4161 01 0101 0327 ${ok}`,
      "malformed COSE key: a label is not an integer",
    ],
    [
      "a private key",
      `a5 0101 0327 ${ok} 235820${x}`,
      "malformed COSE key: label -4 is not expected in a public key",
    ],
    ["no key type", `a2 ${ok}`, "COSE kty is undefined, expected 1"],
    ["another key type", `a4 0102 0327 ${ok}`, "COSE kty is 2, expected 1"],
    ["another algorithm", `a4 0101 0326 ${ok}`, "COSE alg is -7, expected -8 or -19"],
    ["another curve", `a4 0101 0327 2004 215820${x}`, "COSE crv is 4, expected 6"],
    ["no curve", `a3 0101 0327 215820${x}`, "COSE crv is undefined, expected 6"],
    ["no coordinate", "a3 0101 0327 2006", "malformed COSE key: label -2 must be a byte string"],
    [
      "a short coordinate",
      "a4 0101 0327 2006 214101",
      "malformed COSE key: label -2 holds 1 bytes, expected 32",
    ],
    [
      "a longer number than needed",
      `a4 1801 01 0327 ${ok}`,
      "malformed COSE key: a number is not in its shortest form",
    ],
    [
      "a longer length than needed",
      `a4 0101 0327 2006 21590020${x}`,
      "malformed COSE key: a number is not in its shortest form",
    ],
    [
      "a 4-byte length",
      `a4 0101 0327 2006 215a00000020${x}`,
      "malformed COSE key: unsupported CBOR length",
    ],
    [
      "an indefinite length",
      `bf 0101 0327 ${ok} ff`,
      "malformed COSE key: unsupported CBOR length",
    ],
  ])("with %s is refused", async (_, data, reason) => {
    await expect(
      signing.importPublicKey({ format: "cose", serializedKey: bytes(data) }),
    ).rejects.toThrow(new TypeError(`Could not import the public key: ${reason}`));
  });
});
