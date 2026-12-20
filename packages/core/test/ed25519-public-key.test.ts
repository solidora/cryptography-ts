import { expect, test } from "vite-plus/test";
import { ed25519PublicKey } from "../src/ed25519-public-key.ts";
import { testSigningKeyPairs } from "../src/test-key-pairs.ts";
import { hex, unhex } from "./helpers.ts";

test("gives the RFC 8032 public key of a seed", async () => {
  // RFC 8032, section 7.1, TEST 1, TEST 3 and TEST SHA(abc) (its x is odd: top bit set).
  const seed1 = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  expect(hex(await ed25519PublicKey(seed1))).toBe(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  );
  const seed3 = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
  expect(hex(await ed25519PublicKey(seed3))).toBe(
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
  );
  const seedAbc = unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
  expect(hex(await ed25519PublicKey(seedAbc))).toBe(
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
  );
});

test("gives the public keys of the test key pairs", async () => {
  for (const { privateKey, publicKey } of testSigningKeyPairs.ed25519) {
    expect(hex(await ed25519PublicKey(privateKey.subarray(16)))).toBe(hex(publicKey));
  }
});
