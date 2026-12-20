// The system provider, from the package's main entry.
import {
  DecryptionError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
} from "@solidora/cryptography";
import { check, checkRejects, roundTrips, scenario } from "./scenario.ts";

const provider = createCryptographyProvider().asNative().create();
const ecdsa = createCryptographyProvider()
  .asNative()
  .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
  .create();

export const done: Promise<void> = scenario({
  assertUsable: async () => {
    await provider.assertUsable();
    check(provider.signing.algorithm === ed25519SigningAlgorithm, "Ed25519 by default");
  },
  ...roundTrips(provider),
  ...Object.fromEntries(
    Object.entries(roundTrips(ecdsa)).map(([name, step]) => [`ECDSA ${name}`, step]),
  ),
  "secure random bytes, past one getRandomValues call": async () => {
    const bytes = provider.secureRandomness.generateBytes({ length: 200_000 });
    check(bytes.length === 200_000, `${bytes.length} bytes, expected 200000`);
    check(
      bytes.subarray(150_000).some((byte) => byte !== 0),
      "the last chunk is filled",
    );
  },
  encryption: async () => {
    const key = await provider.encryption.generateKey();
    const encrypted = await provider.encryption.encrypt({
      key,
      data: "secret",
      additionalData: "header",
    });
    check(encrypted.nonce.length === 12, "12-byte nonce");
    const plain = await provider.encryption.decrypt({ key, encrypted, additionalData: "header" });
    check(new TextDecoder().decode(plain) === "secret", "decrypts");
    const empty = await provider.encryption.encrypt({ key, data: "" });
    check(empty.data.length === 16, "empty data encrypts to the tag alone");
    await checkRejects(
      () => provider.encryption.decrypt({ key, encrypted }),
      DecryptionError,
      "wrong associated data",
    );
  },
});
