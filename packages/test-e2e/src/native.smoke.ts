// The native provider, from the package's main entry.
import {
  DecryptionError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ecdsaSignatureFromDer,
  ed25519SigningAlgorithm,
  rs256VerificationAlgorithm,
} from "@solidora/cryptography";
import { check, checkBytes, checkRejects, roundTrips, scenario } from "./scenario.ts";

const provider = createCryptographyProvider().asNative().create();
const ecdsa = createCryptographyProvider()
  .asNative()
  .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
  .create();
const ecdsaP384 = createCryptographyProvider()
  .asNative()
  .withSigningAlgorithm(ecdsaP384SigningAlgorithm)
  .create();

/** Public keys and signatures of `message`, made by OpenSSL. */
const rs256Spki =
  "30820122300d06092a864886f70d01010105000382010f003082010a02820101009b9ea570c8c55537eb168dfc2f7caf" +
  "caa9ce055a5a6483804fd8ebc323a148bfaca1aec4683ff6852594a600be343728cd013b4af469c754091644fc03ab1a" +
  "196436b4a2831291440e68ae1e896d7db811869481d10d2ad54bb22f9691ceae2cfe62448c78ac2573c903e43859681d" +
  "0f428450fa2e9416139be138c90c5d54d5d1ca99f85b62fe2a085b9c4d89ec1f87084ba465b988d8e1f53be22e00cd8a" +
  "b6f06a96381e5625616fb75ed52c6c3b3a48273c01e836a740115d997d169ccd1ca3006136efbbcd8eaf1245787d1e50" +
  "eb58d3edcf3ef9b08a6ee99f63d274036c1c94db26555cb4efc494e6877fda74ffe16fecdc8fcae22d94aaabd97812b9" +
  "d10203010001";
const rs256Signature =
  "173702438f59b365a2aa5b2a8b39dd6e261373c2da460bf691070a532834610b27394325030fe5cd074c7074a5a51638" +
  "16f4c74f17460477b5bb0275ea4661033f7d57dfcc899cd7035d48b033b8ce813900e02b67819f5e68fced6e6036b7a4" +
  "b054b41f1e582df83aaf42bbe9a38393fb25b8f63e0b7ae194fdaa56d1bc4cc7f2bbfb5539742fe00c98b495d7c5950e" +
  "fdf0d420b15d21b0cf62a5d5c5db3be927573ac15811c714ee442b9f59033ee75ff76f1df03fe9853cbe780754dc0ede" +
  "dc931812f82c1ac9df2e44ef00e23236a0f8eca5c8bf1a457df911fda5833014e956a33c501019ac32f83bbd89387bd0" +
  "b5651e3882e4954d14c1e6760cf032f1";
const es256Cose =
  "a50102032620012158202b45d57fe77077a004977c7f7c6207bd382f6be011e5c55908d778973fb69aa4225820370d43" +
  "8971b0f542d7e0a6cd47088e70c4e3d20d17d356003967ea0ec4c8706b";
const es256Signature =
  "3046022100c6fbbe7f6e1969acf43849dfff0767e878ca13d63c83e2b1987ff50eecfac945022100e1a8b049a05b528a" +
  "efda32f158e1e4644f1ef8a3fb09d827e05da1332235a716";

const bytesOf = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

export const done: Promise<void> = scenario({
  assertUsable: async () => {
    await provider.assertUsable();
    check(provider.signing.algorithm === ed25519SigningAlgorithm, "Ed25519 by default");
  },
  ...roundTrips(provider),
  ...Object.fromEntries(
    Object.entries(roundTrips(ecdsa)).map(([name, step]) => [`ECDSA ${name}`, step]),
  ),
  ...Object.fromEntries(
    Object.entries(roundTrips(ecdsaP384)).map(([name, step]) => [`ECDSA P-384 ${name}`, step]),
  ),
  "RS256 signature made elsewhere": async () => {
    const algorithm = rs256VerificationAlgorithm;
    const publicKey = await provider.signing.importPublicKey({
      algorithm,
      serializedKey: bytesOf(rs256Spki),
    });
    const signature = bytesOf(rs256Signature);
    check(
      await provider.signing.verify({ publicKey, data: "message", signature }),
      "RS256 signature verifies",
    );
    const cose = await provider.signing.exportPublicKey({ key: publicKey, format: "cose" });
    const imported = await provider.signing.importPublicKey({
      algorithm,
      format: "cose",
      serializedKey: cose,
    });
    checkBytes(await provider.signing.exportPublicKey({ key: imported }), rs256Spki, "RS256 SPKI");
  },
  "passkey ES256 signature, from a COSE key and in DER": async () => {
    const algorithm = ecdsaP256SigningAlgorithm;
    const publicKey = await provider.signing.importPublicKey({
      algorithm,
      format: "cose",
      serializedKey: bytesOf(es256Cose),
    });
    const signature = ecdsaSignatureFromDer(bytesOf(es256Signature), algorithm);
    check(
      await provider.signing.verify({ publicKey, data: "message", signature }),
      "ES256 signature verifies",
    );
    const cose = await provider.signing.exportPublicKey({ key: publicKey, format: "cose" });
    checkBytes(cose, es256Cose, "ES256 COSE key");
  },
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
