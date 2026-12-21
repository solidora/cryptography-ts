// The deterministic provider, from the package's deterministic entry.
import {
  UnsupportedAlgorithmError,
  createCryptographyProvider,
  ecdsaP256SigningAlgorithm,
  ed25519SigningAlgorithm,
  testSigningKeyPairs,
} from "@solidora/cryptography/deterministic";
import { check, checkBytes, checkRejects, roundTrips, scenario } from "./scenario.ts";

// The same values as the golden-values unit tests: the packed build gives what the sources give.
const ed25519Empty =
  "e40c951118acb27ea480012d186948e1819529686fb120a5c362dd2571b1e71c046bfa427fb637c6bd3897ab0fbcc934cd851dde0d94d7021c456868731bcd02";
const ecdsaEmpty =
  "c2a7be6dde476e4e381385ba25f554dae9cc6087b1d7ef13b70357ffae62cd2634356e119d81b2ec8cab5d612255f86a98912d716e1b9da3c222904166ff8b88";

/** The bytes 0, 1, 2, …: the golden values' key and nonce. */
const counting = (length: number) => Uint8Array.from({ length }, (_, i) => i);

const keyPairs = testSigningKeyPairs;
const provider = createCryptographyProvider()
  .asArranged((arrange) =>
    arrange
      .withFixedSigningKeyPair(keyPairs.ed25519[0]!)
      .withFixedEncryptionKey(counting(32))
      .withNonceSequence([counting(12)]),
  )
  .create();

export const done: Promise<void> = scenario({
  ...roundTrips(provider),
  "Ed25519 golden signature": async () => {
    const { privateKey } = await provider.signing.generateKeyPair();
    checkBytes(
      await provider.signing.sign({ privateKey, data: "" }),
      ed25519Empty,
      "test key 0, empty data",
    );
  },
  "ECDSA RFC 6979 golden signature": async () => {
    const ecdsa = createCryptographyProvider()
      .asArranged((arrange) => arrange.withFixedSigningKeyPair(keyPairs.ecdsaP256[0]!))
      .withSigningAlgorithm(ecdsaP256SigningAlgorithm)
      .create();
    const { privateKey } = await ecdsa.signing.generateKeyPair();
    checkBytes(
      await ecdsa.signing.sign({ privateKey, data: "" }),
      ecdsaEmpty,
      "test key 0, empty data",
    );
  },
  "encryption golden value, then the nonce sequence ends": async () => {
    const key = await provider.encryption.generateKey();
    const encrypted = await provider.encryption.encrypt({ key, data: "x" });
    checkBytes(encrypted.data, "3fdd7d5cb8a1854a65a382b05361a49ea9", "AES-256-GCM of x");
    await checkRejects(
      () => provider.encryption.encrypt({ key, data: "x" }),
      RangeError,
      "2nd nonce",
    );
  },
  "driven by a byte source: the same golden values": async () => {
    // Each draw restarts at 0: the key is 0…31 and the nonce 0…11, as above.
    const driven = createCryptographyProvider()
      .asDrivenBy((drive) =>
        drive.withRandomBytes({ generateBytes: ({ length }) => counting(length) }),
      )
      .create();
    const key = await driven.encryption.generateKey();
    const encrypted = await driven.encryption.encrypt({ key, data: "x" });
    checkBytes(encrypted.data, "3fdd7d5cb8a1854a65a382b05361a49ea9", "AES-256-GCM of x");
    const seeded = createCryptographyProvider()
      .asDrivenBy((drive) =>
        drive.withRandomBytes({ generateBytes: () => keyPairs.ed25519[0]!.privateKey.slice(16) }),
      )
      .create();
    const { privateKey } = await seeded.signing.generateKeyPair();
    checkBytes(
      await seeded.signing.sign({ privateKey, data: "" }),
      ed25519Empty,
      "test key 0 from its seed, empty data",
    );
  },
  "unsupported algorithms and fallbacks": async () => {
    const strict = createCryptographyProvider()
      .asArranged()
      .withUnsupportedAlgorithms([ed25519SigningAlgorithm])
      .create();
    await checkRejects(() => strict.assertUsable(), UnsupportedAlgorithmError, "strict");
    const fallback = createCryptographyProvider()
      .asArranged()
      .withUnsupportedAlgorithms([ed25519SigningAlgorithm])
      .withBestEffort({ signing: [ecdsaP256SigningAlgorithm] })
      .create();
    await fallback.assertUsable();
    check(fallback.signing.algorithm === ecdsaP256SigningAlgorithm, "falls back to ECDSA");
  },
});
