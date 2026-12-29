import { fromHex } from "./algorithms.ts";

/** Key material declared in tests: what a deterministic provider's generateKeyPair() returns. */
export interface ITestSigningKeyPair {
  /** The private key, PKCS#8 DER. */
  privateKey: Uint8Array;
  /** The public key, raw (Ed25519: 32 bytes; ECDSA P-256 and P-384: 65 and 97 bytes, uncompressed). */
  publicKey: Uint8Array;
}

/** Ready-made test key pairs, per algorithm. */
export interface ITestSigningKeyPairs {
  /** Three Ed25519 key pairs. */
  readonly ed25519: readonly ITestSigningKeyPair[];
  /** Three ECDSA P-256 key pairs. */
  readonly ecdsaP256: readonly ITestSigningKeyPair[];
  /** Three ECDSA P-384 key pairs. */
  readonly ecdsaP384: readonly ITestSigningKeyPair[];
}

const pairs = (list: readonly (readonly [string, string])[]) => () =>
  list.map(([privateKey, publicKey]) => ({
    privateKey: fromHex(privateKey),
    publicKey: fromHex(publicKey),
  }));

/** The PKCS#8 encoding of an Ed25519 private key, up to its 32-byte seed. */
export const ED25519_PKCS8 = "302e020100300506032b657004220420";
const ed25519 = pairs([
  [
    `${ED25519_PKCS8}1b233913bfa36a1b702bc05f30ea8c408cd22e44718d22ad70d5b6b5306fe61d`,
    "8ef842f6d148e28e9bf77209cf2d0b0af00404f4374f9374ec52e2da09ed402d",
  ],
  [
    `${ED25519_PKCS8}7f7d3af316c9e7ed6e41675eff6a785f543f99d901c1b109e6a8a3aba38b9e7b`,
    "bade5851c196a9e5423a1866603f580eb2bf39a2b1bb43ffacd0401487b39430",
  ],
  [
    `${ED25519_PKCS8}4be2ae99614468c21d003cf61ee633671f387eae876d4a1f4fb7613483dce790`,
    "2db94f5885063d34794ce8b86b14237703175cfe4ee8fbd07fbfcae08a4aef5c",
  ],
]);

/** The PKCS#8 encoding of a P-256 private key, up to its 32-byte scalar. */
export const P256_PKCS8 =
  "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420";
/** Between the scalar and the 65-byte public key in `P256_PKCS8`. */
export const P256_PUBLIC = "a144034200";
const p256 = (scalar: string, publicKey: string) =>
  [`${P256_PKCS8}${scalar}${P256_PUBLIC}${publicKey}`, publicKey] as const;
const ecdsaP256 = pairs([
  p256(
    "ba8a342789ee8bb75b4965ba367db35e9cbfeae57cdadb7e64161c15e0285abf",
    "04894ab633bcc6f8362732c08d6c74597e18377429c993ad815b3d3f875863e65e55097ecb6ba4642dcf4e2cdcb93005b1be6bd7480ac8df6a3d10ac5b06870418",
  ),
  p256(
    "d0f0aa7a67e20f4f3f196a9c21943c4e70f7a1e16ddfa2fe8e3acdf8e4fd490a",
    "047362eb89f013dd9d4585737650eefea367238cbf55ab00222e8ae83eaca226816b40185e43f1960678cd1a9b13abfcca748489afb986c683f2414df6680da1d6",
  ),
  p256(
    "0afd45056c52af64a7451f4b963607e0acd5ad846a5db1b84eaf59739c969206",
    "047c2546bbad72a362e9655c5756e0aff1677d806bb9b41c50e7f6875c2cce9507420df6be2560f7ae32989783ed37511e01169660c1ebf16ae64647b5fba71e61",
  ),
]);

/** The PKCS#8 encoding of a P-384 private key, up to its 48-byte scalar. */
export const P384_PKCS8 = "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430";
/** Between the scalar and the 97-byte public key in `P384_PKCS8`. */
export const P384_PUBLIC = "a164036200";
const p384 = (scalar: string, publicKey: string) =>
  [`${P384_PKCS8}${scalar}${P384_PUBLIC}${publicKey}`, publicKey] as const;
const ecdsaP384 = pairs([
  p384(
    "9ac74d5e488929f3e7ebb488d59ea02b8dbf05aa2fb7b281648ba127e4ad8176aac7693da5cd05a4542facae8011d1da",
    "041e42990ce89c223196c1bf00e7cfd54e7a3557636266bdb5b1276c050ea57582a1d56b491808c0a9f92b8158cf627c471f6b11120ed3cce7694348c6b735df663b7940773da00d916aff481bdefeecf30be1966642ce8164b35860e134de23e0",
  ),
  p384(
    "4e94231c29ae9c70bd62687ba1a380c9c2e74f28ff8e329c1ec4963cbb46c402366c4699eeef8edf91a4d412ab72d3f8",
    "04b2cc6c07f4abb6198762b3ab0d13b4694476153c3f3572dae713242a51a65974d3ac9140146d423f9f27c6e50e0cf0cc6a70c008b66db3f90efc306627124a3d0322ad6dd3082e2422c33a41c1469b7690e9ed53f1e3d94fa896f1dcf0745632",
  ),
  p384(
    "ce42b29bafc0a6c754b706ac39a07e1f6b53bbbc7d60ed1964276c5784f9beee923b6dd28896a1a0874563be740c0c51",
    "044a30a382f264324aa550f8cb53ae29937ab47ae547ac5d3afaa28ff247c24f707b516385a6d0ddad90ed6b64f598a5e86b7f5c28df2728ee97dcbff4f0d800b565b8553c9eb5b193c75a6ad4ca51bea35d60794da24a9490ecb103ab5f760f67",
  ),
]);

/**
 * Ready-made key pairs for tests only, the same in every solidora language: each is derived
 * from a public label (solidora/_shared-spec, cryptography/signing.json), so they protect
 * nothing. Each read returns fresh copies.
 */
export const testSigningKeyPairs: ITestSigningKeyPairs = {
  get ed25519() {
    return ed25519();
  },
  get ecdsaP256() {
    return ecdsaP256();
  },
  get ecdsaP384() {
    return ecdsaP384();
  },
};
