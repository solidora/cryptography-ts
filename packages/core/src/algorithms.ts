import { fromBuffer } from "./bytes.ts";
import { jwkForExport, jwkForImport, type JwkProfile } from "./jwk.ts";
import type {
  ICipherInput,
  ICryptoKey,
  IEncryptionAlgorithm,
  IHashAlgorithm,
  IJsonWebKey,
  ISigningAlgorithm,
  SigningPrivateKeySource,
  SigningPublicKeySource,
  SymmetricKeySource,
} from "./types.ts";
import { subtle, type WebCryptoAlgorithm } from "./webcrypto.ts";

// The outputs of these algorithms are a public contract, pinned by the golden values of
// solidora/_shared-spec: the same inputs must give the same bytes in every release.

/** Resolves once per algorithm whether `probe` succeeds on this runtime. */
function supportProbe(probe: () => Promise<unknown>): () => Promise<boolean> {
  let supported: Promise<boolean> | undefined;
  return () =>
    (supported ??= probe().then(
      () => true,
      () => false,
    ));
}

/** Runs a WebCrypto import, turning its failure into a `TypeError`. */
async function importing(what: string, run: () => Promise<unknown>): Promise<ICryptoKey> {
  try {
    return (await run()) as ICryptoKey;
  } catch (cause) {
    throw new TypeError(`Could not import the ${what}: ${(cause as Error).message}`, { cause });
  }
}

/** Imports `source` as raw bytes or as a JWK checked against `profile`. */
function importSource(
  source: { format: string; data: unknown },
  profile: JwkProfile,
  algorithm: WebCryptoAlgorithm,
  exportable: boolean,
  usages: string[],
): Promise<unknown> {
  const data =
    source.format === "jwk" ? jwkForImport(source.data, profile) : (source.data as Uint8Array);
  return subtle().importKey(source.format, data, algorithm, exportable, usages);
}

/** Exports `key`, with the canonical `alg` on a JWK. */
async function exportAs(
  key: ICryptoKey,
  format: string,
  profile: JwkProfile,
): Promise<Uint8Array | IJsonWebKey> {
  const exported = await subtle().exportKey(format, key);
  return format === "jwk" ? jwkForExport(exported, profile) : fromBuffer(exported as ArrayBuffer);
}

// Hash algorithms ----------------------------------------------------------------------------

function hashAlgorithm(
  name: string,
  authenticationKeyBits: number,
  jwkAlg: string,
): IHashAlgorithm {
  const hmac = { name: "HMAC", hash: name };
  const profile: JwkProfile = { kty: "oct", algs: [jwkAlg] };
  return {
    name,
    authenticationKeyBits,
    isSupported: supportProbe(() => subtle().digest(name, new Uint8Array(0))),
    hash: async (data) => fromBuffer(await subtle().digest(name, data)),
    generateAuthenticationKey: async (exportable) =>
      (await subtle().generateKey({ ...hmac, length: authenticationKeyBits }, exportable, [
        "sign",
        "verify",
      ])) as ICryptoKey,
    importAuthenticationKey: (source: SymmetricKeySource, exportable) =>
      importing("authentication key", () =>
        importSource(source, profile, hmac, exportable, ["sign", "verify"]),
      ),
    exportAuthenticationKey: (key, format) => exportAs(key, format, profile),
    createAuthenticationCode: async (key, data) =>
      fromBuffer(await subtle().sign("HMAC", key, data)),
    verifyAuthenticationCode: (key, data, code) => subtle().verify("HMAC", key, code, data),
  };
}

/** SHA-256: the default hash algorithm. HMAC keys are 512 bits. */
export const sha256HashAlgorithm: IHashAlgorithm = hashAlgorithm("SHA-256", 512, "HS256");
/** SHA-384. HMAC keys are 1024 bits. */
export const sha384HashAlgorithm: IHashAlgorithm = hashAlgorithm("SHA-384", 1024, "HS384");
/** SHA-512. HMAC keys are 1024 bits. */
export const sha512HashAlgorithm: IHashAlgorithm = hashAlgorithm("SHA-512", 1024, "HS512");

// Encryption algorithms ----------------------------------------------------------------------

const AES_256_GCM_KEY_BYTES = 32;
const aesGcm = { name: "AES-GCM", length: 256 };
const aesProfile: JwkProfile = { kty: "oct", algs: ["A256GCM"] };
const aesParameters = ({ nonce, additionalData }: ICipherInput) => ({
  name: "AES-GCM",
  iv: nonce,
  tagLength: 128,
  ...(additionalData === undefined ? {} : { additionalData }),
});

/**
 * AES-256-GCM: the default encryption algorithm. 12-byte nonces; the encrypted data ends with
 * the 16-byte authentication tag.
 */
export const aesGcm256EncryptionAlgorithm: IEncryptionAlgorithm = {
  name: "AES-256-GCM",
  nonceBytes: 12,
  keyBytes: AES_256_GCM_KEY_BYTES,
  isSupported: supportProbe(() =>
    subtle().importKey("raw", new Uint8Array(AES_256_GCM_KEY_BYTES), aesGcm, false, ["encrypt"]),
  ),
  generateKey: async (exportable) =>
    (await subtle().generateKey(aesGcm, exportable, ["encrypt", "decrypt"])) as ICryptoKey,
  importKey: (source, exportable) =>
    importing("encryption key", () => {
      if (source.format === "raw" && source.data.length !== AES_256_GCM_KEY_BYTES) {
        throw new Error(
          `an AES-256 key is ${AES_256_GCM_KEY_BYTES} bytes, got ${source.data.length}`,
        );
      }
      return importSource(source, aesProfile, aesGcm, exportable, ["encrypt", "decrypt"]);
    }),
  exportKey: (key, format) => exportAs(key, format, aesProfile),
  encrypt: async (input) =>
    fromBuffer(await subtle().encrypt(aesParameters(input), input.key, input.data)),
  decrypt: async (input) =>
    fromBuffer(await subtle().decrypt(aesParameters(input), input.key, input.data)),
};

// Signing algorithms -------------------------------------------------------------------------

interface SigningProfile {
  name: string;
  key: WebCryptoAlgorithm;
  signature: WebCryptoAlgorithm;
  jwk: JwkProfile;
  /** A valid public key, imported to probe support. */
  probeKey: Uint8Array;
  /** Brings a raw signature to its canonical form. */
  canonical: (signature: Uint8Array) => Uint8Array;
}

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

function signingAlgorithm(profile: SigningProfile): ISigningAlgorithm {
  const { key, signature, jwk } = profile;
  return {
    name: profile.name,
    isSupported: supportProbe(() =>
      subtle().importKey("raw", profile.probeKey, key, true, ["verify"]),
    ),
    generateKeyPair: async (exportable) =>
      (await subtle().generateKey(key, exportable, ["sign", "verify"])) as {
        privateKey: ICryptoKey;
        publicKey: ICryptoKey;
      },
    importPublicKey: (source: SigningPublicKeySource) =>
      importing("public key", () => importSource(source, jwk, key, true, ["verify"])),
    importPrivateKey: (source: SigningPrivateKeySource, exportable) =>
      importing("private key", () => importSource(source, jwk, key, exportable, ["sign"])),
    exportPublicKey: (publicKey, format) => exportAs(publicKey, format, jwk),
    exportPrivateKey: (privateKey, format) => exportAs(privateKey, format, jwk),
    sign: async (privateKey, data) =>
      profile.canonical(fromBuffer(await subtle().sign(signature, privateKey, data))),
    verify: (publicKey, data, bytes) => subtle().verify(signature, publicKey, bytes, data),
  };
}

/** Ed25519: the default signing algorithm. 32-byte raw public keys, 64-byte signatures. */
export const ed25519SigningAlgorithm: ISigningAlgorithm = signingAlgorithm({
  name: "Ed25519",
  key: { name: "Ed25519" },
  signature: { name: "Ed25519" },
  jwk: { kty: "OKP", crv: "Ed25519", algs: ["Ed25519", "EdDSA"] },
  // RFC 8032, section 7.1, TEST 1.
  probeKey: fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
  canonical: (bytes) => bytes,
});

/** Order of the P-256 group. */
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const toBigInt = (bytes: Uint8Array): bigint =>
  bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** Writes `value` as `length` big-endian bytes. */
export function toFixedBytes(value: bigint, length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let i = length - 1, rest = value; i >= 0; i--, rest >>= 8n) bytes[i] = Number(rest & 0xffn);
  return bytes;
}

/** Rewrites a P-256 `r || s` signature with `s` in the lower half of the group order. */
export function lowS(signature: Uint8Array): Uint8Array {
  const s = toBigInt(signature.subarray(32));
  if (s <= P256_ORDER >> 1n) return signature;
  const normalized = new Uint8Array(signature);
  normalized.set(toFixedBytes(P256_ORDER - s, 32), 32);
  return normalized;
}

/**
 * ECDSA over P-256 with SHA-256 (JWT `ES256`): supported everywhere, never the default.
 * 65-byte uncompressed raw public keys; 64-byte `r || s` signatures, always low-S. Signatures
 * are randomized, except from a deterministic provider, which signs as RFC 6979 specifies.
 */
export const ecdsaP256SigningAlgorithm: ISigningAlgorithm = signingAlgorithm({
  name: "ECDSA-P256",
  key: { name: "ECDSA", namedCurve: "P-256" },
  signature: { name: "ECDSA", hash: "SHA-256" },
  jwk: { kty: "EC", crv: "P-256", algs: ["ES256"] },
  // RFC 6979, appendix A.2.5.
  probeKey: fromHex(
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6" +
      "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
  ),
  canonical: lowS,
});

export { fromHex, toBigInt };
