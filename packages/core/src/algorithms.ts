import { fromBuffer } from "./bytes.ts";
import { coseForExport, coseMembersForImport, type CoseProfile } from "./cose.ts";
import { jwkForExport, jwkForImport, type JwkProfile } from "./jwk.ts";
import type {
  ICipherInput,
  ICryptoKey,
  IEncryptionAlgorithm,
  IHashAlgorithm,
  IJsonWebKey,
  ISignatureVerificationAlgorithm,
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
  source: { format: string; serializedKey: unknown },
  profile: JwkProfile,
  algorithm: WebCryptoAlgorithm,
  exportable: boolean,
  usages: string[],
): Promise<unknown> {
  const serializedKey =
    source.format === "jwk"
      ? jwkForImport(source.serializedKey, profile)
      : (source.serializedKey as Uint8Array);
  return subtle().importKey(source.format, serializedKey, algorithm, exportable, usages);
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
      if (source.format === "raw" && source.serializedKey.length !== AES_256_GCM_KEY_BYTES) {
        throw new Error(
          `an AES-256 key is ${AES_256_GCM_KEY_BYTES} bytes, got ${source.serializedKey.length}`,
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

interface VerificationProfile<TName extends string> {
  name: TName;
  key: WebCryptoAlgorithm;
  signature: WebCryptoAlgorithm;
  jwk: JwkProfile;
  cose: CoseProfile;
  /** A valid public key, imported to probe support. */
  probeKey: SigningPublicKeySource;
  /** Whether public keys have a raw format. */
  hasRawFormat: boolean;
  /** Throws if an imported public key is too weak to be trusted. */
  assertStrength?: (key: ICryptoKey) => void;
}

interface SigningProfile<TName extends string> extends VerificationProfile<TName> {
  /** Brings a raw signature to its canonical form. */
  canonical: (signature: Uint8Array) => Uint8Array;
}

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

function verificationAlgorithm<TName extends string>(
  profile: VerificationProfile<TName>,
): ISignatureVerificationAlgorithm<TName> {
  const { name, key, signature, jwk, cose } = profile;
  const assertFormat = (format: string): void => {
    if (format === "raw" && !profile.hasRawFormat) {
      throw new TypeError(`${name} public keys have no raw format: use "spki", "jwk" or "cose"`);
    }
  };
  const importKey = async (source: SigningPublicKeySource) => {
    const native =
      source.format === "cose"
        ? {
            format: "jwk",
            serializedKey: {
              kty: jwk.kty,
              crv: jwk.crv,
              ...coseMembersForImport(source.serializedKey, cose),
            },
          }
        : source;
    return importSource(native, jwk, key, true, ["verify"]);
  };
  return {
    name,
    isSupported: supportProbe(() => importKey(profile.probeKey)),
    importPublicKey: (source) =>
      importing("public key", async () => {
        assertFormat(source.format);
        const imported = await importKey(source);
        profile.assertStrength?.(imported as ICryptoKey);
        return imported;
      }),
    exportPublicKey: async (publicKey, format) => {
      assertFormat(format);
      if (format === "cose") {
        return coseForExport((await exportAs(publicKey, "jwk", jwk)) as IJsonWebKey, cose);
      }
      return exportAs(publicKey, format, jwk);
    },
    verify: (publicKey, data, bytes) => subtle().verify(signature, publicKey, bytes, data),
  };
}

function signingAlgorithm<TName extends string>(
  profile: SigningProfile<TName>,
): ISigningAlgorithm<TName> {
  const { key, signature, jwk } = profile;
  return {
    ...verificationAlgorithm(profile),
    generateKeyPair: async (exportable) =>
      (await subtle().generateKey(key, exportable, ["sign", "verify"])) as {
        privateKey: ICryptoKey;
        publicKey: ICryptoKey;
      },
    importPrivateKey: (source: SigningPrivateKeySource, exportable) =>
      importing("private key", () => importSource(source, jwk, key, exportable, ["sign"])),
    exportPrivateKey: (privateKey, format) => exportAs(privateKey, format, jwk),
    sign: async (privateKey, data) =>
      profile.canonical(fromBuffer(await subtle().sign(signature, privateKey, data))),
  };
}

/** Ed25519: the default signing algorithm. 32-byte raw public keys, 64-byte signatures. */
export const ed25519SigningAlgorithm: ISigningAlgorithm<"Ed25519"> = signingAlgorithm({
  name: "Ed25519",
  key: { name: "Ed25519" },
  signature: { name: "Ed25519" },
  jwk: { kty: "OKP", crv: "Ed25519", algs: ["Ed25519", "EdDSA"] },
  // -8 is EdDSA, which WebAuthn uses; -19 is Ed25519 (RFC 9864).
  cose: { kty: 1, algs: [-8, -19], crv: 6, members: [[-2, "x"]], memberBytes: 32 },
  // RFC 8032, section 7.1, TEST 1.
  probeKey: {
    format: "raw",
    serializedKey: fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
  },
  hasRawFormat: true,
  canonical: (bytes) => bytes,
});

/** The coordinates of an EC public key, in COSE and in a JWK. */
const EC_COSE_MEMBERS = [
  [-2, "x"],
  [-3, "y"],
] as const;

/** Order of the P-256 group. */
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
/** Order of the P-384 group. */
export const P384_ORDER =
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;

const toBigInt = (bytes: Uint8Array): bigint =>
  bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** Writes `value` as `length` big-endian bytes. */
export function toFixedBytes(value: bigint, length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let i = length - 1, rest = value; i >= 0; i--, rest >>= 8n) bytes[i] = Number(rest & 0xffn);
  return bytes;
}

/** Rewrites an `r || s` signature with `s` in the lower half of the group `order`. */
export function lowS(signature: Uint8Array, order: bigint): Uint8Array {
  const half = signature.length / 2;
  const s = toBigInt(signature.subarray(half));
  if (s <= order >> 1n) return signature;
  const normalized = new Uint8Array(signature);
  normalized.set(toFixedBytes(order - s, half), half);
  return normalized;
}

/**
 * ECDSA over P-256 with SHA-256 (JWT `ES256`): supported everywhere, never the default.
 * 65-byte uncompressed raw public keys; 64-byte `r || s` signatures, always low-S. Signatures
 * are randomized, except from a deterministic provider, which signs as RFC 6979 specifies.
 */
export const ecdsaP256SigningAlgorithm: ISigningAlgorithm<"ECDSA-P256"> = signingAlgorithm({
  name: "ECDSA-P256",
  key: { name: "ECDSA", namedCurve: "P-256" },
  signature: { name: "ECDSA", hash: "SHA-256" },
  jwk: { kty: "EC", crv: "P-256", algs: ["ES256"] },
  // -7 is ES256, which WebAuthn uses; -9 is ESP256 (RFC 9864).
  cose: { kty: 2, algs: [-7, -9], crv: 1, members: EC_COSE_MEMBERS, memberBytes: 32 },
  // RFC 6979, appendix A.2.5.
  probeKey: {
    format: "raw",
    serializedKey: fromHex(
      "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6" +
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ),
  },
  hasRawFormat: true,
  canonical: (signature) => lowS(signature, P256_ORDER),
});

/**
 * ECDSA over P-384 with SHA-384 (JWT `ES384`), never the default. 97-byte uncompressed raw
 * public keys; 96-byte `r || s` signatures, always low-S. Randomized like
 * `ecdsaP256SigningAlgorithm`.
 */
export const ecdsaP384SigningAlgorithm: ISigningAlgorithm<"ECDSA-P384"> = signingAlgorithm({
  name: "ECDSA-P384",
  key: { name: "ECDSA", namedCurve: "P-384" },
  signature: { name: "ECDSA", hash: "SHA-384" },
  jwk: { kty: "EC", crv: "P-384", algs: ["ES384"] },
  // -35 is ES384, which WebAuthn uses; -51 is ESP384 (RFC 9864).
  cose: { kty: 2, algs: [-35, -51], crv: 2, members: EC_COSE_MEMBERS, memberBytes: 48 },
  // RFC 6979, appendix A.2.6.
  probeKey: {
    format: "raw",
    serializedKey: fromHex(
      "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13" +
        "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    ),
  },
  hasRawFormat: true,
  canonical: (signature) => lowS(signature, P384_ORDER),
});

/** RFC 7518, section 3.3: RS256 keys are 2048 bits or longer. */
const RSA_SHORTEST_KEY_BITS = 2048;

/**
 * RSASSA-PKCS1-v1_5 with SHA-256 (JWT `RS256`), to verify signatures made elsewhere: it can't
 * sign, so it can't be a provider's signing algorithm. Public keys have no raw format, and those
 * shorter than 2048 bits are refused.
 */
export const rs256VerificationAlgorithm: ISignatureVerificationAlgorithm<"RS256"> =
  verificationAlgorithm({
    name: "RS256",
    key: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signature: { name: "RSASSA-PKCS1-v1_5" },
    jwk: { kty: "RSA", algs: ["RS256"] },
    cose: {
      kty: 3,
      algs: [-257],
      members: [
        [-1, "n"],
        [-2, "e"],
      ],
    },
    // RFC 7515, appendix A.2.
    probeKey: {
      format: "jwk",
      serializedKey: {
        kty: "RSA",
        n:
          "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-" +
          "yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-" +
          "KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_" +
          "h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
        e: "AQAB",
      },
    },
    hasRawFormat: false,
    assertStrength(key) {
      const { modulusLength } = key.algorithm as { modulusLength?: number };
      if (Number(modulusLength) < RSA_SHORTEST_KEY_BITS) {
        throw new Error(
          `the RSA key is ${modulusLength} bits, shorter than ${RSA_SHORTEST_KEY_BITS}`,
        );
      }
    },
  });

/** The built-in algorithms, by how WebCrypto describes their keys. */
const builtInAlgorithms: Readonly<Record<string, ISignatureVerificationAlgorithm>> = {
  Ed25519: ed25519SigningAlgorithm,
  "ECDSA P-256": ecdsaP256SigningAlgorithm,
  "ECDSA P-384": ecdsaP384SigningAlgorithm,
  "RSASSA-PKCS1-v1_5 SHA-256": rs256VerificationAlgorithm,
};

/** The built-in algorithm `key` belongs to, from its own WebCrypto description. */
export function builtInAlgorithmOf(key: ICryptoKey): ISignatureVerificationAlgorithm | undefined {
  const { name, namedCurve, hash } = key.algorithm as {
    name: string;
    namedCurve?: string;
    hash?: { name: string };
  };
  const description = [name, namedCurve, hash?.name].filter((part) => part !== undefined).join(" ");
  return builtInAlgorithms[description];
}

export { fromHex, toBigInt };
