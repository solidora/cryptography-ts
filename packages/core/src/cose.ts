// Public keys as COSE_Key (RFC 9052), which WebCrypto does not know: translated from and to the
// JWK it does know. Only the CBOR such a key needs is read and written, always in its shortest
// form: integers, byte strings and one map of a known length.

import { fromBase64Url, toBase64Url } from "./bytes.ts";
import type { IJsonWebKey } from "./types.ts";

/** What a COSE key must say to belong to an algorithm. */
export interface CoseProfile {
  /** Key type. */
  kty: number;
  /** The `alg` values accepted on import; the first one is written on export. */
  algs: readonly number[];
  /** Curve, for an EC or OKP key. */
  crv?: number;
  /** The label of each byte string, with the JWK member holding the same bytes. */
  members: readonly (readonly [label: number, member: string])[];
  /** Length of each byte string, when they all have a fixed one. */
  memberBytes?: number;
}

type CoseValue = number | Uint8Array;

const KTY = 1;
const ALG = 3;
const CRV = -1;

const UNSIGNED = 0;
const NEGATIVE = 1;
const BYTES = 2;
const MAP = 5;

const malformed = (reason: string): TypeError => new TypeError(`malformed COSE key: ${reason}`);

/** The argument of an item: in its first byte below 24, else in the 1 or 2 bytes after it. */
function readArgument(info: number, take: (length: number) => Uint8Array): number {
  if (info < 24) return info;
  if (info > 25) throw malformed("unsupported CBOR length");
  const argument = take(info - 23).reduce((value, byte) => value * 256 + byte, 0);
  if (argument < (info === 24 ? 24 : 256)) throw malformed("a number is not in its shortest form");
  return argument;
}

/** Reads CBOR items one after the other. */
class CborReader {
  readonly #bytes: Uint8Array;
  #at = 0;

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  get isAtEnd(): boolean {
    return this.#at === this.#bytes.length;
  }

  #take(length: number): Uint8Array {
    const taken = this.#bytes.subarray(this.#at, this.#at + length);
    if (taken.length !== length) throw malformed("it is cut short");
    this.#at += length;
    return taken;
  }

  /** The major type and argument of the next item. */
  readHead(): [major: number, argument: number] {
    const [first] = this.#take(1);
    return [first >> 5, readArgument(first & 31, (length) => this.#take(length))];
  }

  /** The next integer or byte string. */
  readValue(): CoseValue {
    const [major, argument] = this.readHead();
    if (major === UNSIGNED) return argument;
    if (major === NEGATIVE) return -1 - argument;
    if (major === BYTES) return this.#take(argument);
    throw malformed("only integers and byte strings are supported");
  }
}

/** The next label, which must be new. */
function readLabel(reader: CborReader, fields: ReadonlyMap<number, CoseValue>): number {
  const label = reader.readValue();
  if (typeof label !== "number") throw malformed("a label is not an integer");
  if (fields.has(label)) throw malformed(`label ${label} is repeated`);
  return label;
}

function readMap(bytes: Uint8Array): Map<number, CoseValue> {
  const reader = new CborReader(bytes);
  const [major, size] = reader.readHead();
  if (major !== MAP) throw malformed("it is not a CBOR map");
  const fields = new Map<number, CoseValue>();
  for (let i = 0; i < size; i++) {
    const label = readLabel(reader, fields);
    fields.set(label, reader.readValue());
  }
  if (!reader.isAtEnd) throw malformed("bytes follow it");
  return fields;
}

function checkField(
  name: string,
  actual: CoseValue | undefined,
  expected: readonly number[],
): void {
  if (!expected.includes(actual as number)) {
    throw new TypeError(`COSE ${name} is ${String(actual)}, expected ${expected.join(" or ")}`);
  }
}

function readMember(
  fields: ReadonlyMap<number, CoseValue>,
  label: number,
  { memberBytes }: CoseProfile,
): string {
  const value = fields.get(label);
  if (!(value instanceof Uint8Array)) throw malformed(`label ${label} must be a byte string`);
  if (memberBytes !== undefined && value.length !== memberBytes) {
    throw malformed(`label ${label} holds ${value.length} bytes, expected ${memberBytes}`);
  }
  return toBase64Url(value);
}

/**
 * The members of the JWK holding the same public key as the COSE key `bytes`, without the ones
 * that name its type and curve.
 * @throws {TypeError} If `bytes` is anything but a public key of `profile`: a missing `alg` is
 * accepted, as in a JWK, but an unknown field is not.
 */
export function coseMembersForImport(
  bytes: Uint8Array,
  profile: CoseProfile,
): Record<string, string> {
  const fields = readMap(bytes);
  checkField("kty", fields.get(KTY), [profile.kty]);
  if (fields.has(ALG)) checkField("alg", fields.get(ALG), profile.algs);
  if (profile.crv !== undefined) checkField("crv", fields.get(CRV), [profile.crv]);
  const known = [KTY, ALG, CRV, ...profile.members.map(([label]) => label)];
  for (const label of fields.keys()) {
    if (!known.includes(label)) throw malformed(`label ${label} is not expected in a public key`);
  }
  return Object.fromEntries(
    profile.members.map(([label, member]) => [member, readMember(fields, label, profile)]),
  );
}

/** The first bytes of a CBOR item of up to 65,535: a longer key can't be imported. */
function writeHead(major: number, argument: number): number[] {
  const type = major << 5;
  if (argument < 24) return [type | argument];
  if (argument < 256) return [type | 24, argument];
  return [type | 25, argument >> 8, argument & 0xff];
}

function writeValue(value: CoseValue): number[] {
  if (typeof value !== "number") return [...writeHead(BYTES, value.length), ...value];
  return value < 0 ? writeHead(NEGATIVE, -1 - value) : writeHead(UNSIGNED, value);
}

/** Writes the public key of `jwk` as a COSE key, in the canonical order of WebAuthn. */
export function coseForExport(jwk: IJsonWebKey, profile: CoseProfile): Uint8Array {
  const fields: [number, CoseValue][] = [
    [KTY, profile.kty],
    [ALG, profile.algs[0]],
  ];
  if (profile.crv !== undefined) fields.push([CRV, profile.crv]);
  for (const [label, member] of profile.members) {
    fields.push([label, fromBase64Url(String(jwk[member]))]);
  }
  return Uint8Array.from([
    ...writeHead(MAP, fields.length),
    ...fields.flatMap(([label, value]) => [...writeValue(label), ...writeValue(value)]),
  ]);
}
