import type { IJsonWebKey } from "./types.ts";

/** What a JWK must say to belong to an algorithm. */
export interface JwkProfile {
  kty: string;
  crv?: string;
  /** The `alg` values accepted on import; the first one is written on export. */
  algs: readonly string[];
}

function checkMember(name: string, actual: unknown, expected: readonly string[]): void {
  if (!expected.includes(actual as string)) {
    throw new TypeError(`JWK ${name} is ${String(actual)}, expected ${expected.join(" or ")}`);
  }
}

/**
 * A copy of `jwk` WebCrypto can import on every runtime: checked against `profile`, then
 * stripped of `alg` (spelled differently across runtimes), `ext` and `key_ops`, which the
 * caller's own options replace.
 * @throws {TypeError} If `jwk` is not an object, or names another key type, curve or algorithm.
 */
export function jwkForImport(jwk: unknown, profile: JwkProfile): IJsonWebKey {
  if (typeof jwk !== "object" || jwk === null) throw new TypeError("A JWK must be an object");
  const { alg, ext: _ext, key_ops: _keyOps, ...rest } = jwk as IJsonWebKey;
  checkMember("kty", rest.kty, [profile.kty]);
  if (profile.crv !== undefined) checkMember("crv", rest.crv, [profile.crv]);
  if (alg !== undefined) checkMember("alg", alg, profile.algs);
  return rest;
}

/** An exported JWK with its canonical `alg`, whatever the runtime wrote. */
export function jwkForExport(jwk: object, profile: JwkProfile): IJsonWebKey {
  return { ...(jwk as IJsonWebKey), alg: profile.algs[0] };
}
