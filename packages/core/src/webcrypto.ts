// The slice of WebCrypto this library uses, typed here so its sources need no DOM library.

/** A WebCrypto algorithm identifier: a name with parameters. */
export type WebCryptoAlgorithm = string | ({ name: string } & Record<string, unknown>);

/** The SubtleCrypto methods this library calls. */
export interface Subtle {
  digest(algorithm: WebCryptoAlgorithm, data: Uint8Array): Promise<ArrayBuffer>;
  generateKey(
    algorithm: WebCryptoAlgorithm,
    extractable: boolean,
    usages: string[],
  ): Promise<unknown>;
  importKey(
    format: string,
    data: Uint8Array | object,
    algorithm: WebCryptoAlgorithm,
    extractable: boolean,
    usages: string[],
  ): Promise<unknown>;
  exportKey(format: string, key: unknown): Promise<ArrayBuffer | object>;
  sign(algorithm: WebCryptoAlgorithm, key: unknown, data: Uint8Array): Promise<ArrayBuffer>;
  verify(
    algorithm: WebCryptoAlgorithm,
    key: unknown,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  encrypt(algorithm: WebCryptoAlgorithm, key: unknown, data: Uint8Array): Promise<ArrayBuffer>;
  decrypt(algorithm: WebCryptoAlgorithm, key: unknown, data: Uint8Array): Promise<ArrayBuffer>;
}

interface WebCrypto {
  subtle?: Subtle;
  getRandomValues?: (array: Uint8Array) => Uint8Array;
}

const webCrypto = (): WebCrypto | undefined =>
  (globalThis as unknown as { crypto?: WebCrypto }).crypto;

/** Tells whether the runtime has `crypto.subtle` and `crypto.getRandomValues`. */
export function hasWebCrypto(): boolean {
  const crypto = webCrypto();
  return (
    typeof crypto?.subtle?.digest === "function" && typeof crypto.getRandomValues === "function"
  );
}

/** The runtime's SubtleCrypto; call `hasWebCrypto()` first. */
export function subtle(): Subtle {
  return webCrypto()!.subtle!;
}

/** Fills `array` from the runtime's CSPRNG; call `hasWebCrypto()` first. */
export function fillRandom(array: Uint8Array): void {
  webCrypto()!.getRandomValues!(array);
}
