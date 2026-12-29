import type {
  IEncryptionAlgorithm,
  IHashAlgorithm,
  ISignatureVerificationAlgorithm,
} from "./types.ts";

/** An algorithm, and every fallback configured for it, is not supported by this runtime. */
export class UnsupportedAlgorithmError extends Error {
  /** The configured algorithm. */
  readonly algorithm: IHashAlgorithm | IEncryptionAlgorithm | ISignatureVerificationAlgorithm;

  /** Names the configured algorithm and the fallbacks that were tried. */
  constructor(
    algorithm: IHashAlgorithm | IEncryptionAlgorithm | ISignatureVerificationAlgorithm,
    fallbacks: readonly { name: string }[] = [],
  ) {
    const tried =
      fallbacks.length === 0
        ? ""
        : `, nor its fallbacks ${fallbacks.map(({ name }) => name).join(", ")}`;
    super(`${algorithm.name} is not supported by this runtime${tried}`);
    this.name = "UnsupportedAlgorithmError";
    this.algorithm = algorithm;
  }
}

/** Decryption failed: tampered data, or a wrong key, nonce or associated data. */
export class DecryptionError extends Error {
  /** Wraps the runtime's own error as `cause`. */
  constructor(cause: unknown) {
    super("Decryption failed: the data, key, nonce or associated data do not match", { cause });
    this.name = "DecryptionError";
  }
}
