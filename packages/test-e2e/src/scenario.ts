/*
 * Shared smoke checks: plain code, no test framework, so the same scenarios run on every runtime
 * and module format the package supports. A failed check rejects, and the unhandled rejection
 * makes the scenario exit non-zero. No top-level await: the scenarios also run as CommonJS.
 */
import type { ICryptographyProvider } from "@solidora/cryptography";

export function check(condition: boolean, message: string): void {
  if (!condition) throw new Error(`smoke check failed: ${message}`);
}

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export const unhex = (text: string): Uint8Array =>
  Uint8Array.from(text.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

/** Checks two byte arrays hold the same bytes. */
export function checkBytes(actual: Uint8Array, expected: Uint8Array | string, what: string): void {
  const wanted = typeof expected === "string" ? expected : hex(expected);
  check(hex(actual) === wanted, `${what}: got ${hex(actual)}, expected ${wanted}`);
}

/** Checks `run` rejects with an error of class `type`. */
export async function checkRejects(
  run: () => Promise<unknown>,
  type: abstract new (...args: never[]) => Error,
  what: string,
): Promise<void> {
  const outcome = await run().then(
    () => undefined,
    (error: unknown) => error,
  );
  check(outcome instanceof type, `${what}: expected a ${type.name}, got ${String(outcome)}`);
}

/** Runs the steps in order, naming the failed step in its error. */
export function scenario(steps: Record<string, () => Promise<void>>): void {
  const run = async () => {
    for (const [name, step] of Object.entries(steps)) {
      try {
        await step();
      } catch (error) {
        throw new Error(`${name}: ${error instanceof Error ? error.message : String(error)}`, {
          cause: error,
        });
      }
    }
  };
  run().catch((error: unknown) => {
    // Rethrown outside the promise chain: an uncaught error exits non-zero on every runtime.
    setTimeout(() => {
      throw error;
    });
  });
}

/** What every provider must honour, whatever its keys and nonces. */
export function roundTrips(provider: ICryptographyProvider): Record<string, () => Promise<void>> {
  return {
    hashing: async () => {
      const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
      checkBytes(await provider.hashing.hash({ data: "abc" }), abc, "SHA-256(abc)");
    },
    "message authentication": async () => {
      const key = await provider.messageAuthentication.importKey({
        format: "raw",
        data: new Uint8Array(64).fill(1),
      });
      const code = await provider.messageAuthentication.create({ key, data: "message" });
      check(
        await provider.messageAuthentication.verify({ key, data: "message", code }),
        "code verifies",
      );
      check(
        !(await provider.messageAuthentication.verify({ key, data: "other", code })),
        "code of other data fails",
      );
    },
    signing: async () => {
      const { privateKey, publicKey } = await provider.signing.generateKeyPair();
      const signature = await provider.signing.sign({ privateKey, data: "message" });
      check(
        await provider.signing.verify({ publicKey, data: "message", signature }),
        "signature verifies",
      );
      check(
        !(await provider.signing.verify({ publicKey, data: "other", signature })),
        "signature of other data fails",
      );
      const jwk = await provider.signing.exportPublicKey({ key: publicKey, format: "jwk" });
      const imported = await provider.signing.importPublicKey({ format: "jwk", data: jwk });
      check(
        await provider.signing.verify({ publicKey: imported, data: "message", signature }),
        "imported JWK verifies",
      );
    },
  };
}
