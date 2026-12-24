// Deterministic modes, for tests: the values are the same on every run.
// Never use them in production: their keys and nonces are known.
import { createCryptographyProvider } from "@solidora/cryptography/deterministic";
import { encryptMessage } from "./message.ts";

// Arranged: you declare the keys and nonces. The third message starts the nonces again.
const arranged = createCryptographyProvider()
  .asArranged((arrange) =>
    arrange
      .withFixedEncryptionKey(new Uint8Array(32))
      .withNonceSequence([new Uint8Array(12).fill(1), new Uint8Array(12).fill(2)], {
        whenExhausted: "cycle",
      }),
  )
  .create();

console.log("arranged", await encryptMessage(arranged, "hello"));
console.log("arranged", await encryptMessage(arranged, "hello"));
console.log("arranged", await encryptMessage(arranged, "hello"));

// Driven: the keys and nonces come from a byte source you choose. This one counts: 0, 1, 2, ...
let next = 0;
const counter = {
  generateBytes: ({ length }: { length: number }) => Uint8Array.from({ length }, () => next++),
};
const driven = createCryptographyProvider()
  .asDrivenBy((drive) => drive.withSource(counter))
  .create();

console.log("driven  ", await encryptMessage(driven, "hello"));
console.log("driven  ", await encryptMessage(driven, "hello"));
