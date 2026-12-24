// Native mode, for production: the runtime's own WebCrypto. The keys and nonces change on every run.
import { createCryptographyProvider } from "@solidora/cryptography";
import { toHex } from "./hex.ts";
import { encryptMessage } from "./message.ts";

const cryptography = createCryptographyProvider().asNative().create();
const { secureRandomness, hashing, messageAuthentication, encryption } = cryptography;

console.log("encryptMessage       ", await encryptMessage(cryptography, "hello"));

console.log("secureRandomness     ", toHex(secureRandomness.generateBytes({ length: 16 })));
// A hash has no randomness: this line is the same on every run.
console.log("hashing              ", toHex(await hashing.hash({ data: "hello" })));

const authenticationKey = await messageAuthentication.generateKey();
const code = await messageAuthentication.create({ key: authenticationKey, data: "hello" });
console.log("messageAuthentication", toHex(code));

const encryptionKey = await encryption.generateKey();
const encrypted = await encryption.encrypt({ key: encryptionKey, data: "hello" });
const decrypted = await encryption.decrypt({ key: encryptionKey, encrypted });
console.log("encryption           ", toHex(encrypted.data), new TextDecoder().decode(decrypted));

// Signing: StackBlitz's WebCrypto has no signing algorithm, neither Ed25519 (the default) nor
// ECDSA, so this throws an UnsupportedAlgorithmError there. Uncomment it to run it on your machine.
//
// const { signing } = cryptography;
// const { privateKey, publicKey } = await signing.generateKeyPair();
// const signature = await signing.sign({ privateKey, data: "hello" });
// console.log("signing              ", toHex(signature));
// console.log("verify: same data    ", await signing.verify({ publicKey, data: "hello", signature }));
// console.log("verify: other data   ", await signing.verify({ publicKey, data: "hullo", signature }));
