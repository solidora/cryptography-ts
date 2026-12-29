import { expect, test, vi } from "vite-plus/test";
import {
  ecdsaP256SigningAlgorithm,
  ecdsaP384SigningAlgorithm,
  ed25519SigningAlgorithm,
  rs256VerificationAlgorithm,
} from "../src/index.ts";

// Support is probed once per algorithm and process: this file runs in its own module scope.
test("an algorithm whose probe fails is unsupported, and stays so", async () => {
  const importKey = vi
    .spyOn(crypto.subtle, "importKey")
    .mockRejectedValueOnce(new Error("NotSupportedError"));
  expect(await ed25519SigningAlgorithm.isSupported()).toBe(false);
  expect(await ed25519SigningAlgorithm.isSupported()).toBe(false);
  expect(importKey).toHaveBeenCalledTimes(1);
  expect(await ecdsaP256SigningAlgorithm.isSupported()).toBe(true);
  expect(await ecdsaP384SigningAlgorithm.isSupported()).toBe(true);
  expect(await rs256VerificationAlgorithm.isSupported()).toBe(true);
});
