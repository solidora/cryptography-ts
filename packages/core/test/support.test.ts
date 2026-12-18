import { expect, test, vi } from "vite-plus/test";
import { ecdsaP256SigningAlgorithm, ed25519SigningAlgorithm } from "../src/index.ts";

// Support is probed once per algorithm and process: this file runs in its own module scope.
test("an algorithm whose probe fails is unsupported, and stays so", async () => {
  const importKey = vi
    .spyOn(crypto.subtle, "importKey")
    .mockRejectedValueOnce(new Error("NotSupportedError"));
  expect(await ed25519SigningAlgorithm.isSupported()).toBe(false);
  expect(await ed25519SigningAlgorithm.isSupported()).toBe(false);
  expect(importKey).toHaveBeenCalledTimes(1);
  expect(await ecdsaP256SigningAlgorithm.isSupported()).toBe(true);
});
