import type { ICryptographyProvider } from "@solidora/cryptography";
import { toHex } from "./hex.ts";

// Your application code: it receives a provider and never knows which mode is behind it.
export async function encryptMessage({ encryption }: ICryptographyProvider, text: string) {
  const key = await encryption.generateKey();
  const { nonce, data } = await encryption.encrypt({ key, data: text });

  return { nonce: toHex(nonce), data: toHex(data) };
}
