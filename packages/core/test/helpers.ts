/** Test helpers: hex conversions and the golden values from solidora/_shared-spec. */
import { existsSync, readFileSync } from "node:fs";

export const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export const unhex = (text: string): Uint8Array =>
  Uint8Array.from(text.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

/** An input of the golden values: text (UTF-8) or hex bytes. */
export type SpecData = { text: string } | { hex: string };

export const dataOf = (data: SpecData): Uint8Array | string =>
  "text" in data ? data.text : unhex(data.hex);

/** Reads `test/spec/<name>` (fetched by `vp run fetch-specs`). */
export function readSpec<T>(name: string): T {
  const file = new URL(`spec/${name}`, import.meta.url);
  if (!existsSync(file)) {
    throw new Error("Missing the golden values: run `vp run fetch-specs` first");
  }
  return JSON.parse(readFileSync(file, "utf8")) as T;
}
