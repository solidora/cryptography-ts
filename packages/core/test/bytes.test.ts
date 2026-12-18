import { afterEach, describe, expect, test, vi } from "vite-plus/test";
import { RANDOM_CHUNK_BYTES, assertLength, secureRandomBytes, toBytes } from "../src/bytes.ts";
import { hasWebCrypto } from "../src/webcrypto.ts";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("toBytes", () => {
  test("returns a Uint8Array as is and encodes strings as UTF-8", () => {
    const bytes = Uint8Array.of(1, 2);
    expect(toBytes(bytes, "data")).toBe(bytes);
    expect(toBytes("é😀", "data")).toEqual(Uint8Array.of(0xc3, 0xa9, 0xf0, 0x9f, 0x98, 0x80));
    expect(toBytes("", "data")).toEqual(new Uint8Array(0));
  });

  test.each([
    ["a lone low surrogate", "a\udc00b", 1],
    ["a high surrogate at the end", "ab\ud800", 2],
    ["a high surrogate before a non-surrogate", "\ud800a", 0],
    ["two high surrogates", "😀\ud800\ud800", 2],
  ])("refuses %s", (_, text, index) => {
    expect(() => toBytes(text, "data")).toThrow(
      new TypeError(`data holds a lone surrogate at index ${index}, which UTF-8 cannot encode`),
    );
  });

  test("refuses anything but bytes and strings", () => {
    expect(() => toBytes([1, 2] as never, "data")).toThrow(
      new TypeError("data must be a Uint8Array or a string"),
    );
  });
});

describe("assertLength", () => {
  test.each([0, 1, Number.MAX_SAFE_INTEGER])("accepts %d", (length) => {
    expect(assertLength(length)).toBe(length);
  });

  test.each([-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, "3", undefined])(
    "refuses %s",
    (length) => {
      expect(() => assertLength(length)).toThrow(RangeError);
    },
  );
});

describe("secureRandomBytes", () => {
  // Most runtimes refuse getRandomValues above 65,536 bytes: every call must stay below it.
  test.each([
    [0, []],
    [1, [1]],
    [RANDOM_CHUNK_BYTES, [RANDOM_CHUNK_BYTES]],
    [RANDOM_CHUNK_BYTES + 1, [RANDOM_CHUNK_BYTES, 1]],
    [200_000, [RANDOM_CHUNK_BYTES, RANDOM_CHUNK_BYTES, RANDOM_CHUNK_BYTES, 3392]],
  ])("draws %d bytes in chunks of at most 64 KiB", (length, chunks) => {
    const getRandomValues = vi.spyOn(crypto, "getRandomValues");
    const bytes = secureRandomBytes(length);
    expect(bytes).toHaveLength(length);
    expect(getRandomValues.mock.calls.map(([array]) => (array as Uint8Array).length)).toEqual(
      chunks,
    );
  });

  test("fills every chunk, up to the last byte", () => {
    vi.spyOn(crypto, "getRandomValues").mockImplementation((array) => {
      (array as Uint8Array).fill(0xff);
      return array;
    });
    expect(secureRandomBytes(200_000).every((byte) => byte === 0xff)).toBe(true);
  });

  test("draws different bytes each time", () => {
    expect(secureRandomBytes(32)).not.toEqual(secureRandomBytes(32));
  });
});

describe("hasWebCrypto", () => {
  test("is true on this runtime", () => {
    expect(hasWebCrypto()).toBe(true);
  });

  test.each([
    ["no crypto", undefined],
    ["no subtle", { getRandomValues: () => {} }],
    ["no digest", { subtle: {}, getRandomValues: () => {} }],
    ["no getRandomValues", { subtle: { digest: () => {} } }],
  ])("is false with %s", (_, value) => {
    vi.stubGlobal("crypto", value);
    expect(hasWebCrypto()).toBe(false);
  });
});
