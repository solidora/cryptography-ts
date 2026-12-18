import { describe, expect, test, vi } from "vite-plus/test";
import { P256_ORDER, fromHex, lowS, toBigInt, toFixedBytes } from "../src/algorithms.ts";
import { ordinal } from "../src/deterministic-builder.ts";
import {
  G,
  addPoints,
  multiplyBase,
  scalarOfJwk,
  signRfc6979,
  signWithNonces,
} from "../src/ecdsa-p256-rfc6979.ts";
import { hex } from "./helpers.ts";

const N = P256_ORDER;
const mod = (value: bigint) => ((value % N) + N) % N;

describe("P-256 arithmetic", () => {
  test("the point at infinity is the identity", () => {
    expect(addPoints(undefined, G)).toBe(G);
    expect(addPoints(G, undefined)).toBe(G);
    expect(addPoints(undefined, undefined)).toBeUndefined();
  });

  test("P + (-P) is the point at infinity", () => {
    const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
    expect(addPoints(G, { x: G.x, y: P - G.y })).toBeUndefined();
  });

  test("n * G is the point at infinity, and 0 * G too", () => {
    expect(multiplyBase(N)).toBeUndefined();
    expect(multiplyBase(0n)).toBeUndefined();
  });

  test("2G = G + G, and (n - 1)G = -G", () => {
    expect(multiplyBase(2n)).toEqual(addPoints(G, G));
    expect(multiplyBase(N - 1n)?.x).toBe(G.x);
  });
});

describe("signWithNonces", () => {
  const d = 1n;
  const e = 7n;

  test("skips nonces outside [1, n - 1], retrying before each new one", async () => {
    const nonces = [0n, N, N + 5n, 3n];
    let retries = 0;
    const signature = await signWithNonces(
      d,
      e,
      async () => nonces.shift()!,
      async () => {
        retries++;
      },
    );
    expect(retries).toBe(3);
    const r = mod(multiplyBase(3n)!.x);
    expect(toBigInt(signature.subarray(0, 32))).toBe(r);
  });

  test("skips a nonce that gives s = 0", async () => {
    // With k = 1, r = G.x mod n, and e = -r * d makes s = k^-1 (e + r d) = 0.
    const r = mod(G.x);
    const nonces = [1n, 2n];
    let retries = 0;
    const signature = await signWithNonces(
      d,
      mod(-r * d),
      async () => nonces.shift()!,
      async () => {
        retries++;
      },
    );
    expect(retries).toBe(1);
    expect(toBigInt(signature.subarray(0, 32))).toBe(mod(multiplyBase(2n)!.x));
  });

  test("always returns s in the lower half of the order", async () => {
    for (const k of [2n, 3n, 4n, 5n, 6n, 7n]) {
      const signature = await signWithNonces(
        d,
        e,
        async () => k,
        async () => {},
      );
      expect(toBigInt(signature.subarray(32)) <= N >> 1n).toBe(true);
    }
  });
});

describe("signRfc6979", () => {
  // RFC 6979, appendix A.2.5, P-256 with SHA-256, message "sample", normalized to low-S.
  test("reproduces the RFC 6979 test vector", async () => {
    const d = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
    const signature = await signRfc6979(d, new TextEncoder().encode("sample"));
    const r = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
    const s = 0xf7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8n;
    expect(hex(signature)).toBe(r + hex(toFixedBytes(N - s, 32)));
  });

  test("draws the next candidate when one is out of range (step h.3)", async () => {
    // HMAC calls 1-4 derive K and V; call 5 yields the first candidate: force it to 0.
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    let calls = 0;
    const spy = vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => {
      calls++;
      return calls === 5 ? new ArrayBuffer(32) : sign(...args);
    });
    const d = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
    const signature = await signRfc6979(d, new TextEncoder().encode("sample"));
    spy.mockRestore();
    // Two more HMAC calls update K and V, then call 8 gives a valid candidate.
    expect(calls).toBe(8);
    expect(hex(signature.subarray(0, 32))).not.toBe(
      "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    );
    expect(toBigInt(signature.subarray(32)) <= N >> 1n).toBe(true);
  });
});

describe("helpers", () => {
  test("lowS keeps a low s and rewrites a high one", () => {
    const low = new Uint8Array(64).fill(1, 0, 32);
    low.set(toFixedBytes(N >> 1n, 32), 32);
    expect(lowS(low)).toBe(low);
    const high = new Uint8Array(64).fill(1, 0, 32);
    high.set(toFixedBytes(N - 1n, 32), 32);
    const normalized = lowS(high);
    expect(normalized.subarray(0, 32)).toEqual(high.subarray(0, 32));
    expect(toBigInt(normalized.subarray(32))).toBe(1n);
    expect(toBigInt(high.subarray(32))).toBe(N - 1n);
  });

  test("fromHex and toFixedBytes", () => {
    expect(fromHex("")).toEqual(new Uint8Array(0));
    expect(fromHex("00ff10")).toEqual(Uint8Array.of(0, 255, 16));
    expect(toFixedBytes(0x0102n, 4)).toEqual(Uint8Array.of(0, 0, 1, 2));
  });

  test.each([
    ["AQ", 1n],
    ["AQI", 0x0102n],
    ["AQID", 0x010203n],
    ["_-8", 0xffefn],
  ])("scalarOfJwk reads base64url %s", (d, scalar) => {
    expect(scalarOfJwk(d)).toBe(scalar);
  });

  test.each([
    [1, "1st"],
    [2, "2nd"],
    [3, "3rd"],
    [4, "4th"],
    [10, "10th"],
    [11, "11th"],
    [12, "12th"],
    [13, "13th"],
    [21, "21st"],
    [22, "22nd"],
    [23, "23rd"],
    [101, "101st"],
    [111, "111th"],
  ])("ordinal(%d) is %s", (n, text) => {
    expect(ordinal(n)).toBe(text);
  });
});
