import { describe, expect, test, vi } from "vite-plus/test";
import { fromHex, lowS, toBigInt, toFixedBytes } from "../src/algorithms.ts";
import {
  P256,
  P384,
  addPoints,
  multiplyBase,
  scalarOfJwk,
  signRfc6979,
  signWithNonces,
} from "../src/ecdsa-rfc6979.ts";
import { hex, unhex } from "./helpers.ts";

describe.each([P256, P384])("$name arithmetic", (curve) => {
  const { base: G, order: N, prime: P } = curve;

  test("the point at infinity is the identity", () => {
    expect(addPoints(curve, undefined, G)).toBe(G);
    expect(addPoints(curve, G, undefined)).toBe(G);
    expect(addPoints(curve, undefined, undefined)).toBeUndefined();
  });

  test("P + (-P) is the point at infinity", () => {
    expect(addPoints(curve, G, { x: G.x, y: P - G.y })).toBeUndefined();
  });

  test("n * G is the point at infinity, and 0 * G too", () => {
    expect(multiplyBase(curve, N)).toBeUndefined();
    expect(multiplyBase(curve, 0n)).toBeUndefined();
  });

  test("2G = G + G, and (n - 1)G = -G", () => {
    expect(multiplyBase(curve, 2n)).toEqual(addPoints(curve, G, G));
    expect(multiplyBase(curve, N - 1n)?.x).toBe(G.x);
  });
});

describe.each([P256, P384])("signWithNonces on $name", (curve) => {
  const { base: G, bytes, order: N } = curve;
  const mod = (value: bigint) => ((value % N) + N) % N;
  const d = 1n;
  const e = 7n;

  test("skips nonces outside [1, n - 1], retrying before each new one", async () => {
    const nonces = [0n, N, N + 5n, 3n];
    let retries = 0;
    const signature = await signWithNonces(
      curve,
      d,
      e,
      async () => nonces.shift()!,
      async () => {
        retries++;
      },
    );
    expect(retries).toBe(3);
    const r = mod(multiplyBase(curve, 3n)!.x);
    expect(toBigInt(signature.subarray(0, bytes))).toBe(r);
  });

  test("skips a nonce that gives s = 0", async () => {
    // With k = 1, r = G.x mod n, and e = -r * d makes s = k^-1 (e + r d) = 0.
    const r = mod(G.x);
    const nonces = [1n, 2n];
    let retries = 0;
    const signature = await signWithNonces(
      curve,
      d,
      mod(-r * d),
      async () => nonces.shift()!,
      async () => {
        retries++;
      },
    );
    expect(retries).toBe(1);
    expect(toBigInt(signature.subarray(0, bytes))).toBe(mod(multiplyBase(curve, 2n)!.x));
  });

  test("always returns s in the lower half of the order", async () => {
    for (const k of [2n, 3n, 4n, 5n, 6n, 7n]) {
      const signature = await signWithNonces(
        curve,
        d,
        e,
        async () => k,
        async () => {},
      );
      expect(toBigInt(signature.subarray(bytes)) <= N >> 1n).toBe(true);
    }
  });
});

describe("signRfc6979", () => {
  // RFC 6979, appendix A.2.5, P-256 with SHA-256, message "sample", normalized to low-S.
  test("reproduces the RFC 6979 test vector", async () => {
    const d = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
    const signature = await signRfc6979(P256, d, new TextEncoder().encode("sample"));
    const r = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
    const s = 0xf7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8n;
    expect(hex(signature)).toBe(r + hex(toFixedBytes(P256.order - s, 32)));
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
    const signature = await signRfc6979(P256, d, new TextEncoder().encode("sample"));
    spy.mockRestore();
    // Two more HMAC calls update K and V, then call 8 gives a valid candidate.
    expect(calls).toBe(8);
    expect(hex(signature.subarray(0, 32))).not.toBe(
      "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    );
    expect(toBigInt(signature.subarray(32)) <= P256.order >> 1n).toBe(true);
  });

  // RFC 6979, appendix A.2.6, P-384 with SHA-384, message "sample", normalized to low-S.
  test("reproduces the RFC 6979 test vector on P-384", async () => {
    const d = toBigInt(
      unhex(
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
      ),
    );
    const signature = await signRfc6979(P384, d, new TextEncoder().encode("sample"));
    const r =
      "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46";
    const s =
      0x99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8n;
    expect(hex(signature)).toBe(r + hex(toFixedBytes(P384.order - s, 48)));
  });
});

describe("helpers", () => {
  const N = P256.order;

  test("lowS keeps a low s and rewrites a high one", () => {
    const low = new Uint8Array(64).fill(1, 0, 32);
    low.set(toFixedBytes(N >> 1n, 32), 32);
    expect(lowS(low, N)).toBe(low);
    const high = new Uint8Array(64).fill(1, 0, 32);
    high.set(toFixedBytes(N - 1n, 32), 32);
    const normalized = lowS(high, N);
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
});
