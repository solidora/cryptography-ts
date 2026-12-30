# Changelog

## [0.4.0](https://github.com/solidora/cryptography-ts/compare/cryptography-v0.3.1...cryptography-v0.4.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **core:** importKey(), importPublicKey() and importPrivateKey() take the key to import as serializedKey instead of data, which now only means the message: replace { format, data } with { format, serializedKey: data }.

### Features

* **core:** choose the signing algorithm per key, and add ES384, RS256 and COSE keys ([#40](https://github.com/solidora/cryptography-ts/issues/40)) ([d959d78](https://github.com/solidora/cryptography-ts/commit/d959d78b3348772a3cc31a03ee0fa8845937c7ab))

## [0.3.1](https://github.com/solidora/cryptography-ts/compare/cryptography-v0.3.0...cryptography-v0.3.1) (2026-12-28)


### Bug Fixes

* **playground:** use the released version ([#36](https://github.com/solidora/cryptography-ts/issues/36)) ([fbc0640](https://github.com/solidora/cryptography-ts/commit/fbc06409817055e16bcab2f2cda64a53d7aaefa1)), refs [#35](https://github.com/solidora/cryptography-ts/issues/35)

## [0.3.0](https://github.com/solidora/cryptography-ts/compare/cryptography-v0.2.0...cryptography-v0.3.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **core:** withHashAlgorithm(), withEncryptionAlgorithm(), withSigningAlgorithm(), withBestEffort() and withUnsupportedAlgorithms() no longer change the builder they are called on: use the builder they return. Chained calls work as before.

### Features

* **core:** return a new builder from every algorithm setting ([#30](https://github.com/solidora/cryptography-ts/issues/30)) ([a094be6](https://github.com/solidora/cryptography-ts/commit/a094be6f3713d717a3ceb36b92195d584265364a))


### Bug Fixes

* **core:** ignore values declared after asArranged()'s callback returned ([#31](https://github.com/solidora/cryptography-ts/issues/31)) ([a094be6](https://github.com/solidora/cryptography-ts/commit/a094be6f3713d717a3ceb36b92195d584265364a))

## [0.2.0](https://github.com/solidora/cryptography-ts/compare/cryptography-v0.1.0...cryptography-v0.2.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* **core:** declare arranged values in asArranged's callback instead of chaining them on the builder: asArranged((arrange) => arrange.withFixedNonce(nonce)). The algorithm settings stay after the mode.
* **core:** call asNative() after createCryptographyProvider() from @solidora/cryptography. ICryptographyProviderBuilder now only offers asNative(); the algorithm settings moved to INativeCryptographyProviderBuilder. IEncryptionAlgorithm gains a required keyBytes.
* **core:** `bytes.generate({ length })` is now `secureRandomness.generateBytes({ length })`. `ISecureByteGenerator` is now `ISecureRandomByteGenerator`, extended by the new group interface `ISecureRandomness`. The deterministic builder's `withFixedBytes` and `withBytesSequence` are now `withFixedRandomBytes` and `withRandomBytesSequence`.
* **core:** insert .asArranged() after createCryptographyProvider() from @solidora/cryptography/deterministic. The used-up Sequence RangeError message changed.

### Features

* **core:** declare deterministic mode inputs in the mode's callback ([#17](https://github.com/solidora/cryptography-ts/issues/17)) ([3e09336](https://github.com/solidora/cryptography-ts/commit/3e09336634fa742af1ef3a26b30e2a14dc85e13b))
* **core:** drive by withSource(IRandomByteGenerator) and drop the secure source mark ([#18](https://github.com/solidora/cryptography-ts/issues/18)) ([85646f2](https://github.com/solidora/cryptography-ts/commit/85646f2847ab860b8d4524cc4d08fc0f0bd298a1))
* **core:** read declared sequences with @solidora/core ([#11](https://github.com/solidora/cryptography-ts/issues/11)) ([a7b2394](https://github.com/solidora/cryptography-ts/commit/a7b2394a4c5712d622a1dd0f1f3904e21df1e3d7))
* **core:** rename the bytes group to secureRandomness ([#10](https://github.com/solidora/cryptography-ts/issues/10)) ([3ecc9dd](https://github.com/solidora/cryptography-ts/commit/3ecc9dd5f729099ea485ca76bfb19ba08185c8b5))
* **core:** start providers with asNative() and add asDrivenBy() ([#14](https://github.com/solidora/cryptography-ts/issues/14)) ([351c97b](https://github.com/solidora/cryptography-ts/commit/351c97b6244542f6e3fb3dcd5f4b87a65391b212))
* **core:** start the deterministic builder with asArranged() and add sequence whenExhausted ([#4](https://github.com/solidora/cryptography-ts/issues/4)) ([6568745](https://github.com/solidora/cryptography-ts/commit/6568745211211d0b3958d4f0953a31c2fdbfdf2b))

## 0.1.0 (2026-12-18)


### Features

* **core:** add the cryptography provider ([#1](https://github.com/solidora/cryptography-ts/issues/1)) ([688a7c8](https://github.com/solidora/cryptography-ts/commit/688a7c8cfade3063aa8ff4cb38fe621a7d39bb2a))
