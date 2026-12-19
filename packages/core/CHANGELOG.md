# Changelog

## [0.2.0](https://github.com/solidora/cryptography-ts/compare/cryptography-v0.1.0...cryptography-v0.2.0) (2026-12-19)


### ⚠ BREAKING CHANGES

* **core:** insert .asArranged() after createCryptographyProvider() from @solidora/cryptography/deterministic. The used-up Sequence RangeError message changed.

### Features

* **core:** start the deterministic builder with asArranged() and add sequence whenExhausted ([#4](https://github.com/solidora/cryptography-ts/issues/4)) ([6568745](https://github.com/solidora/cryptography-ts/commit/6568745211211d0b3958d4f0953a31c2fdbfdf2b))

## 0.1.0 (2026-12-18)


### Features

* **core:** add the cryptography provider ([#1](https://github.com/solidora/cryptography-ts/issues/1)) ([688a7c8](https://github.com/solidora/cryptography-ts/commit/688a7c8cfade3063aa8ff4cb38fe621a7d39bb2a))
