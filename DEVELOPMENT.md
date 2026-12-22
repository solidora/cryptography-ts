# Developing @solidora/cryptography

How to work on this repository: setup, commands, and what a change here has to keep true.
The rules shared by every solidora repository (reporting issues, branch and commit
conventions, pull requests, releases) are in the organization's
[CONTRIBUTING.md](https://github.com/solidora/.github/blob/main/CONTRIBUTING.md), and
vulnerabilities are reported as its
[SECURITY.md](https://github.com/solidora/.github/blob/main/SECURITY.md) describes.

## Setup

Requires [Vite+](https://viteplus.dev/) (`vp`) and [Deno](https://deno.com/) in the PATH. Vite+
downloads the pinned package manager ([Bun](https://bun.com/)) and a compatible
[Node.js](https://nodejs.org/) on its own.

```bash
git clone https://github.com/solidora/cryptography-ts.git
cd cryptography-ts
vp install
```

## Development Commands

| Command                  | What it does                                                                      |
| ------------------------ | --------------------------------------------------------------------------------- |
| `vp test`                | Run all tests                                                                     |
| `vp run build`           | Build every package                                                               |
| `vp check`               | Format, lint, and type-check                                                      |
| `vp run verify-packages` | Pack every publishable package and check the tarball (needs a build first)        |
| `vp run fetch-specs`     | Fetch the cross-language golden values the tests compare against                  |
| `vp run fallow`          | Analyze code quality from the coverage report                                     |
| `vp run bench`           | Run the benchmarks of `packages/*/bench`                                          |
| `vp run ready`           | The full local gate: build, check, verify, e2e, TypeScript floor, tests, mutation |

## Benchmarks

`packages/*/bench/*.bench.ts` holds Vitest benchmarks. [CodSpeed](https://codspeed.io) runs them in
CPU simulation on every pull request and push to main (`.github/workflows/codspeed.yml`) and
reports the changes on the pull request. `vp run bench` runs them locally with plain Vitest
timings; `codspeed run -m simulation -- vp run bench` measures them as CI does (needs the
[CodSpeed CLI](https://codspeed.io/docs/cli)).

## Local gate

Before pushing, run `vp run ready`. Commit scopes are the package folder names, e.g.
`feat(core): ...`.

## Cryptographic code

Production operations always run the runtime's WebCrypto. The only cryptography implemented here
is RFC 6979 deterministic ECDSA (`packages/core/src/ecdsa-p256-rfc6979.ts`), which is plain,
not constant-time `bigint` math: it must stay reachable from `/deterministic` only. Outputs are
pinned by the golden values of [solidora/\_shared-spec](https://github.com/solidora/_shared-spec)
(`cryptography/`), fetched at the commit pinned in `scripts/fetch-specs.ts`: a mismatch is a bug
in the code, never in the golden values.
