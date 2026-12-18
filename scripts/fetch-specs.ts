#!/usr/bin/env node
// Downloads the cryptography golden values from solidora/_shared-spec, for local runs and CI.
// Bump SHARED_SPEC to take a new version: it is the only place the version is pinned.
//
// Run it from the repository root: vp run fetch-specs

import { mkdirSync, writeFileSync } from "node:fs";

/** solidora/_shared-spec commit holding the golden values these tests expect. */
const SHARED_SPEC = "fbebee97e8b7c01d25f3dd264180b62c5ad09725";

const FILES = [
  "strings.json",
  "hashing.json",
  "message-authentication.json",
  "encryption.json",
  "signing.json",
];

const target = "packages/core/test/spec";
mkdirSync(target, { recursive: true });
for (const file of FILES) {
  const url = `https://raw.githubusercontent.com/solidora/_shared-spec/${SHARED_SPEC}/cryptography/${file}`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  writeFileSync(`${target}/${file}`, await response.text());
}
console.log(
  `Fetched the cryptography golden values at solidora/_shared-spec@${SHARED_SPEC.slice(0, 7)}.`,
);
