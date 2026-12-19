#!/usr/bin/env node
// Verifies what would actually be published, rather than what is sitting in
// packages/<name>/dist. `vp test` imports the build output by path and
// packages/test-e2e loads it through workspace links, not a packed tarball, so
// neither would notice a package.json whose `files` or `exports` no longer
// describe the tree npm packs - a stale `exports` target,
// a renamed chunk, or source and test files riding along into the tarball.
//
// For every publishable package this:
//   1. packs it with `vp pm pack` (or, with `--tarballs <dir>`, takes the
//      tarball the release already packed from <dir>/<package folder>/, so
//      the release checks exactly what it uploads) and checks the file list
//      against an allowlist, so
//      nothing outside dist/, README.md, LICENSE and package.json can be
//      published, and the LICENSE is there;
//   2. extracts the tarballs into a staging node_modules;
//   3. imports and requires every subpath in each package's `exports` from
//      that staging tree, and checks `require` got the CJS build rather than
//      Node's require(esm) fallback;
//   4. checks the package declares `types`, and every file an `exports`,
//      `main`, `types` or `typesVersions` entry points at is in the tarball.
//
// The publishable set comes from release-please-config.json, which is the
// same list the release workflow publishes from. That config is checked too:
//   5. every package under packages/ that isn't private is in the release
//      config, and the config only lists packages that exist;
//   6. once released, the manifest version and the package.json and
//      deno.json versions agree;
//   7. a publishable package isn't marked private;
//   8. a publishable package declares no runtime dependency but @solidora/core;
//   9. each package's LICENSE is byte-identical to the repository's.
//
// Needs `vp run build` to have run first.
// Run it with: vp run verify-packages [--tarballs <dir>]

import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

const ROOT = process.cwd();

/** Everything a published tarball is allowed to contain. */
const ALLOWED = [/^package\.json$/, /^README\.md$/, /^LICENSE$/, /^dist\/.+$/];

/** Paths that must never be published, checked separately so the error says why. */
const FORBIDDEN: ReadonlyArray<{ pattern: RegExp; reason: string }> = [
  { pattern: /(^|\/)src\//, reason: "source file" },
  { pattern: /\.(test|spec)\./, reason: "test file" },
  { pattern: /(^|\/)tsconfig[^/]*\.json$/, reason: "tsconfig" },
  { pattern: /\.map$/, reason: "source map" },
  { pattern: /(^|\/)\.env/, reason: "environment file" },
  { pattern: /(^|\/)vite\.config\./, reason: "build config" },
];

interface PackedFile {
  path: string;
}

interface PackResult {
  filename: string;
  files: PackedFile[];
}

interface PackageJson {
  name: string;
  version: string;
  private?: boolean;
  scripts?: Record<string, string>;
  exports?: Record<string, string | Record<string, string>>;
  main?: string;
  types?: string;
  typesVersions?: Record<string, Record<string, string[]>>;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

const failures: string[] = [];

function fail(pkg: string, message: string): void {
  failures.push(`${pkg}: ${message}`);
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(join(ROOT, path), "utf8")) as T;
}

function publishablePackageDirs(): string[] {
  const config = readJson<{ packages: Record<string, unknown> }>("release-please-config.json");
  return Object.keys(config.packages).sort();
}

function readManifest(): Record<string, string> {
  return readJson<Record<string, string>>(".release-please-manifest.json");
}

function readPackageJson(dir: string): PackageJson {
  return JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as PackageJson;
}

/** Every packages/<name>/ that holds a package.json, released or not. */
function workspacePackageDirs(): string[] {
  return readdirSync(join(ROOT, "packages"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => `packages/${entry.name}`)
    .filter((dir) => existsSync(join(ROOT, dir, "package.json")))
    .sort();
}

/**
 * The release config, the manifest and the workspace have to describe the same set of
 * packages. A package missing from the config is never released and never complains.
 */
function checkReleaseConfig(configured: string[], manifest: Record<string, string>): void {
  const inConfig = new Set(configured);
  const inManifest = new Set(Object.keys(manifest));
  checkPublishablePackages(inConfig);
  checkConfigAndManifest(inConfig, inManifest);
}

// A package enters the manifest with its first release, so it may be missing from it until then.
function checkPublishablePackages(inConfig: Set<string>): void {
  for (const dir of workspacePackageDirs()) {
    const pkg = readPackageJson(join(ROOT, dir));
    if (pkg.private !== true && !inConfig.has(dir)) {
      fail(
        pkg.name,
        "is publishable but missing from release-please-config.json, so it never ships",
      );
    }
  }
}

function checkConfigAndManifest(inConfig: Set<string>, inManifest: Set<string>): void {
  for (const dir of inConfig) {
    if (!existsSync(join(ROOT, dir, "package.json"))) {
      failures.push(`release-please-config.json lists "${dir}", which has no package.json`);
    }
  }
  for (const dir of inManifest) {
    if (!inConfig.has(dir)) {
      failures.push(
        `.release-please-manifest.json lists "${dir}", which release-please-config.json doesn't`,
      );
    }
  }
}

/** What release-please and the publish job assume about a package it is going to release. */
function checkReleaseMetadata(
  dir: string,
  pkg: PackageJson,
  manifest: Record<string, string>,
): void {
  const released = manifest[dir];
  if (released !== undefined && released !== pkg.version) {
    fail(
      pkg.name,
      `is ${pkg.version} in package.json but ${released} in .release-please-manifest.json`,
    );
  }
  if (pkg.private === true) {
    fail(
      pkg.name,
      "is in release-please-config.json but marked private, so npm refuses to publish it",
    );
  }
  const jsr = readJson<{ name?: string; version?: string }>(join(dir, "deno.json"));
  if (jsr.name !== pkg.name || jsr.version !== pkg.version) {
    fail(
      pkg.name,
      `is ${pkg.version} in package.json but ${jsr.name}@${jsr.version} in deno.json, which JSR publishes`,
    );
  }
}

/** The only runtime dependency a published package may declare. */
const ALLOWED_DEPENDENCY = "@solidora/core";

/**
 * A published package installs at most @solidora/core, so no third-party dependency of this
 * repository reaches a consumer. The report-only `bun audit` in CI rests on it.
 */
function checkRuntimeDependencies(pkg: PackageJson): void {
  const optional = Object.keys(pkg.optionalDependencies ?? {});
  if (optional.length > 0) {
    fail(pkg.name, `declares optionalDependencies (${optional.join(", ")}) - none are allowed`);
  }
  const others = Object.keys(pkg.dependencies ?? {}).filter((name) => name !== ALLOWED_DEPENDENCY);
  if (others.length > 0) {
    fail(
      pkg.name,
      `declares dependencies (${others.join(", ")}) - only ${ALLOWED_DEPENDENCY} is allowed`,
    );
  }
}

/** Index of `--tarballs <dir>` in the arguments: the release's own tarballs, one folder per package. */
const TARBALLS = ((index) =>
  index === -1 ? undefined : resolve(ROOT, process.argv[index + 1] ?? ""))(
  process.argv.indexOf("--tarballs"),
);

function pack(dir: string, destination: string): PackResult {
  let source = destination;
  if (TARBALLS === undefined) {
    // vp packs with the workspace's package manager, which rewrites workspace: ranges as the
    // release does; a fresh folder per package, so its tarball is the only one there.
    source = mkdtempSync(join(destination, "pack-"));
    execFileSync("vp", ["pm", "pack", "--pack-destination", source], {
      cwd: dir,
      stdio: ["ignore", "ignore", "inherit"],
    });
  } else {
    source = join(TARBALLS, basename(dir));
  }
  const tarballs = existsSync(source)
    ? readdirSync(source).filter((name) => name.endsWith(".tgz"))
    : [];
  if (tarballs.length !== 1) {
    throw new Error(
      `expected one tarball for ${dir} in ${source}, found ${String(tarballs.length)}`,
    );
  }
  const tarball = join(source, tarballs[0]);
  const listing = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" });
  const files = listing
    .split("\n")
    .filter((line) => line !== "" && !line.endsWith("/"))
    .map((line) => ({ path: line.replace(/^package\//, "") }));
  return { filename: tarball, files };
}

function checkContents(pkg: PackageJson, files: PackedFile[]): void {
  for (const { path } of files) {
    const forbidden = FORBIDDEN.find((rule) => rule.pattern.test(path));
    if (forbidden) {
      fail(pkg.name, `packs a ${forbidden.reason}: ${path}`);
      continue;
    }
    if (!ALLOWED.some((pattern) => pattern.test(path))) {
      fail(pkg.name, `packs an unexpected file: ${path}`);
    }
  }
  if (!files.some(({ path }) => path === "package.json")) {
    fail(pkg.name, "tarball has no package.json");
  }
  if (!files.some(({ path }) => path.startsWith("dist/"))) {
    fail(pkg.name, "tarball has no dist/ output");
  }
  if (!files.some(({ path }) => path === "LICENSE")) {
    fail(pkg.name, "tarball has no LICENSE - the MIT notice has to travel with the copy");
  }
}

/**
 * npm only picks up a LICENSE sitting in the package directory, so each package carries
 * its own copy of the repository's. Twelve copies drift silently - a new year on the
 * root notice and nowhere else - so they are compared rather than trusted.
 */
function checkLicense(dir: string, pkg: PackageJson, rootLicense: string): void {
  const path = join(dir, "LICENSE");
  if (!existsSync(path)) {
    fail(pkg.name, "has no LICENSE, so the tarball would ship none - copy the root one");
  } else if (readFileSync(path, "utf8") !== rootLicense) {
    fail(pkg.name, "has a LICENSE that differs from the repository's - copy the root one");
  }
}

/** A package declares its types, and every file its manifest points at is in the tarball. */
function checkDeclaredFiles(pkg: PackageJson, files: PackedFile[]): void {
  const packed = new Set(files.map(({ path }) => path));
  if (pkg.types === undefined) {
    fail(pkg.name, "declares no `types`, so older TypeScript setups and the types badge miss them");
  }

  for (const target of declaredFiles(pkg)) {
    const normalized = target.replace(/^\.\//, "");
    if (!packed.has(normalized)) {
      fail(pkg.name, `declares "${target}" but the tarball doesn't contain it`);
    }
  }
}

function declaredFiles(pkg: PackageJson): Set<string> {
  const declared = new Set<string>();
  for (const [subpath, target] of Object.entries(pkg.exports ?? {})) {
    if (subpath === "./package.json") continue;
    for (const file of typeof target === "string" ? [target] : Object.values(target)) {
      declared.add(file);
    }
  }
  if (pkg.main !== undefined) declared.add(pkg.main);
  if (pkg.types !== undefined) declared.add(pkg.types);
  for (const file of Object.values(pkg.typesVersions ?? {})
    .flatMap(Object.values)
    .flat()) {
    declared.add(file);
  }
  return declared;
}

function extract(tarball: string, into: string): void {
  mkdirSync(into, { recursive: true });
  // npm tarballs put everything under a "package/" prefix.
  execFileSync("tar", ["-xzf", tarball, "-C", into, "--strip-components=1"], { stdio: "inherit" });
}

/**
 * Copies a package's runtime dependencies into the staging tree, as the lockfile installed them
 * for it, so its imports resolve the way they would for a consumer.
 */
function stageDependencies(dir: string, pkg: PackageJson, stagingModules: string): void {
  const require = createRequire(join(dir, "package.json"));
  for (const name of Object.keys(pkg.dependencies ?? {})) {
    const into = join(stagingModules, name);
    if (existsSync(into)) continue;
    try {
      cpSync(dirname(require.resolve(`${name}/package.json`)), into, { recursive: true });
    } catch {
      fail(pkg.name, `depends on ${name}, which isn't installed - run \`vp install\` first`);
    }
  }
}

/** Imports a subpath through Node's resolver, from the staging tree. */
function checkImport(
  pkg: PackageJson,
  subpath: string,
  staging: string,
  loader: "import" | "require",
): void {
  const specifier = subpath === "." ? pkg.name : `${pkg.name}/${subpath.replace(/^\.\//, "")}`;
  const quoted = JSON.stringify(specifier);
  const source =
    loader === "import"
      ? `
    const module = await import(${quoted});
    if (Object.keys(module).length === 0) throw new Error("resolved but exports nothing");
  `
      : `
    // Node 20.19+ can require() an ES module, which would hide a missing CJS build.
    if (!require.resolve(${quoted}).endsWith(".cjs")) throw new Error("resolved to the ES module");
    if (Object.keys(require(${quoted})).length === 0) throw new Error("resolved but exports nothing");
  `;
  const inputType = loader === "import" ? "module" : "commonjs";
  try {
    execFileSync(process.execPath, [`--input-type=${inputType}`, "--eval", source], {
      cwd: staging,
      stdio: ["ignore", "ignore", "pipe"],
      encoding: "utf8",
    });
  } catch (error) {
    // Node leads with an internal frame and trails with its version banner, so the
    // useful line is the first one naming an error, e.g. "Error [ERR_MODULE_NOT_FOUND]: ...".
    const stderr = (error as { stderr?: string }).stderr ?? "";
    const details =
      stderr.split("\n").find((line) => /^\w*Error\b[^:]*:/.test(line.trim())) ??
      stderr.trim().split("\n")[0] ??
      "no output";
    fail(pkg.name, `${loader} "${specifier}" from a packed install failed: ${details.trim()}`);
  }
}

function main(): void {
  const staging = mkdtempSync(join(tmpdir(), "cryptography-ts-verify-"));
  const stagingModules = join(staging, "node_modules");
  mkdirSync(stagingModules, { recursive: true });

  try {
    const dirs = publishablePackageDirs();
    const manifest = readManifest();
    const rootLicense = readFileSync(join(ROOT, "LICENSE"), "utf8");
    const pkgs: PackageJson[] = [];

    checkReleaseConfig(dirs, manifest);

    for (const dir of dirs) {
      const absolute = resolve(ROOT, dir);
      // checkReleaseConfig already reported this one; don't crash reading it.
      if (!existsSync(join(absolute, "package.json"))) continue;

      const pkg = readPackageJson(absolute);
      pkgs.push(pkg);

      checkReleaseMetadata(dir, pkg, manifest);
      checkRuntimeDependencies(pkg);
      checkLicense(absolute, pkg, rootLicense);

      if (!existsSync(join(absolute, "dist"))) {
        fail(pkg.name, "has no dist/ - run `vp run build` first");
        continue;
      }

      const { filename, files } = pack(absolute, staging);
      checkContents(pkg, files);
      checkDeclaredFiles(pkg, files);
      extract(filename, join(stagingModules, pkg.name));
      stageDependencies(absolute, pkg, stagingModules);
    }

    for (const pkg of pkgs) {
      for (const subpath of Object.keys(pkg.exports ?? { ".": "" })) {
        if (subpath === "./package.json") continue;
        checkImport(pkg, subpath, staging, "import");
        checkImport(pkg, subpath, staging, "require");
      }
    }

    if (failures.length > 0) {
      console.error(`Package verification failed:\n  ${failures.join("\n  ")}`);
      process.exitCode = 1;
      return;
    }
    console.log(`Verified ${String(dirs.length)} packed packages and their release config.`);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

main();
