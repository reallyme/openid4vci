#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const cratesIoSource = "registry+https://github.com/rust-lang/crates.io-index";
const ssiMinimum = "0.8.4";
const cryptoMinimum = "0.5.3";
const joseMinimum = "0.8.3";
const coseMinimum = "0.5.2";
const zkMinimum = "0.4.2";
const generatorRuntime = "reallyme-buffa";
const manifestDependencies = [
  { manifest: "Cargo.toml", name: "buffa", packageName: generatorRuntime, version: "0.1.3" },
  { manifest: "Cargo.toml", name: "reallyme-codec-proto", version: "0.4.7" },
  { manifest: "Cargo.toml", name: "reallyme-jose", version: joseMinimum },
  { manifest: "Cargo.toml", name: "reallyme-codec", version: "0.4.7" },
  { manifest: "Cargo.toml", name: "reallyme-crypto", version: cryptoMinimum },
  { manifest: "Cargo.toml", name: "reallyme-credential", version: ssiMinimum },
  {
    manifest: "Cargo.toml",
    name: "reallyme-credential-status",
    version: ssiMinimum,
  },
  { manifest: "Cargo.toml", name: "reallyme-ssi-proto", version: ssiMinimum },
  {
    manifest: "Cargo.toml",
    name: "reallyme-openid-oauth",
    version: ssiMinimum,
  },
  {
    manifest: "Cargo.toml",
    name: "reallyme-openid4vc-profiles",
    version: ssiMinimum,
  },
  {
    manifest: "Cargo.toml",
    name: "reallyme-trust-core",
    version: ssiMinimum,
  },
  {
    manifest: "Cargo.toml",
    name: "envelopes-x509",
    packageName: "reallyme-trust-x509",
    version: ssiMinimum,
  },
  { manifest: "Cargo.toml", name: "reallyme-mdoc", version: ssiMinimum },
  {
    manifest: "Cargo.toml",
    name: "reallyme-revocation",
    version: ssiMinimum,
  },
  { manifest: "Cargo.toml", name: "reallyme-cose", version: coseMinimum },
  { manifest: "Cargo.toml", name: "reallyme-zk-api", version: zkMinimum },
  {
    manifest: "crates/http/Cargo.toml",
    name: "reallyme-sd-jwt",
    version: ssiMinimum,
  },
  {
    manifest: "fuzz/Cargo.toml",
    name: "reallyme-crypto",
    version: cryptoMinimum,
  },
  { manifest: "fuzz/Cargo.toml", name: "reallyme-codec", version: "0.4.7" },
];
const rootLockedDependencies = [
  { name: "reallyme-buffa", version: "0.1.3" },
  { name: "reallyme-codec-proto", version: "0.4.7" },
  { name: "reallyme-jose", version: joseMinimum },
  { name: "reallyme-jose-proto", version: joseMinimum },
  { name: "reallyme-codec", version: "0.4.7" },
  { name: "reallyme-crypto", version: cryptoMinimum },
  { name: "reallyme-credential", version: ssiMinimum },
  { name: "reallyme-credential-audit", version: ssiMinimum },
  { name: "reallyme-credential-claims", version: ssiMinimum },
  { name: "reallyme-credential-status", version: ssiMinimum },
  { name: "reallyme-ssi-core", version: ssiMinimum },
  { name: "reallyme-ssi-proto", version: ssiMinimum },
  { name: "reallyme-openid-oauth", version: ssiMinimum },
  { name: "reallyme-openid4vc-profiles", version: ssiMinimum },
  { name: "reallyme-trust-core", version: ssiMinimum },
  { name: "reallyme-trust-x509", version: ssiMinimum },
  { name: "reallyme-mdoc", version: ssiMinimum },
  { name: "reallyme-revocation", version: ssiMinimum },
  { name: "reallyme-cose", version: coseMinimum },
  { name: "reallyme-sd-jwt", version: ssiMinimum },
  { name: "reallyme-zk-api", version: zkMinimum },
];
const rootMinimums = new Map(rootLockedDependencies.map(({ name, version }) => [name, version]));
const fuzzMinimums = new Map(rootMinimums);
fuzzMinimums.delete("reallyme-mdoc");
fuzzMinimums.delete("reallyme-sd-jwt");
const localPackages = new Set([
  "reallyme-openid4vci",
  "reallyme-openid4vci-proto",
  "reallyme-openid4vci-types",
  "reallyme-openid4vci-wallet",
]);
const transitiveFamilies = [
  ["reallyme-codec-", "0.4.0"],
  ["reallyme-cose-", coseMinimum],
  ["reallyme-crypto-", cryptoMinimum],
  ["reallyme-jose-", joseMinimum],
];

function fail(message) {
  console.error(`published dependency resolution check failed: ${message}`);
  process.exit(1);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

// These 0.x contracts permit stable patches within the reviewed minor version.
function matchesCompatibleVersion(minimum, actual) {
  if (typeof actual !== "string") return false;
  const stable = /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/u;
  const floor = stable.exec(minimum);
  const candidate = stable.exec(actual);
  if (floor === null || candidate === null ||
      floor[1] !== candidate[1] || floor[2] !== candidate[2]) return false;
  // Decimal comparison preserves correctness without narrowing Cargo versions.
  return candidate[3].length > floor[3].length ||
    (candidate[3].length === floor[3].length && candidate[3] >= floor[3]);
}

for (const { manifest, name, packageName = name, version } of manifestDependencies) {
  const manifestContents = readFileSync(resolve(root, manifest), "utf8");
  const dependencyPattern = new RegExp(
    `^${escapeRegExp(name)}\\s*=\\s*\\{([^}]+)\\}$`,
    "gmu",
  );
  const matches = [...manifestContents.matchAll(dependencyPattern)];
  if (matches.length !== 1 || matches[0][1] === undefined) {
    fail(`${manifest} must declare ${name} exactly once`);
  }

  const declaration = matches[0][1];
  const requirement = declaration.match(/(?:^|,)\s*version\s*=\s*"([^"]+)"/u)?.[1];
  const pinnedRuntime = packageName === generatorRuntime;
  const minimum = pinnedRuntime ? version : requirement?.replace(/^\^/u, "");
  if (pinnedRuntime && requirement !== `=${version}`) {
    fail(`${manifest} ${name} must match the protobuf generator at =${version}`);
  }
  if (!pinnedRuntime && !matchesCompatibleVersion(version, minimum)) {
    fail(`${manifest} ${name} must allow compatible patches from ${version}`);
  }
  if (/\b(?:git|path|registry)\s*=/u.test(declaration)) {
    fail(`${manifest} ${name} must resolve from crates.io`);
  }
  const declaredPackage = declaration.match(/(?:^|,)\s*package\s*=\s*"([^"]+)"/u)?.[1] ?? name;
  if (declaredPackage !== packageName) {
    fail(`${manifest} ${name} must select package ${packageName}`);
  }
  if (manifest !== "fuzz/Cargo.toml" && !pinnedRuntime &&
      !/(?:^|,)\s*default-features\s*=\s*false\s*(?:,|$)/u.test(declaration)) {
    fail(`${manifest} ${name} must disable default features`);
  }
  if (name === "reallyme-sd-jwt" && !/(?:^|,)\s*features\s*=\s*\[\s*"native"\s*\]/u.test(declaration)) {
    fail(`${manifest} ${name} must select only its native feature`);
  }

  // The fuzz workspace inherits the member manifests and can also raise its own floor.
  const applicableLockfiles = manifest === "fuzz/Cargo.toml" ? [fuzzMinimums] : [rootMinimums, fuzzMinimums];
  for (const minimums of applicableLockfiles) {
    const previous = minimums.get(packageName);
    if (previous !== undefined && matchesCompatibleVersion(previous, minimum)) {
      minimums.set(packageName, minimum);
    }
  }
}

function readLockedPackages(lockfile) {
  return readFileSync(resolve(root, lockfile), "utf8")
    .split("[[package]]")
    .slice(1)
    .map((block) => ({
      name: block.match(/^name = "([^"]+)"$/mu)?.[1],
      version: block.match(/^version = "([^"]+)"$/mu)?.[1],
      source: block.match(/^source = "([^"]+)"$/mu)?.[1],
      checksum: block.match(/^checksum = "([0-9a-f]{64})"$/mu)?.[1],
    }));
}

function approvedTransitiveMinimum(name) {
  if (name === "reallyme-buffa-descriptor" || name === "reallyme-buffa-types") {
    return "0.1.3";
  }
  return transitiveFamilies.find(([prefix]) => name.startsWith(prefix))?.[1];
}

function validateLockfile(lockfile, requiredMinimums) {
  const minimums = new Map(requiredMinimums);
  const packagesByName = new Map();
  for (const entry of readLockedPackages(lockfile)) {
    const { name, source } = entry;
    if (!name?.startsWith("reallyme-") || (localPackages.has(name) && source === undefined)) {
      continue;
    }
    const minimum = minimums.get(name) ?? rootMinimums.get(name) ?? approvedTransitiveMinimum(name);
    if (minimum === undefined) {
      fail(`${lockfile} ${name} is not an approved independently released ReallyMe foundation package`);
    }
    if (packagesByName.has(name)) {
      fail(`${lockfile} must contain exactly one ${name} package`);
    }
    packagesByName.set(name, entry);
    minimums.set(name, minimum);
  }

  for (const [name, minimum] of minimums) {
    const entry = packagesByName.get(name);
    if (entry === undefined) {
      fail(`${lockfile} must contain exactly one ${name} package`);
    }
    if (name === generatorRuntime) {
      if (entry.version !== minimum || entry.source !== cratesIoSource) {
        fail(`${lockfile} must resolve the generator runtime ${name} ${minimum} from crates.io`);
      }
    } else if (!matchesCompatibleVersion(minimum, entry.version) || entry.source !== cratesIoSource) {
      fail(`${lockfile} must resolve ${name} ${minimum} or a compatible patch from crates.io`);
    }
    if (entry.checksum === undefined) {
      fail(`${lockfile} must lock the crates.io checksum for ${name}`);
    }
  }
  return packagesByName.size;
}

const rootCount = validateLockfile("Cargo.lock", rootMinimums);
const fuzzCount = validateLockfile("fuzz/Cargo.lock", fuzzMinimums);
console.log(
  `dependency resolution check passed for ${rootCount} workspace and ${fuzzCount} fuzz registry crates`,
);
