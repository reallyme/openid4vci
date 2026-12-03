// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repositoryRoot = fileURLToPath(new URL("..", import.meta.url));
const fixtureFiles = [
  "scripts/check-ssi-remote-resolution.mjs",
  "Cargo.toml",
  "Cargo.lock",
  "crates/http/Cargo.toml",
  "fuzz/Cargo.toml",
  "fuzz/Cargo.lock",
];

// These synthetic registry records test the policy independently of the live
// lockfiles, whose upgrade may be blocked by an unpublished upstream release.
const fixturePackages = [
  ["reallyme-buffa", "0.1.3"],
  ["reallyme-codec-proto", "0.4.7"],
  ["reallyme-jose", "0.8.0"],
  ["reallyme-jose-proto", "0.8.0"],
  ["reallyme-codec", "0.4.7"],
  ["reallyme-crypto", "0.5.1"],
  ["reallyme-cose", "0.5.1"],
  ["reallyme-zk-api", "0.4.1"],
  ...[
    "reallyme-credential", "reallyme-credential-audit", "reallyme-credential-claims",
    "reallyme-credential-status", "reallyme-ssi-core", "reallyme-ssi-proto", "reallyme-openid-oauth",
    "reallyme-openid4vc-profiles", "reallyme-trust-core", "reallyme-trust-x509",
    "reallyme-mdoc", "reallyme-revocation", "reallyme-sd-jwt",
  ].map((name) => [name, "0.8.0"]),
];
const fixtureLock = fixturePackages.map(([name, version]) =>
  `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${"0".repeat(64)}"\n`,
).join("\n");

function withFixture(mutate, verify) {
  const directory = mkdtempSync(join(tmpdir(), "openid4vci-dependency-policy-"));
  const root = join(directory, "openid4vci");
  try {
    for (const relativePath of fixtureFiles) {
      const destination = join(root, relativePath);
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, readFileSync(join(repositoryRoot, relativePath)));
    }
    // Synthetic published manifests must not inherit local development sources.
    for (const manifest of ["Cargo.toml", "crates/http/Cargo.toml"]) {
      rewrite(join(root, manifest), (contents) => contents.replace(
        /\bpath\s*=\s*"(?:\.\.\/)+(?:ssi|zk)\/[^"]*",\s*/gu,
        "",
      ));
    }
    for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
      writeFileSync(join(root, lockfile), fixtureLock);
    }
    mutate(root);
    const result = spawnSync(process.execPath, [join(root, fixtureFiles[0])], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(result.error, undefined);
    verify(result);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function rewrite(path, transform) {
  writeFileSync(path, transform(readFileSync(path, "utf8")));
}

function rewritePackage(path, name, transform) {
  rewrite(path, (contents) => {
    const blocks = contents.split("[[package]]");
    let matches = 0;
    const result = blocks.map((block) => {
      if (!block.includes(`\nname = "${name}"\n`)) return block;
      matches += 1;
      return transform(block);
    });
    assert.equal(matches, 1);
    return result.join("[[package]]");
  });
}

function rejected(result, reason) {
  assert.equal(result.status, 1);
  assert.ok(result.stderr.includes(reason));
  assert.equal(result.stdout, "");
}

test("exact synthetic registry records satisfy the publication policy", () => {
  withFixture(() => {}, (result) => {
    assert.equal(result.status, 0);
    assert.equal(result.stderr, "");
    assert.ok(result.stdout.includes("registry crates"));
  });
});

test("SSI path and Git overrides remain prohibited", () => {
  for (const override of ['path = "../ssi/crates/credential"', 'git = "https://example.invalid/ssi"']) {
    withFixture((root) => {
      rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
        'reallyme-credential = { version = "=0.8.0",',
        `reallyme-credential = { version = "=0.8.0", ${override},`,
      ));
    }, (result) => rejected(result, "reallyme-credential must resolve from crates.io"));
  }
});

test("SSI versions must match the exact published release", () => {
  withFixture((root) => {
    rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
      'reallyme-credential = { version = "=0.8.0",',
      'reallyme-credential = { version = "=0.5.0",',
    ));
  }, (result) => rejected(result, "reallyme-credential must use exact version =0.8.0"));
});

test("both lockfiles require registry sources and checksums for SSI and JOSE", () => {
  const packages = ["reallyme-credential", "reallyme-ssi-core", "reallyme-jose-proto"];
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const name of packages) {
      for (const [field, reason] of [
        ["source", `must resolve ${name} 0.8.0 from crates.io`],
        ["checksum", `must lock the crates.io checksum for ${name}`],
      ]) {
        withFixture((root) => {
          rewritePackage(join(root, lockfile), name, (block) => block.replace(
            new RegExp(`^${field} = .*\\n`, "mu"),
            "",
          ));
        }, (result) => rejected(result, `${lockfile} ${reason}`));
      }
    }
  }
});

test("both lockfiles reject duplicate SSI packages", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    withFixture((root) => {
      rewrite(join(root, lockfile), (contents) => `${contents}\n[[package]]\nname = "reallyme-credential"\nversion = "0.8.0"\n`);
    }, (result) => rejected(result, `${lockfile} must contain exactly one reallyme-credential package`));
  }
});

test("ZK API rejects the previous exact dependency pin", () => {
  withFixture((root) => {
    rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
      'reallyme-zk-api = { version = "=0.4.1",',
      'reallyme-zk-api = { version = "=0.4.0",',
    ));
  }, (result) => rejected(result, "reallyme-zk-api must use exact version =0.4.1"));
});

test("ZK API rejects alternate dependency sources", () => {
  for (const override of [
    'path = "../zk/crates/api"',
    'git = "https://example.invalid/zk"',
    'registry = "other"',
  ]) {
    withFixture((root) => {
      rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
        'reallyme-zk-api = { version = "=0.4.1",',
        `reallyme-zk-api = { version = "=0.4.1", ${override},`,
      ));
    }, (result) => rejected(result, "reallyme-zk-api must resolve from crates.io"));
  }
});

test("both lockfiles require one published ZK API package with its checksum", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const [transform, reason] of [
      [(block) => block.replace(/^source = .*\n/mu, ""), "must resolve reallyme-zk-api 0.4.1 from crates.io"],
      [(block) => block.replace(/^checksum = .*\n/mu, ""), "must lock the crates.io checksum for reallyme-zk-api"],
      [(block) => block.replace('version = "0.4.1"', 'version = "0.2.1"'), "must resolve reallyme-zk-api 0.4.1 from crates.io"],
      [(block) => block.replace('version = "0.4.1"', 'version = "0.4.0"'), "must resolve reallyme-zk-api 0.4.1 from crates.io"],
      [() => "\n", "must contain exactly one reallyme-zk-api package"],
      [(block) => block + "\n[[package]]\nname = \"reallyme-zk-api\"\nversion = \"0.4.1\"\n", "must contain exactly one reallyme-zk-api package"],
    ]) {
      withFixture((root) => {
        rewritePackage(join(root, lockfile), "reallyme-zk-api", transform);
      }, (result) => rejected(result, `${lockfile} ${reason}`));
    }
  }
});

for (const [name, patch, rejectedVersions] of [
  ["reallyme-codec", "0.4.8", ["0.4.6", "0.5.0", "0.4.8-rc.1"]],
  ["reallyme-crypto", "0.5.2", ["0.5.0", "0.6.0", "0.5.2-rc.1"]],
  ["reallyme-cose", "0.5.2", ["0.5.0", "0.6.0", "0.5.2-rc.1"]],
  ["reallyme-jose", "0.8.1", ["0.7.0", "0.9.0", "0.8.1-rc.1"]],
]) {
  test(`${name} admits later patches and rejects incompatible lock versions`, () => {
    for (const version of [patch, ...rejectedVersions]) {
      withFixture((root) => {
        for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
          rewritePackage(join(root, lockfile), name, (block) =>
            block.replace(/^version = "[^"]+"/mu, `version = "${version}"`));
        }
      }, (result) => {
        assert.equal(result.status, version === patch ? 0 : 1, result.stderr);
      });
    }
  });
}
