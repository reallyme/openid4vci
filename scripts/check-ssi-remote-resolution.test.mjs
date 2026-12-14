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
const fixtureSsiPackages = [
  "reallyme-credential", "reallyme-credential-audit", "reallyme-credential-claims",
  "reallyme-credential-status", "reallyme-ssi-core", "reallyme-ssi-proto", "reallyme-openid-oauth",
  "reallyme-openid4vc-profiles", "reallyme-trust-core", "reallyme-trust-x509",
  "reallyme-mdoc", "reallyme-revocation", "reallyme-sd-jwt",
];
const fixturePackages = [
  ["reallyme-buffa", "0.1.3"],
  ["reallyme-buffa-descriptor", "0.1.3"],
  ["reallyme-codec-proto", "0.4.7"],
  ["reallyme-jose", "0.9.0"],
  ["reallyme-jose-proto", "0.9.0"],
  ["reallyme-codec", "0.4.7"],
  ["reallyme-crypto", "0.5.5"],
  ["reallyme-cose", "0.5.2"],
  ["reallyme-zk-api", "0.4.2"],
  ...fixtureSsiPackages.map((name) => [name, "0.9.0"]),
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

test("synthetic registry records at the reviewed minimums satisfy the publication policy", () => {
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
        'reallyme-credential = { version = "^0.9.0",',
        `reallyme-credential = { version = "^0.9.0", ${override},`,
      ));
    }, (result) => rejected(result, "reallyme-credential must resolve from crates.io"));
  }
});

test("SSI requirements use a compatible stable range", () => {
  for (const requirement of ["=0.9.0", ">=0.9.0", "^0.8.4", "^0.8.9", "^0.10.0", "^0.9.1-rc.1"]) {
    withFixture((root) => {
      rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
        'reallyme-credential = { version = "^0.9.0",',
        `reallyme-credential = { version = "${requirement}",`,
      ));
    }, (result) => rejected(result, "reallyme-credential must allow compatible patches from 0.9.0"));
  }
});

test("both lockfiles accept SSI 0.9.1 at the reviewed SSI minor version", () => {
  withFixture((root) => {
    for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
      for (const name of fixtureSsiPackages) {
        rewritePackage(join(root, lockfile), name, (block) =>
          block.replace('version = "0.9.0"', 'version = "0.9.1"'));
      }
    }
  }, (result) => assert.equal(result.status, 0, result.stderr));
});

test("a higher compatible requirement applies to the relevant lockfiles", () => {
  withFixture((root) => {
    rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
      'reallyme-credential = { version = "^0.9.0",',
      'reallyme-credential = { version = "0.9.1",',
    ));
  }, (result) => rejected(result, "Cargo.lock must resolve reallyme-credential 0.9.1 or a compatible patch"));

  for (const updateFuzzLockfile of [false, true]) {
    withFixture((root) => {
      rewrite(join(root, "fuzz/Cargo.toml"), (contents) => contents.replace(
        'reallyme-codec = { version = "^0.4.7",',
        'reallyme-codec = { version = "^0.4.8",',
      ));
      if (updateFuzzLockfile) {
        rewritePackage(join(root, "fuzz/Cargo.lock"), "reallyme-codec", (block) =>
          block.replace('version = "0.4.7"', 'version = "0.4.8"'));
      }
    }, (result) => {
      if (updateFuzzLockfile) assert.equal(result.status, 0, result.stderr);
      else rejected(result, "fuzz/Cargo.lock must resolve reallyme-codec 0.4.8 or a compatible patch");
    });
  }
});

test("both lockfiles require registry sources and checksums for SSI and JOSE", () => {
  const packages = ["reallyme-credential", "reallyme-ssi-core", "reallyme-jose-proto"];
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const name of packages) {
      for (const [field, reason] of [
        ["source", `must resolve ${name} 0.9.0 or a compatible patch from crates.io`],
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
      rewrite(join(root, lockfile), (contents) => `${contents}\n[[package]]\nname = "reallyme-credential"\nversion = "0.9.0"\n`);
    }, (result) => rejected(result, `${lockfile} must contain exactly one reallyme-credential package`));
  }
});

test("both lockfiles reject JOSE 0.8 alongside JOSE 0.9", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const name of ["reallyme-jose", "reallyme-jose-proto"]) {
      withFixture((root) => {
        const legacyPackage = fixtureLock.split("\n\n").find((block) =>
          block.includes(`\nname = "${name}"\n`));
        assert.ok(legacyPackage);
        rewrite(join(root, lockfile), (contents) =>
          `${contents}\n${legacyPackage.replace('version = "0.9.0"', 'version = "0.8.3"')}\n`);
      }, (result) => rejected(result, `${lockfile} must contain exactly one ${name} package`));
    }
  }
});

test("ZK API rejects a compatible requirement below the first reviewed patch", () => {
  withFixture((root) => {
    rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
      'reallyme-zk-api = { version = "^0.4.2",',
      'reallyme-zk-api = { version = "^0.4.0",',
    ));
  }, (result) => rejected(result, "reallyme-zk-api must allow compatible patches from 0.4.2"));
});

test("ZK API rejects alternate dependency sources", () => {
  for (const override of [
    'path = "../zk/crates/api"',
    'git = "https://example.invalid/zk"',
    'registry = "other"',
  ]) {
    withFixture((root) => {
      rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
        'reallyme-zk-api = { version = "^0.4.2",',
        `reallyme-zk-api = { version = "^0.4.2", ${override},`,
      ));
    }, (result) => rejected(result, "reallyme-zk-api must resolve from crates.io"));
  }
});

test("both lockfiles require one published ZK API package with its checksum", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const [transform, reason] of [
      [(block) => block.replace(/^source = .*\n/mu, ""), "must resolve reallyme-zk-api 0.4.2 or a compatible patch from crates.io"],
      [(block) => block.replace(/^checksum = .*\n/mu, ""), "must lock the crates.io checksum for reallyme-zk-api"],
      [(block) => block.replace('version = "0.4.2"', 'version = "0.2.1"'), "must resolve reallyme-zk-api 0.4.2 or a compatible patch from crates.io"],
      [(block) => block.replace('version = "0.4.2"', 'version = "0.4.0"'), "must resolve reallyme-zk-api 0.4.2 or a compatible patch from crates.io"],
      [() => "\n", "must contain exactly one reallyme-zk-api package"],
      [(block) => block + "\n[[package]]\nname = \"reallyme-zk-api\"\nversion = \"0.4.2\"\n", "must contain exactly one reallyme-zk-api package"],
    ]) {
      withFixture((root) => {
        rewritePackage(join(root, lockfile), "reallyme-zk-api", transform);
      }, (result) => rejected(result, `${lockfile} ${reason}`));
    }
  }
});

test("Buffa runtime must match the pinned protobuf generator", () => {
  withFixture((root) => {
    rewrite(join(root, "Cargo.toml"), (contents) => contents.replace(
      'buffa = { package = "reallyme-buffa", version = "=0.1.3",',
      'buffa = { package = "reallyme-buffa", version = "^0.1.3",',
    ));
  }, (result) => rejected(result, "buffa must match the protobuf generator at =0.1.3"));

  withFixture((root) => {
    rewritePackage(join(root, "Cargo.lock"), "reallyme-buffa", (block) =>
      block.replace('version = "0.1.3"', 'version = "0.1.4"'));
  }, (result) => rejected(result, "Cargo.lock must resolve the generator runtime reallyme-buffa 0.1.3"));
});

for (const [name, patch, rejectedVersions] of [
  ["reallyme-buffa-descriptor", "0.1.4", ["0.1.2", "0.2.0", "0.1.4-rc.1"]],
  ["reallyme-codec", "0.4.8", ["0.4.6", "0.5.0", "0.4.8-rc.1"]],
  ["reallyme-crypto", "0.5.6", ["0.5.4", "0.6.0", "0.5.5-rc.1"]],
  ["reallyme-cose", "0.5.3", ["0.5.1", "0.6.0", "0.5.2-rc.1"]],
  ["reallyme-jose", "0.9.1", ["0.8.3", "0.10.0", "0.9.0-rc.1"]],
  ["reallyme-zk-api", "0.4.3", ["0.4.0", "0.5.0", "0.4.3-rc.1"]],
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

test("both lockfiles reject unapproved registry dependencies", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    withFixture((root) => {
      const extra = fixtureLock.split("\n\n")[0].replace('name = "reallyme-buffa"', 'name = "reallyme-unapproved"');
      rewrite(join(root, lockfile), (contents) => `${contents}\n${extra}\n`);
    }, (result) => rejected(result, `${lockfile} reallyme-unapproved is not an approved`));
  }
});
