// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const driver = join(dirname(fileURLToPath(import.meta.url)), "regenerate-openid4vci-proto.sh");

function run(version, missingPackaging = false) {
  const directory = mkdtempSync(join(tmpdir(), "contract-driver-"));
  try {
    // The driver replaces generated output, so exercise it only in an isolated repository.
    const root = join(directory, "repository");
    const generated = join(root, "crates/proto/src/generated/buffa");
    mkdirSync(join(root, "scripts"), { recursive: true });
    mkdirSync(join(root, "crates/proto/proto"), { recursive: true });
    mkdirSync(generated, { recursive: true });
    writeFileSync(join(generated, "stale.rs"), "old generated output\n");
    for (const file of ["buf.yaml", "buf.gen.yaml"]) writeFileSync(join(root, file), "version: v2\n");
    const copiedDriver = join(root, "scripts/regenerate-openid4vci-proto.sh");
    copyFileSync(driver, copiedDriver);
    const trace = join(directory, "trace");
    for (const executable of ["protoc-gen-reallyme-buffa", "protoc-gen-reallyme-buffa-packaging"]) {
      if (missingPackaging && executable.endsWith("-packaging")) continue;
      const path = join(directory, executable);
      writeFileSync(path, `#!/bin/sh\nprintf '%s\\n' '${executable} ${version}'\n`);
      chmodSync(path, 0o755);
    }
    for (const executable of ["node", "rustfmt"]) {
      const path = join(directory, executable);
      writeFileSync(path, "#!/bin/sh\nexit 0\n");
      chmodSync(path, 0o755);
    }
    const buf = join(directory, "buf");
    writeFileSync(buf, '#!/bin/sh\nif [ "$1" = build ]; then\n  for destination do :; done\n  case "$destination" in\n    *binpb) printf "%s" "canonical descriptor" > "$destination" ;;\n  esac\n  exit\nfi\npwd >> "$GENERATION_TRACE"\nmkdir -p crates/proto/src/generated/buffa\nprintf "%s\\n" "pub const GENERATED: bool = true;" > crates/proto/src/generated/buffa/fresh.rs\n');
    chmodSync(buf, 0o755);
    const result = spawnSync("/bin/bash", [copiedDriver], {
      env: { ...process.env, PATH: `${directory}:/usr/bin:/bin`, GENERATION_TRACE: trace },
      encoding: "utf8", timeout: 10_000,
    });
    assert.equal(result.error, undefined);
    return {
      status: result.status,
      generated: existsSync(join(generated, "fresh.rs")),
      descriptor: existsSync(join(root, "scripts/conformance/generated_contracts/holder-harness.b64")),
      certificationDescriptor: existsSync(join(root, "scripts/conformance/generated_contracts/oidf-certification.b64")),
      harnessRoutes: existsSync(join(generated, "holder_harness_routes.rs")),
      stale: existsSync(join(generated, "stale.rs")),
      trace: existsSync(trace) ? readFileSync(trace, "utf8").trim().split("\n") : [],
    };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("published generators replace stale derived output in the isolated module", () => {
  const result = run("0.1.3");
  assert.equal(result.status, 0);
  assert.equal(result.generated, true);
  assert.equal(result.descriptor, true);
  assert.equal(result.certificationDescriptor, true);
  assert.equal(result.harnessRoutes, true);
  assert.equal(result.stale, false);
  assert.equal(result.trace.length, 1);
});

for (const version of ["0.9.2", "0.1.2", "0.1.30", "0.1.3-dev"]) {
  test(`generator version ${version} fails before generation or replacement`, () => {
    const result = run(version);
    assert.notEqual(result.status, 0);
    assert.equal(result.generated, false);
    assert.equal(result.descriptor, false);
    assert.equal(result.certificationDescriptor, false);
    assert.equal(result.harnessRoutes, false);
    assert.equal(result.stale, true);
    assert.deepEqual(result.trace, []);
  });
}

test("a missing packaging generator preserves existing output", () => {
  const result = run("0.1.3", true);
  assert.notEqual(result.status, 0);
  assert.equal(result.stale, true);
  assert.deepEqual(result.trace, []);
});
