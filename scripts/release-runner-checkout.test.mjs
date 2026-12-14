// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const sourceCheckout = "Checkout verified release commit without credentials";
const runnerCheckout = "Checkout publication privacy runner";
const runnerPath = ".release-readiness";
const workflow = new URL("../.github/workflows/crates-release.yml", import.meta.url);
const gitEnvironment = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")),
);

function git(directory, ...args) {
  execFileSync("git", ["-C", directory, ...args], {
    env: gitEnvironment,
    stdio: "pipe",
    timeout: 10_000,
  });
}

function checkoutSource(workspace) {
  // The checkout action clears a fresh destination and runs git clean -ffdx
  // when reusing the source repository. Both can remove an earlier nested checkout.
  if (existsSync(join(workspace, ".git"))) {
    git(workspace, "clean", "-ffdx");
  } else {
    for (const entry of readdirSync(workspace)) {
      rmSync(join(workspace, entry), { recursive: true, force: true });
    }
    git(workspace, "init", "--quiet");
    writeFileSync(join(workspace, ".gitignore"), `/${runnerPath}/\n`);
    git(workspace, "add", ".gitignore");
  }
}

function runnerSurvives(checkouts, reused) {
  const workspace = mkdtempSync(join(tmpdir(), "release-checkout-"));
  try {
    const runner = join(workspace, runnerPath);
    const privacyCheck = join(runner, "scripts", "repository-privacy.mjs");
    if (reused) checkoutSource(workspace);
    for (const step of checkouts) {
      if (step === sourceCheckout) {
        checkoutSource(workspace);
      } else {
        assert.equal(step, runnerCheckout);
        mkdirSync(join(runner, "scripts"), { recursive: true });
        git(runner, "init", "--quiet");
        writeFileSync(privacyCheck, "export {};\n");
      }
    }
    return existsSync(privacyCheck);
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

test("the publish job preserves the privacy runner through source checkout cleanup", () => {
  const source = readFileSync(workflow, "utf8").replace(/\r\n/gu, "\n");
  const job = /^  publish:\n([\s\S]+?)(?=^  [a-z][a-z0-9-]*:\n)/mu.exec(source);
  assert.ok(job, "the release workflow must define the publish job");
  const checkouts = [...job[1].matchAll(/^      - name: (.+)$/gmu)]
    .map((step) => step[1])
    .filter((name) => name === sourceCheckout || name === runnerCheckout);
  assert.equal(checkouts.length, 2);
  for (const reused of [false, true]) {
    assert.equal(runnerSurvives([runnerCheckout, sourceCheckout], reused), false);
    assert.equal(runnerSurvives(checkouts, reused), true);
  }
});
