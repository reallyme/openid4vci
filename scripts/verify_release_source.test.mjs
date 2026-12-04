#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved

// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import {
  ReleaseSourceError,
  resolveReleaseVersion,
} from "./verify_release_source.mjs";

test("release version is derived only when every publishable crate agrees", () => {
  assert.equal(
    resolveReleaseVersion({
      derivesVersion: true,
      manifestVersions: ["0.4.1", "0.4.1"],
      requestedVersion: undefined,
    }),
    "0.4.1",
  );
  assert.throws(
    () =>
      resolveReleaseVersion({
        derivesVersion: true,
        manifestVersions: ["0.4.1", "0.3.2"],
        requestedVersion: undefined,
      }),
    ReleaseSourceError,
  );
});

test("explicit preflight version remains bound to every crate manifest", () => {
  assert.equal(
    resolveReleaseVersion({
      derivesVersion: false,
      manifestVersions: ["0.4.1", "0.4.1"],
      requestedVersion: "0.4.1",
    }),
    "0.4.1",
  );
  for (const requestedVersion of [undefined, "v0.4.1", "0.4.0", "0.4.2"]) {
    assert.throws(
      () =>
        resolveReleaseVersion({
          derivesVersion: false,
          manifestVersions: ["0.4.1", "0.4.1"],
          requestedVersion,
        }),
      ReleaseSourceError,
    );
  }
});
