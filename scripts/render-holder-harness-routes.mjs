// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";

const descriptor = JSON.parse(readFileSync(0, "utf8"));
const file = descriptor.file.find(({ name }) =>
  name === "reallyme/openid4vci/v1/holder_harness.proto");
const service = file?.service?.find(({ name }) => name === "OpenId4VciHolderHarnessService");
const identifier = /^[A-Za-z][A-Za-z0-9]*$/u;
if (!service?.method?.length || typeof file.package !== "string" ||
    !file.package.split(".").every((part) => /^[a-z][a-z0-9]*$/u.test(part))) {
  throw new Error("missing holder harness service in the Buf descriptor");
}

const lines = [
  "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved",
  "//",
  "// SPDX-License-Identifier: MIT OR Apache-2.0",
  "",
  "//! HTTP operation paths generated from the holder harness service descriptor.",
  "",
];
const constants = new Set();
for (const { name, clientStreaming, serverStreaming } of service.method) {
  if (!identifier.test(name) || clientStreaming || serverStreaming) {
    throw new Error("unsupported holder harness RPC in the Buf descriptor");
  }
  const constant = name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toUpperCase();
  if (constants.has(constant)) throw new Error("duplicate holder harness route constant");
  constants.add(constant);
  lines.push(`/// HTTP POST path for the protobuf ${name} operation.`);
  lines.push(`pub const ${constant}: &str = "/${file.package}.${service.name}/${name}";`);
  lines.push("");
}
process.stdout.write(lines.join("\n"));
