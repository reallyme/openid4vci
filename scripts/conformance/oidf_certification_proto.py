# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Load the generated OpenID4VCI certification message and enum descriptors."""

import base64
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import Message

PACKAGE = "reallyme.openid4vci.v1."
_DESCRIPTOR = Path(__file__).with_name("generated_contracts") / "oidf-certification.b64"
_POOL = descriptor_pool.DescriptorPool()
_FILES = descriptor_pb2.FileDescriptorSet.FromString(
    base64.b64decode(b"".join(_DESCRIPTOR.read_bytes().splitlines()), validate=True)
)
for _file in _FILES.file:
    _POOL.Add(_file)


def enum_number(enum: str, member: str) -> int:
    return _POOL.FindEnumTypeByName(PACKAGE + enum).values_by_name[member].number


def message_type(name: str) -> type[Message]:
    return message_factory.GetMessageClass(_POOL.FindMessageTypeByName(PACKAGE + name))
