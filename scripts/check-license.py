#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: LicenseRef-D2K-PL-1.0
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# See LICENSE and THIRD_PARTY_NOTICES.md.

"""Check the staged tree (the checked-out commit in CI). Run from the repo root."""
from pathlib import PurePosixPath
import re
import subprocess
import sys
import tarfile

BASE = "f0c91ff3c7e4d6b9d624148a6b7fc13db23116b8"
PL = b"LicenseRef-D2K-PL-1.0"
PROJECT = b"D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k"
SCOPE = b"MIT through f0c91ff3. New D2K material only: " + PL + b"."
SUFFIXES = set(".c .h .inc .cc .cpp .hpp .rs .go .sh .py .js .cjs .mjs .ts .css .html "
               ".yml .yaml .service .timer .applescript .svg".split())
EXTERNAL = {"core/google_prefixes.inc", "core/profiles/psl_index.h", "internal/web/assets/gsap.js"}
DOCS = {"LICENSE", "THIRD_PARTY_NOTICES.md", "licenses/D2K-PL-1.0.en.txt"}


def source(path):
    p = PurePosixPath(path)
    if path in EXTERNAL or path.startswith((".impeccable/", "panel/test_server_san.dSYM/")):
        return False
    return (p.suffix in SUFFIXES or p.name == "Makefile" or
            path in {"files/config", "files/S99d2k", "files/d2k-openwrt-init"})


def snapshot(tree):
    files = {}
    with subprocess.Popen(["git", "archive", "--format=tar", tree], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.isfile() and (entry.name in DOCS or source(entry.name)):
                    files[entry.name] = archive.extractfile(entry).read()
        proc.stdout.read()
        if proc.wait():
            raise SystemExit("Cannot read license baseline or index. Use a full checkout.")
    return files


def body(data):
    # Ignore just the initial attribution block, retaining shebangs and code.
    lines = data.splitlines(keepends=True)
    for i, line in enumerate(lines[:5]):
        if b"SPDX-License-Identifier:" not in line:
            continue
        start = i - int(i > 0 and b"SPDX-FileCopyrightText:" in lines[i-1])
        if start and lines[start-1].strip() == b"/*":
            start -= 1
        end = i + 1
        if b"*/" not in line:
            while end < len(lines):
                item = lines[end].lstrip(b" #*/")
                if lines[end].strip() == b"*/":
                    end += 1
                    break
                if not item.startswith((b"Source: https://github.com/", b"When copying or porting",
                                        b"retain the copyright notice", b"Retain the copyright notice",
                                        b"Keep the MIT notice", b"Copyright (c) 2026 Necronicle",
                                        PROJECT, SCOPE, b"See LICENSE and THIRD_PARTY_NOTICES.md.",
                                        b"Adapted from D2O. See LICENSE")):
                    break
                end += 1
                if b"*/" in lines[end-1]:
                    break
        return b"".join(lines[:start] + lines[end:])
    return data


def check(old, current):
    notices = current.get("THIRD_PARTY_NOTICES.md", b"")
    if old["LICENSE"] not in notices or b"Copyright (c) 2026 D2O contributors" not in notices:
        yield "THIRD_PARTY_NOTICES.md: missing prior MIT notices"
    for path in ("LICENSE", "licenses/D2K-PL-1.0.en.txt"):
        if BASE.encode() not in current.get(path, b""):
            yield path + ": missing transition revision"
    for path, data in current.items():
        if path in DOCS:
            continue
        before = old.get(path)
        head = b"\n".join(data.splitlines()[:9])
        tags = re.findall(rb"^[ /*#]*SPDX-License-Identifier: ([^\r\n]+)$", head, re.M)
        if before is None:
            expected = PL
        else:
            expected = b"MIT" if body(before) == body(data) else b"MIT AND " + PL
            if SCOPE not in head:
                yield path + ": missing MIT transition notice"
        if tags != [expected] or PROJECT not in head:
            yield path + ": expected D2K attribution and " + expected.decode()
        if before and b"D2O contributors" in before[:160]:
            if b"Adapted from D2O" not in head or path.encode() not in notices:
                yield path + ": missing upstream attribution"
        elif b"SPDX-FileCopyrightText:" not in head:
            yield path + ": missing copyright holder"


if __name__ == "__main__":
    index = subprocess.check_output(["git", "write-tree"]).decode().strip()
    current = snapshot(index)
    errors = list(check(snapshot(BASE), current))
    if errors:
        sys.exit("\n".join(errors))
    print(f"D2K license headers and notices OK ({len(current) - len(DOCS)} files)")
