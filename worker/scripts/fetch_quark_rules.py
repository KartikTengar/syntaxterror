#!/usr/bin/env python3
"""Fetch the pinned Quark rule set while the worker image is built.

The worker has no network access at run time (ADR-007), so the rules are
fetched once, while the image is built, and pinned twice: by the commit of
the upstream repository and by the digest of the rule files themselves.

The digest is computed over the *content* of the rules, not over the
archive: an archive produced by GitHub is not byte-stable (its gzip header
carries a timestamp), so pinning the archive would break the build for a
reason that has nothing to do with the rules. The content digest is stable
and it is the thing that actually matters: the rules that are installed.

Usage::

    python fetch_quark_rules.py <commit> <content-sha256> <destination>
"""

from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath


def _rule_digest(rules: dict[str, bytes]) -> str:
    """The digest of the rule files, independent of the archive."""
    digest = hashlib.sha256()
    for name in sorted(rules):
        digest.update(name.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(hashlib.sha256(rules[name]).digest())
    return digest.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: fetch_quark_rules.py <commit> <content-sha256> <destination>", file=sys.stderr)
        return 2
    commit, expected, destination = argv[1], argv[2], argv[3]

    url = f"https://codeload.github.com/quark-engine/quark-rules/tar.gz/{commit}"
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - fixed host
        payload = response.read()

    rules: dict[str, bytes] = {}
    label_description = b""
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            parts = PurePosixPath(member.name).parts
            if len(parts) < 2:
                continue
            if parts[1] == "rules" and member.name.endswith(".json"):
                extracted = archive.extractfile(member)
                if extracted is not None:
                    rules[parts[-1]] = extracted.read()
            elif member.name.endswith("label_desc.csv"):
                extracted = archive.extractfile(member)
                if extracted is not None:
                    label_description = extracted.read()

    if not rules:
        print("the quark rules archive did not contain any rule", file=sys.stderr)
        return 1

    digest = _rule_digest(rules)
    if digest != expected:
        print(
            f"the quark rules have the digest {digest}, expected {expected}; "
            "the pinned rule set can no longer be fetched unchanged",
            file=sys.stderr,
        )
        return 1

    target = Path(destination)
    rule_directory = target / "rules"
    rule_directory.mkdir(parents=True, exist_ok=True)
    for name, content in rules.items():
        (rule_directory / name).write_bytes(content)
    if label_description:
        (target / "label_desc.csv").write_bytes(label_description)
    (target / "VERSION").write_text(
        f"quark-rules commit {commit}\ncontent sha256 {digest}\n", encoding="utf-8"
    )
    print(f"the quark rule set {commit} was installed in {target} ({len(rules)} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
