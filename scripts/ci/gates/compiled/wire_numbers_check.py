#!/usr/bin/env python3
"""The numbers of wire-dictionary.json may only be appended.

A variant or member has the number in its ``id`` (or ``numeric_id``), else its
declaration position. A retired number is listed in the type's ``reserved``.
Compared with the dictionary at ``--base``: a number that is gone, or that now
names something else, fails.

While the protocol major (``CURRENT_QUERY_LANG_VERSION`` in db_message.rs) is
unchanged, every type reachable from ``TypedReplyDto`` that already existed at
the base may only gain OPTIONAL numbered members (serde ``default``) — in its
own fields and in every variant's fields. A new major, or an unknown base,
may change anything.

Exit codes: 0 pass, 1 findings, 2 usage or unreadable input.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

DICTIONARY = "docs/guide-docs/client-server-protocol-spec/wire-dictionary.json"
RUST_MAJOR_FILE = "crates/query/shamir-query-types/src/wire/db_message.rs"
MAJOR_RE = re.compile(r"CURRENT_QUERY_LANG_VERSION\s*:\s*u32\s*=\s*(\d+)")


def scopes(dictionary):
    """(scope name, entries, reserved) of every numbered list."""
    for name, entry in dictionary["types"].items():
        for key in ("variants", "fields"):
            if key in entry:
                yield name, entry[key], entry.get("reserved", [])
        for variant in entry.get("variants", []):
            if "fields" in variant:
                yield (
                    "%s::%s" % (name, variant["name"]),
                    variant["fields"],
                    variant.get("reserved", []),
                )


def numbers(entries):
    out = {}
    for position, item in enumerate(entries):
        out.setdefault(item.get("id", item.get("numeric_id", position)), []).append(
            item["name"]
        )
    return out


def self_findings(dictionary):
    findings = []
    for scope, entries, reserved in scopes(dictionary):
        explicit = sum(1 for e in entries if "id" in e or "numeric_id" in e)
        if explicit not in (0, len(entries)):
            findings.append("%s: number every entry or none" % scope)
        for number, names in sorted(numbers(entries).items()):
            if len(names) > 1:
                findings.append(
                    "%s: number %d is used by %s" % (scope, number, ", ".join(names))
                )
            if number in reserved:
                findings.append(
                    "%s: retired number %d is used by %s" % (scope, number, names[0])
                )
    return findings


def query_major(text: str) -> Optional[int]:
    """The protocol major in ``db_message.rs`` text, else None."""
    found = MAJOR_RE.search(text)
    return int(found.group(1)) if found else None


def reply_type_closure(types: dict) -> set:
    """Types reachable from ``TypedReplyDto`` through fields and variant
    fields (only names that are dictionary keys; cycles are guarded)."""
    out = set()
    pending = ["TypedReplyDto"]
    while pending:
        name = pending.pop()
        if name in out:
            continue
        entry = types.get(name)
        if entry is None:
            continue
        out.add(name)
        fields = list(entry.get("fields", []))
        for variant in entry.get("variants", []):
            fields.extend(variant.get("fields", []))
        for field in fields:
            ref = field.get("type")
            if ref and ref not in out:
                pending.append(ref)
    return out


def reply_optionality_findings(base, head, base_major, head_major):
    """#2618: inside one query-version major a SUCCESS reply only gains
    OPTIONAL members. The dictionary marks optionality with `default` in the
    field's serde array; every type reachable from `TypedReplyDto` that
    existed at the base revision may not gain a required numbered member
    while the major is unchanged — in the type's own fields or in any
    variant's fields (variant numbers live in their own scope). A brand-new
    reply type, a new major or an unknown base major stays allowed."""
    findings = []
    if base_major is None or head_major is None or base_major != head_major:
        return findings
    base_types = base.get("types", {})
    head_types = head.get("types", {})
    for scope in sorted(reply_type_closure(head_types)):
        entry = head_types.get(scope)
        old = base_types.get(scope)
        if entry is None or old is None:
            continue
        checks = []
        if "fields" in entry and "fields" in old:
            checks.append((scope, entry["fields"], old["fields"]))
        base_variants = {v.get("name"): v for v in old.get("variants", [])}
        for variant in entry.get("variants", []):
            base_variant = base_variants.get(variant.get("name"))
            if base_variant is None:
                continue
            if "fields" in variant and "fields" in base_variant:
                checks.append(
                    (
                        "%s::%s" % (scope, variant["name"]),
                        variant["fields"],
                        base_variant["fields"],
                    )
                )
        for label, head_fields, base_fields in checks:
            base_numbers = numbers(base_fields)
            for position, field in enumerate(head_fields):
                number = field.get("id", field.get("numeric_id", position))
                if number in base_numbers:
                    continue
                serde = field.get("serde") or []
                if not any(attr.get("name") == "default" for attr in serde):
                    findings.append(
                        "%s: new reply member %d (%s) is required — a success "
                        "reply inside one query-version major only gains "
                        "optional members; give it a default or take a new "
                        "query_version" % (label, number, field.get("name"))
                    )
    return findings


def compare(base, head, base_major, head_major):
    findings = self_findings(head)
    if "numbering" not in base:
        return findings
    findings.extend(
        reply_optionality_findings(base, head, base_major, head_major)
    )
    now = {scope: (numbers(e), set(r)) for scope, e, r in scopes(head)}
    for scope, entries, reserved in scopes(base):
        live, retired = now.get(scope, ({}, set()))
        for number, names in sorted(numbers(entries).items()):
            if number in retired:
                continue
            if number not in live:
                findings.append(
                    "%s: number %d (%s) was removed" % (scope, number, names[0])
                )
            elif live[number][0] != names[0]:
                findings.append(
                    "%s: number %d was %s and now is %s"
                    % (scope, number, names[0], live[number][0])
                )
        for number in sorted(set(reserved) - retired):
            findings.append("%s: retired number %d was freed" % (scope, number))
    return findings


def git_text(root, rev, path):
    """The file at ``rev``; None where it did not exist."""
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "--name-only", rev, "--", path],
        capture_output=True,
        check=True,
    )
    if not listed.stdout.strip():
        return None
    shown = subprocess.run(
        ["git", "-C", str(root), "show", "%s:%s" % (rev, path)],
        capture_output=True,
        check=True,
    )
    return shown.stdout.decode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="base revision")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[4]
    try:
        head = json.loads((root / DICTIONARY).read_text(encoding="utf-8"))
        head_major = query_major(
            (root / RUST_MAJOR_FILE).read_text(encoding="utf-8")
        )
        old = git_text(root, args.base, DICTIONARY)
        rust = git_text(root, args.base, RUST_MAJOR_FILE)
        base_major = query_major(rust) if rust is not None else None
        findings = compare(
            json.loads(old) if old else {}, head, base_major, head_major
        )
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print("wire_numbers_check.py: %s" % exc, file=sys.stderr)
        return 2
    for finding in findings:
        print("::error file=%s::%s" % (DICTIONARY, finding))
    print("wire numbers: %d problem(s)" % len(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
