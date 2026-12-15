#!/usr/bin/env python3
"""Check that each source-linked example page shows its standalone Zig file."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILD_FILE = ROOT / "build.zig"
EXAMPLES_DIR = ROOT / "docs" / "examples"
TARGET_RE = re.compile(r'\.name\s*=\s*"([^"]+)"\s*,\s*\.path\s*=\s*"([^"]+)"')
ZIG_BLOCK_RE = re.compile(r"```zig[ \t]*\r?\n(.*?)\r?\n```", re.DOTALL)


def main() -> int:
    targets = TARGET_RE.findall(BUILD_FILE.read_text(encoding="utf-8"))
    failures: list[str] = []
    seen: set[str] = set()

    for name, source_name in targets:
        if name in seen:
            failures.append(f"duplicate example target: {name}")
            continue
        seen.add(name)

        source_path = ROOT / source_name
        page_path = EXAMPLES_DIR / f"{name}.md"
        if not source_path.is_file():
            failures.append(f"{name}: missing source file {source_name}")
            continue
        if not page_path.is_file():
            failures.append(f"{name}: missing documentation page docs/examples/{name}.md")
            continue

        page = page_path.read_text(encoding="utf-8")
        block = ZIG_BLOCK_RE.search(page)
        if block is None:
            failures.append(f"{name}: no fenced Zig source block")
            continue

        source = source_path.read_text(encoding="utf-8").rstrip("\r\n")
        if block.group(1) != source:
            failures.append(f"{name}: documented Zig block differs from {source_name}")

    if failures:
        print("Example documentation check failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1

    print(f"Validated source blocks for {len(targets)} standalone examples.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
