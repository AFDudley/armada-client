#!/usr/bin/env python3
"""Thin pre-commit wrapper delegating strictly to ``exophial gate check-amendment``."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    """Delegate strictly to ``exophial gate check-amendment --repo <root>``."""
    repo_root = Path(__file__).resolve().parents[2]
    extra_args = sys.argv[1:] if argv is None else argv
    cmd = (
        ["exophial", "gate", "check-amendment", *extra_args]
        if "--repo" in extra_args
        else ["exophial", "gate", "check-amendment", "--repo", str(repo_root), *extra_args]
    )
    proc = subprocess.run(cmd, check=False)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
