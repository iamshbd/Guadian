"""Baseline manifest persistence and integrity diffing."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from typing import Iterable

from .hasher import FileRecord, scan_paths

MANIFEST_VERSION = 1


def build_manifest(paths: Iterable[str]) -> dict[str, FileRecord]:
    """Scan paths and return a fresh baseline mapping."""
    return scan_paths(paths)


def save_manifest(records: dict[str, FileRecord], out_path: str) -> None:
    """Atomically write the baseline manifest as JSON."""
    payload = {
        "version": MANIFEST_VERSION,
        "files": {p: asdict(r) for p, r in records.items()},
    }
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
    os.replace(tmp, out_path)


def load_manifest(in_path: str) -> dict[str, FileRecord]:
    """Load and validate a baseline manifest."""
    with open(in_path, encoding="utf-8") as f:
        payload = json.load(f)
    if payload.get("version") != MANIFEST_VERSION:
        raise ValueError(
            f"Unsupported manifest version: {payload.get('version')}"
        )
    return {p: FileRecord(**rec) for p, rec in payload["files"].items()}


def diff(
    baseline: dict[str, FileRecord],
    current: dict[str, FileRecord],
) -> dict[str, list[str]]:
    """Classify every path as MODIFIED, ADDED, or DELETED."""
    b, c = set(baseline), set(current)
    return {
        "MODIFIED": sorted(
            p for p in (b & c) if baseline[p].sha256 != current[p].sha256
        ),
        "ADDED": sorted(c - b),
        "DELETED": sorted(b - c),
    }
