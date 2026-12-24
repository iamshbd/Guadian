"""Chunked SHA-256 hashing and recursive directory scanning."""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass
from typing import Iterable

log = logging.getLogger(__name__)

CHUNK_SIZE = 65536  # 64KiB


SKIP_DIRS = {
    "/proc", "/sys", "/dev", "/run",
    "/snap", "/var/cache", "/var/log",
    "/tmp", "/lost+found", "/var/run",
   
    "/var/lib/hashguard",
}

SKIP_NAMES = {
    ".cache", ".local", ".git", "node_modules",
    "__pycache__", ".venv", "venv",
}


@dataclass(frozen=True)
class FileRecord:
    """Immutable fingerprint of a single file."""

    path: str
    sha256: str
    size: int
    mtime: float


def normalize(path: str) -> str:
    """Return an absolute, symlink-resolved path string."""
    return os.path.realpath(os.path.abspath(path))


def hash_file(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Stream a file through SHA-256 without loading it all into RAM."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def scan_paths(paths: Iterable[str]) -> dict[str, FileRecord]:
    """Recursively hash every regular file under the given paths.

    Virtual and high-churn directories (see ``SKIP_DIRS`` / ``SKIP_NAMES``)
    are pruned before descending, so scanning "/" stays finite and quiet.
    """
    records: dict[str, FileRecord] = {}
    for root in paths:
        root = normalize(root)
        if os.path.isfile(root):
            _try_add(root, records)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames
                if normalize(os.path.join(dirpath, d)) not in SKIP_DIRS
                and d not in SKIP_NAMES
            ]
            for name in filenames:
                _try_add(os.path.join(dirpath, name), records)
    return records


def _try_add(path: str, records: dict[str, FileRecord]) -> None:
    real = normalize(path)
    try:
        st = os.stat(real)
        if not os.path.isfile(real):
            return
        digest = hash_file(real)
        records[real] = FileRecord(real, digest, st.st_size, st.st_mtime)
    except PermissionError:
        log.warning("Permission denied, skipping: %s", real)
    except FileNotFoundError:
        log.warning("Vanished during scan, skipping: %s", real)
    except OSError as exc:
        log.warning("OS error on %s: %s", real, exc)
