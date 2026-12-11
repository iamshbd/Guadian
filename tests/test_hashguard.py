"""Tests for HashGuard core logic."""

import os

import pytest

from hashguard.hasher import hash_file, normalize, scan_paths
from hashguard.manifest import (
    build_manifest,
    diff,
    load_manifest,
    save_manifest,
)


def test_hash_file_deterministic(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x" * 200_000)
    assert hash_file(str(f)) == hash_file(str(f))


def test_manifest_roundtrip(tmp_path):
    (tmp_path / "one").write_text("hello")
    recs = build_manifest([str(tmp_path)])
    out = tmp_path / "m.json"
    save_manifest(recs, str(out))
    assert load_manifest(str(out)) == recs


def test_diff_modified_added_deleted(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    keep = d / "keep.txt"
    keep.write_text("v1")
    gone = d / "gone.txt"
    gone.write_text("bye")

    base = build_manifest([str(d)])

    keep.write_text("v2")
    gone.unlink()
    (d / "new.txt").write_text("hi")

    cur = build_manifest([str(d)])
    r = diff(base, cur)

    assert str(normalize(str(keep))) in r["MODIFIED"]
    assert str(normalize(str(d / "new.txt"))) in r["ADDED"]
    assert str(normalize(str(gone))) in r["DELETED"]


def test_scan_skips_special_files(tmp_path):
    (tmp_path / "real.txt").write_text("ok")
    os.symlink("/does/not/exist", tmp_path / "broken")
    recs = scan_paths([str(tmp_path)])
    assert str(normalize(str(tmp_path / "real.txt"))) in recs


def test_unknown_profile_raises():
    from hashguard.profiles import get_profile

    with pytest.raises(ValueError):
        get_profile("nope")
