"""HashGuard CLI: init / check / watch / quickstart."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
import time

from . import manifest as mf
from .profiles import DEFAULT_PROFILE, PROFILES, get_profile
from .watcher import watch as run_watch

DEFAULT_STATE_DIR = "/var/lib/hashguard"
DEFAULT_MANIFEST = "/var/lib/hashguard/baseline.json"
# Root "/" plus the exclusions in hasher.py / watcher.py = whole-machine monitoring
DEFAULT_WATCH_PATHS = ["/"]


def _setup_logging(log_file: str | None = None) -> None:
    fmt = "[%(asctime)s] [%(levelname)s] %(message)s"
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(
        level=logging.INFO,
        format=fmt,
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
    )


def _print_report(result: dict[str, list[str]]) -> int:
    issues = sum(len(v) for v in result.values())
    for kind in ("MODIFIED", "ADDED", "DELETED"):
        for p in result[kind]:
            print(f"[{kind}] {p}")
    if issues:
        print(f"\n{issues} issue(s) found.")
    else:
        print("\nNo changes detected.")
    return 0 if issues == 0 else 1


def _resolve_paths(args, default: list[str] | None = None) -> list[str]:
    """Combine explicit PATHS with --profile into one path list.

    If neither is given, ``default`` is used when supplied; otherwise the
    command errors out.
    """
    paths: list[str] = list(args.paths or [])
    if args.profile:
        paths.extend(get_profile(args.profile))
    if not paths:
        if default is None:
            raise SystemExit("error: provide PATHS or --profile")
        paths = list(default)
    return paths


def _ensure_default_state_dir() -> None:
    """Create the default state directory and require write access to it."""
    try:
        os.makedirs(DEFAULT_STATE_DIR, exist_ok=True)
    except PermissionError:
        raise SystemExit(
            f"error: cannot create {DEFAULT_STATE_DIR} as this user.\n"
            "HashGuard keeps its baseline there, so re-run with sudo, e.g.\n"
            "  sudo hashguard setup"
        )
    if not os.access(DEFAULT_STATE_DIR, os.W_OK):
        raise SystemExit(
            f"error: need write access to {DEFAULT_STATE_DIR}.\n"
            "Re-run with sudo, e.g.\n"
            "  sudo hashguard setup"
        )


def _build_manifest_with_progress(paths: list[str]) -> dict[str, mf.FileRecord]:
    """Build a manifest, printing elapsed time so long scans do not look hung."""
    started = time.time()
    done = threading.Event()

    def _heartbeat() -> None:
        while not done.wait(15):
            print(f"  … still scanning ({time.time() - started:.0f}s elapsed)", flush=True)

    threading.Thread(target=_heartbeat, daemon=True).start()
    try:
        return mf.build_manifest(paths)
    finally:
        done.set()


def cmd_init(args) -> int:
    _setup_logging()
    records = mf.build_manifest(_resolve_paths(args))
    mf.save_manifest(records, args.output)
    print(f"Baseline written to {args.output} ({len(records)} files).")
    return 0


def cmd_setup(args) -> int:
    """One-time setup: fingerprint the whole machine into the default baseline."""
    _setup_logging()
    _ensure_default_state_dir()
    print(f"Setting up HashGuard — scanning: {', '.join(DEFAULT_WATCH_PATHS)}")
    records = _build_manifest_with_progress(DEFAULT_WATCH_PATHS)
    mf.save_manifest(records, DEFAULT_MANIFEST)
    print(f"Fingerprinted {len(records)} files into {DEFAULT_MANIFEST}.")
    print("Setup complete. Now run: sudo hashguard")
    return 0


def cmd_check(args) -> int:
    _setup_logging()
    baseline = mf.load_manifest(args.manifest)
    current = mf.build_manifest(_resolve_paths(args))
    return _print_report(mf.diff(baseline, current))


def cmd_watch(args) -> int:
    _setup_logging(args.log)
    manifest = args.manifest or DEFAULT_MANIFEST
    paths = _resolve_paths(args, DEFAULT_WATCH_PATHS)

    baseline: dict[str, mf.FileRecord] | None = None
    if not os.path.exists(manifest):
        try:
            parent = os.path.dirname(manifest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            print(f"No baseline at {manifest}; creating one for {', '.join(paths)} …")
            baseline = _build_manifest_with_progress(paths)
            mf.save_manifest(baseline, manifest)
            print(f"Baseline saved: {manifest} ({len(baseline)} files)")
        except PermissionError:
            raise SystemExit(
                f"error: cannot create baseline at {manifest} as this user.\n"
                "Re-run with sudo, e.g.  sudo hashguard"
            )

    if baseline is None:
        baseline = mf.load_manifest(manifest)
        if "/" in paths:
            # Re-hashing every file on the machine before watching would delay
            # the first real-time alert by many minutes; trust the saved
            # baseline and let `hashguard check /` do full re-scans on demand.
            print(
                f"Loaded baseline {manifest} ({len(baseline)} files). "
                "Skipping pre-watch re-scan; run "
                f"`sudo hashguard check / -m {manifest}` for a full check."
            )
        else:
            current = mf.build_manifest(paths)
            _print_report(mf.diff(baseline, current))
    run_watch(
        paths,
        baseline,
        debounce=args.debounce,
        persist_manifest=manifest,
    )
    return 0


def cmd_quickstart(args) -> int:
    """One command: build baseline from a profile, then start watching."""
    _setup_logging(args.log)
    profile = args.profile or DEFAULT_PROFILE
    paths = get_profile(profile)

    try:
        os.makedirs(DEFAULT_STATE_DIR, exist_ok=True)
    except PermissionError:
        raise SystemExit(
            f"error: cannot create {DEFAULT_STATE_DIR} as this user.\n"
            "Quickstart keeps its baseline there, so re-run with sudo, e.g.\n"
            "  sudo hashguard quickstart --profile critical"
        )
    manifest_path = os.path.join(DEFAULT_STATE_DIR, "baseline.json")

    if os.path.exists(manifest_path):
        print(f"Using existing baseline: {manifest_path}")
    else:
        print(f"Building baseline for profile '{profile}' …")
        records = mf.build_manifest(paths)
        mf.save_manifest(records, manifest_path)
        print(f"Baseline saved: {manifest_path} ({len(records)} files)")

    baseline = mf.load_manifest(manifest_path)
    current = mf.build_manifest(paths)
    _print_report(mf.diff(baseline, current))

    print("Note: HashGuard only observes — it never modifies your files.\n")
    run_watch(
        paths,
        baseline,
        debounce=args.debounce,
        persist_manifest=manifest_path,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hashguard",
        description="HashGuard: SHA-256 file integrity monitoring.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def _add_profile(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--profile",
            choices=sorted(PROFILES),
            default=None,
            help="Use a curated path set instead of listing paths manually.",
        )

    pi = sub.add_parser("init", help="Create a baseline manifest.")
    pi.add_argument("paths", nargs="*")
    pi.add_argument("-o", "--output", required=True)
    _add_profile(pi)
    pi.set_defaults(func=cmd_init)

    pc = sub.add_parser("check", help="One-shot diff against baseline.")
    pc.add_argument("paths", nargs="*")
    pc.add_argument("-m", "--manifest", required=True)
    _add_profile(pc)
    pc.set_defaults(func=cmd_check)

    pw = sub.add_parser("watch", help="Real-time monitoring.")
    pw.add_argument("paths", nargs="*")
    pw.add_argument(
        "-m", "--manifest", default=None, help="Baseline manifest (default: /var/lib/hashguard/baseline.json)."
    )
    pw.add_argument("--log", default=None)
    pw.add_argument("--debounce", type=float, default=0.4)
    _add_profile(pw)
    pw.set_defaults(func=cmd_watch)

    pq = sub.add_parser(
        "quickstart",
        help="Zero-config: pick a profile, build baseline, start watching.",
    )
    pq.add_argument("--profile", choices=sorted(PROFILES), default=None)
    pq.add_argument("--log", default=None)
    pq.add_argument("--debounce", type=float, default=0.4)
    pq.set_defaults(func=cmd_quickstart)

    ps = sub.add_parser(
        "setup",
        help="One-time setup: build the default baseline.",
    )
    ps.set_defaults(func=cmd_setup)

    return p


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        args_list = ["watch"]
    args = build_parser().parse_args(args_list)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
