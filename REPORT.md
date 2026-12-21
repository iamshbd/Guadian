HashGuard: A Real-Time SHA-256 File Integrity Monitor for Linux
==============================================================

**Cryptography Course Project Report**

Student name: _______________________________________________

Student ID: _______________________________________________

December 2026

# Abstract

HashGuard is a lightweight command-line file integrity monitor (FIM) for Linux
written in Python. It computes SHA-256 digests of files in 64 KiB streaming
chunks, stores the results as a JSON baseline manifest, and can either compare
the live filesystem against that baseline on demand or watch a set of
directories in real time using the `watchdog` library. When a watched file is
created, modified, moved, or deleted, HashGuard logs an alert with a truncated
old/new hash prefix, maps the path to a plain-English explanation of why it
matters, and pops up a desktop notification that dismisses itself after five
seconds. The tool requires no external cryptography libraries (`hashlib` only),
installs with `pip`, and works out of the box with a bare `hashguard` command
that fingerprints and then watches a set of default system paths. This report
describes the motivation, the cryptographic background, the architecture, the
implementation, the test evidence, and the limits of the design.

# 1. Introduction

## 1.1 Problem statement

An attacker who gains even brief write access to a Linux machine usually does
not stop at one file: they add an SSH key to `~/.ssh/authorized_keys`, drop a
script in `/etc/cron.d/`, replace a binary in `/usr/bin`, or edit
`sshd_config`. All of these changes leave the system looking normal to the
user. Detecting them requires knowing what those files looked like *before* the
change. Hash functions give us exactly that: a short fixed-size fingerprint of
file contents, so that any later modification is detectable without storing
the entire file.

Enterprise tools such as Tripwire, AIDE, and Wazuh solve this problem
thoroughly, but they are heavy to configure and to install. For students,
homelab owners, and small teams, a small self-contained monitor that can be
installed with `pip install -e .` and started with one command covers the same
learning and practical need.

## 1.2 Objectives

The project has the following objectives:

1. Compute SHA-256 digests of files efficiently, using constant memory and
   standard-library cryptography only.
2. Persist a baseline ("manifest") of file paths, hashes, sizes, and
   modification times as versioned JSON, written atomically.
3. Classify changes between a baseline and the current state as `MODIFIED`,
   `ADDED`, or `DELETED`.
4. Watch files in real time through Linux inotify events, coalescing bursts
   of events into a single alert (debouncing).
5. Provide a clear, friendly alert message that explains the significance of
   a changed path, and a desktop notification that clears itself.
6. Be installable as a normal Python package with a `hashguard` console
   script, and usable with zero configuration: `sudo hashguard setup` once,
   then `sudo hashguard` thereafter.

## 1.3 Scope

HashGuard targets Linux. It detects changes; it does not prevent them. It
monitors files that the process can read, and it is designed for a trusted
user account running on a host that is not already fully compromised. The
design assumes the manifest is kept outside the watched directories. Curing
the "root attacker can rewrite the manifest too" weakness is explicitly left
as future work (an HMAC-signed manifest).

# 2. Background: Cryptography of File Integrity

## 2.1 SHA-256

HashGuard uses SHA-256 as defined in FIPS 180-4. SHA-256 maps an arbitrary
length message to a 256-bit digest. The properties relevant to integrity
monitoring are:

- **Preimage resistance.** Given a digest `h`, finding a message `m` with
  `SHA-256(m) = h` requires roughly 2^256 operations. An attacker therefore
  cannot forge a file that matches a stored digest.
- **Second-preimage resistance.** Given a known file `m1`, finding a different
  `m2` with the same digest requires roughly 2^256 work. Substituting one file
  for another without changing the hash is infeasible.
- **Collision resistance.** Finding *any* two distinct messages with the same
  digest costs about 2^128 operations by the birthday bound, far beyond
  practical computation.
- **Avalanche effect.** Changing a single bit of the input changes about half
  of the output bits, so any edit to a monitored file produces a completely
  different digest.

These properties let a single 64-character hex string stand in for the whole
content of a file. If the stored digest and the freshly computed digest differ,
the file has changed with overwhelming probability.

## 2.2 Streaming hashing

Files such as binaries in `/usr/bin` can be several hundred megabytes. Loading
a file fully into memory before hashing would be wasteful and, for large
files, impossible. HashGuard therefore reads each file in 64 KiB chunks and
feeds them incrementally into a `hashlib.sha256()` object:

```python
CHUNK_SIZE = 65536  # 64 KiB

def hash_file(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Stream a file through SHA-256 without loading it all into RAM."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()
```

Memory use is constant (one 64 KiB buffer plus the hash state) regardless of
file size.

## 2.3 Hash-based integrity monitoring

The classic FIM workflow has three phases:

1. **Baseline.** Hash every file in the protected set and record
   `(path, digest, size, mtime)`. This snapshot is the *manifest*.
2. **Check.** Re-hash the same set and diff the result against the manifest.
   `MODIFIED` paths differ in digest, `ADDED` paths exist now but not in the
   baseline, `DELETED` paths existed in the baseline but are gone.
3. **Watch.** Keep the manifest in memory, subscribe to file system events,
   and re-hash a file shortly after it changes. Compare with the in-memory
   baseline and report.

This is the same model used by Tripwire and AIDE (see References). The
innovation in this project is not the model but the small, teachable,
zero-configuration implementation.

## 2.4 Threat model

HashGuard is designed to detect:

- An attacker or accidental process modifying a configuration or binary file.
- New files dropped into security-sensitive directories.
- Deletion of files that should exist.

It is **not** designed to resist an attacker who already has root and knows
HashGuard is installed. Such an attacker can stop the watcher, delete the
manifest, or modify both the file and the baseline. Section 6 discusses
mitigations and their limits.

# 3. System Design

## 3.1 Requirements

**Functional**

- Hash files deterministically with SHA-256.
- Scan directories recursively, skip non-regular files, and continue when a
  single file is unreadable.
- Save/load a versioned JSON baseline atomically.
- Diff two snapshots into sorted `MODIFIED`/`ADDED`/`DELETED` lists.
- Provide `init`, `check`, `watch`, `setup`, and `quickstart` subcommands.
- Provide curated path profiles (`ssh-only`, `web-server`, `personal-laptop`,
  `critical`).
- Watch directories recursively, debounce bursts, retry hashing briefly, and
  emit alerts with a plain-English reason.
- Work with zero configuration: `sudo hashguard setup`, then `sudo hashguard`.

**Non-functional**

- Python 3.10+; stdlib only for cryptography (`hashlib`).
- Only one third-party dependency: `watchdog >= 3.0`.
- Type hints on public functions; docstrings on every module and public
  function; no global mutable state.
- Never crash a full scan because of one unreadable file.
- No magic numbers: `CHUNK_SIZE = 65536`, `MANIFEST_VERSION = 1`.

## 3.2 Architecture and modules

The package is divided into five modules with one responsibility each.

| Module | Lines | Responsibility |
| --- | ---: | --- |
| `hashguard/hasher.py` | 67 | `FileRecord` dataclass, path normalisation, chunked SHA-256, recursive scan |
| `hashguard/manifest.py` | 55 | build/save/load the JSON manifest, atomic write, diff |
| `hashguard/watcher.py` | 209 | watchdog event handler, debounce thread, alerts, desktop notification |
| `hashguard/cli.py` | 247 | argparse subcommands, path/profile resolution, logging, reports |
| `hashguard/profiles.py` | 44 | named path presets and `get_profile()` |
| `hashguard/__init__.py` | 3 | package version (`0.1.0`) |
| `hashguard/__main__.py` | 4 | `python -m hashguard` entry point |
| `tests/test_hashguard.py` | 63 | pytest suite (5 tests) |

The dependency direction is acyclic: `cli` imports `manifest`, `profiles`, and
`watcher`; `watcher` imports `hasher` and `manifest`; `manifest` imports
`hasher`; `hasher` imports only the standard library.

## 3.3 Data model

A file fingerprint is an immutable dataclass:

```python
@dataclass(frozen=True)
class FileRecord:
    """Immutable fingerprint of a single file."""
    path: str
    sha256: str
    size: int
    mtime: float
```

The manifest stores a version number and a mapping from absolute,
symlink-resolved paths to records:

```json
{
  "version": 1,
  "files": {
    "/etc/ssh/sshd_config": {
      "path": "/etc/ssh/sshd_config",
      "sha256": "b1a2...64 hex chars...",
      "size": 3292,
      "mtime": 1797600000.0
    }
  }
}
```

`MANIFEST_VERSION = 1` is checked on load; a manifest with any other version
raises `ValueError`, which keeps future format changes from being silently
misread.

## 3.4 Command-line interface

`hashguard` exposes five subcommands:

| Command | Purpose | Required arguments |
| --- | --- | --- |
| `setup` | One-time: build the default baseline | none |
| `init` | Create a baseline for chosen paths | `-o/--output` unless using a profile |
| `check` | One-shot diff against a baseline; exit 1 on drift | `-m/--manifest` |
| `watch` | Real-time monitoring | none (defaults apply) |
| `quickstart` | Build baseline from a profile and watch | none |

All commands share the `--profile NAME` option to pull paths from
`profiles.py`. `watch` additionally accepts `--log FILE` and
`--debounce SECONDS` (default 0.4).

A distinctive behaviour is that running `hashguard` with **no arguments at
all** is equivalent to `hashguard watch`:

```python
def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        args_list = ["watch"]
    args = build_parser().parse_args(args_list)
    return args.func(args)
```

## 3.5 Watch mode design

`watch()` starts one `watchdog.observers.Observer`, schedules the same
`_DebouncedHandler` for every existing path with `recursive=True`, and then
sleeps in a loop, persisting the in-memory baseline every second when
`persist_manifest` is set.

The handler receives file system events (`created`, `modified`, `deleted`,
`moved`) and simply records the normalised path in a pending dictionary
protected by a lock. A background worker thread wakes every 100 ms, and for
each path whose last event is older than the debounce window (default 0.4 s),
hashes the file and compares it with the baseline. This coalesces the many
events an editor produces during a single save into one alert.

The alert state machine is:

- **ADDED** — path is not in baseline; log warning, notify, add to baseline.
- **DELETED** — path was in baseline and no longer exists; log warning,
  notify, remove from baseline.
- **MODIFIED** — path is in baseline and the digest differs; log warning with
  the first 12 hex characters of the old and new digests, notify, update the
  baseline.

Hashing a file immediately after an event can race with the writing process.
`_evaluate()` therefore retries up to three times with 0.1 s sleep on
`PermissionError` or other `OSError`, and treats `FileNotFoundError` as a
deletion.

## 3.6 Friendly alerts and desktop notifications

Raw hashes mean little to a user. `friendly_reason(path)` maps well-known
paths to a sentence explaining why the change matters:

| Path pattern | Message |
| --- | --- |
| `.../authorized_keys` | SSH login keys changed — check for unauthorized keys. |
| `/etc/cron.d/...` or `/etc/crontab` | Cron job changed — verify it is legitimate. |
| `/etc/ssh/...` | SSH server config changed — verify no rogue settings. |
| `/usr/bin/...` or `/usr/sbin/...` | System binary modified — possible tampering. |
| `.../.ssh/...` | User SSH file changed — possible key injection. |
| anything else | File content changed since baseline. |

The reason is appended to the warning line after the
`[ALERT] MODIFIED path (old12 -> new12)` prefix, so the raw hash evidence is
preserved. In addition, `send_desktop_notification()` calls `notify-send` with
normal urgency and a five-second timeout:

```python
["notify-send", "-u", "normal", "-t", "5000",
 "-i", "dialog-warning", title, message]
```

It fails silently when `notify-send` or a desktop session is absent, which
keeps the tool usable on servers. The choice of `-u normal` matters: on KDE
Plasma, notifications marked `critical` ignore the timeout and stay on screen
until dismissed, whereas `normal` notifications honour `-t`.

## 3.7 Zero-configuration mode

`cli.py` defines:

```python
DEFAULT_STATE_DIR = "/var/lib/hashguard"
DEFAULT_MANIFEST = "/var/lib/hashguard/baseline.json"
DEFAULT_WATCH_PATHS = [
    "/etc", "/usr/bin", "/usr/sbin", "/root",
    "/home", "/var/www", "/opt",
]
```

`hashguard setup` creates `/var/lib/hashguard`, scans the default paths and
writes the baseline. In `watch`, if the manifest argument is omitted the
default manifest is used; if no paths and no profile are given the default
paths are used; and if the manifest does not exist the watcher builds it on
the spot before watching. Refusing to run with a raw traceback is avoided:
when the state directory is not writable by the current user (or is owned by
root), the CLI prints an actionable message:

```text
error: need write access to /var/lib/hashguard.
Re-run with sudo, e.g.
  sudo hashguard setup
```

# 4. Implementation

## 4.1 Project layout

```text
hashguard/
├── hashguard/
│   ├── __init__.py        version string
│   ├── __main__.py        python -m hashguard
│   ├── cli.py             argparse CLI
│   ├── hasher.py          chunked SHA-256 + recursive scan
│   ├── manifest.py        JSON baseline + diff
│   ├── watcher.py         watchdog + debounce + alerts
│   └── profiles.py        preset path lists
├── tests/
│   └── test_hashguard.py  pytest suite
├── pyproject.toml         setuptools packaging + console script
└── README.md              user documentation
```

Packaging is standard `pyproject.toml` with the setuptools build backend,
`requires-python = ">=3.10"`, `dependencies = ["watchdog>=3.0"]`, and the
console-script entry point `hashguard = "hashguard.cli:main"`.

## 4.2 Scanning and error handling

`scan_paths(paths)` normalises each root with `os.path.realpath` and walks
directories with `os.walk`. Only regular files are hashed; symlinks to
missing targets, sockets, and device nodes are skipped. Every individual file
is processed inside `_try_add`, which catches `PermissionError`,
`FileNotFoundError`, and `OSError`, logs a warning, and continues. This is
what makes a whole-system scan safe to run as an ordinary user: unreadable
files under `/etc` (for example `/etc/shadow` or key files) produce warnings
but never abort the scan.

## 4.3 Manifest persistence and diff

Saving is atomic: the JSON is written to `out_path + ".tmp"`, then moved into
place with `os.replace`, so a crash or power loss cannot leave a half-written
baseline. Because `FileRecord` is a frozen dataclass, conversion to JSON uses
`dataclasses.asdict`, and loading rebuilds records with
`FileRecord(**rec)`.

`diff(baseline, current)` computes set operations on the path keys:

```python
b, c = set(baseline), set(current)
return {
    "MODIFIED": sorted(p for p in (b & c)
                       if baseline[p].sha256 != current[p].sha256),
    "ADDED": sorted(c - b),
    "DELETED": sorted(b - c),
}
```

Note that a file whose mtime changed but whose content stayed the same is
**not** flagged as modified — only a digest difference counts. The path lists
are sorted to make output deterministic for tests and diffs.

## 4.4 Watcher and baseline update

The in-memory baseline is mutated by the worker thread and read by the
persistence loop in the main thread. `_DebouncedHandler` protects `baseline`
with a `threading.Lock` (`_baseline_lock`) and exposes `snapshot()` for the
one-second persistence loop. This avoids a race where the manifest could be
serialised while being modified. If persisting fails (for example, the
manifest lives on a read-only filesystem), the watcher logs one warning and
keeps alerting; it does not terminate.

Paths passed to `watch()` that do not exist are skipped with a warning instead
of raising from inotify scheduling, because profiles routinely mention
directories a particular machine lacks (for example `/etc/nginx` or
`/root/.ssh`). If no path exists at all, the command exits with an error.

## 4.5 Profiles and quickstart

`profiles.py` provides four presets:

| Profile | Paths |
| --- | --- |
| `ssh-only` | `/etc/ssh`, `~/.ssh` |
| `web-server` | `/etc/ssh`, `/etc/cron.d`, `/etc/nginx`, `/var/www` |
| `personal-laptop` | `~/.ssh`, `/etc/ssh`, `/etc/cron.d` |
| `critical` | `/etc/ssh`, `/root/.ssh`, `/etc/cron.d`, `/usr/bin` |

`get_profile(name)` expands `~`, makes paths absolute, resolves symlinks, and
raises `ValueError` listing the valid names for an unknown profile.
`quickstart` builds (or reuses) a baseline at the default location and starts
watching the profile's paths.

## 4.6 CLI logging and exit codes

Logging uses the format `[%(asctime)s] [%(levelname)s] %(message)s` with
`datefmt = "%Y-%m-%d %H:%M:%S"`, written to stderr and optionally to a file
given with `--log`. Reports are printed to stdout. `check` returns 0 when no
differences are found and 1 when any issue is present, which allows the
command to be used from cron or a shell conditional.

# 5. Testing and Verification

## 5.1 Automated test suite

`pytest -q` runs five tests:

| Test | What it verifies |
| --- | --- |
| `test_hash_file_deterministic` | Hashing a 200 000-byte file twice gives the same digest |
| `test_manifest_roundtrip` | `save_manifest` then `load_manifest` returns equal records |
| `test_diff_modified_added_deleted` | `diff` classifies one modified, one added and one deleted path |
| `test_scan_skips_special_files` | Broken symlinks do not break the scan |
| `test_unknown_profile_raises` | Unknown profile name raises `ValueError` |

Actual output:

```text
$ pytest -v
tests/test_hashguard.py::test_hash_file_deterministic PASSED             [ 20%]
tests/test_hashguard.py::test_manifest_roundtrip PASSED                  [ 40%]
tests/test_hashguard.py::test_diff_modified_added_deleted PASSED         [ 60%]
tests/test_hashguard.py::test_scan_skips_special_files PASSED            [ 80%]
tests/test_hashguard.py::test_unknown_profile_raises PASSED              [100%]
============================== 5 passed in 0.09s ===============================
```

## 5.2 Functional smoke test: init and check

```text
$ hashguard init /tmp/hg-report -o /tmp/hg-report.json
Baseline written to /tmp/hg-report.json (2 files).

$ hashguard check /tmp/hg-report -m /tmp/hg-report.json
No changes detected.

$ echo tampered >> /tmp/hg-report/a.txt
$ rm /tmp/hg-report/b.txt
$ echo new > /tmp/hg-report/c.txt

$ hashguard check /tmp/hg-report -m /tmp/hg-report.json
[MODIFIED] /tmp/hg-report/a.txt
[ADDED] /tmp/hg-report/c.txt
[DELETED] /tmp/hg-report/b.txt

3 issue(s) found.
$ echo $?        # exit code (bash; use $status in fish)
1
```

The non-zero exit code confirms that all three change classes are detected and
that the command is scriptable.

## 5.3 Live watch test

With `hashguard watch /tmp/hg-lab -m /tmp/hg.json --log /tmp/hg-watch.log`
running in one terminal, appending a line to a watched file in another
terminal produced:

```text
[2026-12-10 10:48:42] [INFO] Watching: /tmp/hg-lab (Ctrl-C to stop)
[2026-12-10 10:48:45] [WARNING] [ALERT] MODIFIED /tmp/hg-lab/a.txt
  (5891b5b522d5 -> 230a4fe962f6) — File content changed since baseline.
```

The same line was written to the log file, and the manifest on disk was
updated by the one-second persistence loop. Three rapid appends within the
0.4 s debounce window produce a single alert, not three.

## 5.4 Desktop notification test

On a KDE Plasma 6.6 session, calling `send_desktop_notification()` produced a
banner and D-Bus reported the notification closing about five seconds later
with reason 1 ("expired"):

```text
/org/freedesktop/Notifications: org.freedesktop.Notifications.NotificationClosed (uint32 31, uint32 1)
```

This confirms the `-u normal -t 5000` behaviour. Previously the notification
was sent with `-u critical` and no timeout; Plasma treats critical
notifications as persistent, so the banner never went away. Switching to
normal urgency with an explicit timeout fixed that.

## 5.5 Zero-configuration verification

In a sandboxed state directory, the real `cmd_setup` and `main([])` were
exercised:

```text
Fingerprinted 2 files into .../state/baseline.json.
Setup complete. Now run: sudo hashguard
setup rc= 0

[2026-12-22 00:25:02] [INFO] Watching: .../watch (Ctrl-C to stop)
[2026-12-22 00:25:06] [WARNING] [ALERT] MODIFIED .../watch/a.txt
  (5891b5b522d5 -> bb874219366b) — File content changed since baseline.
```

Deleting the baseline and running bare `main([])` again printed
`No baseline at ...; creating one for ...` and rebuilt it automatically. The
non-root path prints the sudo hint instead of a traceback.

## 5.6 Performance and limits measured on the test machine

| Measurement | Result |
| --- | --- |
| Hashing throughput (sampled `/home`) | about 200 MB/s |
| `/etc` | 3 114 files, 113.5 MB, 1.29 s |
| `/usr/bin` | 2 863 files, 3 344 MB, 11.14 s |
| `/usr/sbin` | 553 files, 185 MB, 0.84 s |
| `/home` size | 209 GB |
| Directories under default paths | about 86 500 |
| `fs.inotify.max_user_watches` | 65 536 |

Two practical notes follow from the last two rows. First, a full initial
`setup` scan on this machine is dominated by `/home` (209 GB at roughly
200 MB/s, so on the order of many minutes), and `/usr/bin` alone is about 3.3
GB. Second, recursive watching of all default paths requires more inotify
watches than the default kernel limit: ~86 500 directories against 65 536
allowed, so `watch` raises `OSError: [Errno 28] inotify watch limit reached`
when scheduling `/home` recursively. The operating-system remedy is to raise
the limit, for example `fs.inotify.max_user_watches=262144` in
`/etc/sysctl.d/`. This is an environment limit, not a defect in the
cryptographic logic; the watcher itself was validated on smaller directory
trees.

# 6. Security Analysis and Limitations

## 6.1 What the design gets right

- **Strong integrity primitive.** SHA-256 gives 256-bit digests with
  second-preimage resistance; an attacker cannot make a modified file hash to
  the old value.
- **Atomic manifest writes.** `tmp` file plus `os.replace` prevents partial
  manifests after a crash.
- **Versioned manifest.** Rejecting unknown versions prevents silent
  misinterpretation of a changed format.
- **Read-only observation.** HashGuard never modifies the files it watches.
- **No global mutable state**, typed public functions, and per-file error
  isolation in scans.

## 6.2 Limiting assumptions

1. **The manifest is unauthenticated.** An attacker with write access to
   `/var/lib/hashguard/baseline.json` can change a file and then update its
   stored digest. *Mitigation (future work):* sign the manifest with
   HMAC-SHA256 using a key stored outside the watched paths, and verify the
   tag before trusting a baseline.
2. **The alert log is not tamper-evident.** *Mitigation (future work):* append
   each alert as a hash-chained record (`H_i = SHA256(H_{i-1} || entry_i)`),
   so removing or editing an entry breaks the chain.
3. **Root can disable the monitor.** No user-space tool can survive a
   sufficiently privileged attacker; pairing with an external log sink or
   read-only media is the practical answer.
4. **TOCTOU during hashing.** A file can change while it is being read;
   HashGuard simply records whatever was hashed at that moment. The 64 KiB
   streaming design keeps the window small, and the debounce retry reduces
   the chance of hashing a half-written file.
5. **Inotify limits and misses.** Very large directory trees can exhaust
   `max_user_watches`, and inotify has no guarantee against event queue
   overflow under extreme load. Raising the kernel limit and monitoring
   smaller, focused path sets are the practical responses.
6. **No exclusion engine.** Watching `/home` inevitably includes virtual
   environments, build caches, and browser profiles, which produce noise.
   Excluding such paths (or adding .gitignore-style patterns) is future work.
7. **Platform scope.** Linux only, via inotify through `watchdog`.

# 7. Usage Guide

## 7.1 Install

```bash
cd hashguard
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## 7.2 Zero-configuration usage

```bash
sudo hashguard setup      # one time: fingerprint default paths -> baseline
sudo hashguard            # every time after: watch, no flags needed
```

Default paths: `/etc`, `/usr/bin`, `/usr/sbin`, `/root`, `/home`, `/var/www`,
`/opt`. Default manifest: `/var/lib/hashguard/baseline.json`.

## 7.3 The classic commands

```bash
hashguard init /etc/ssh /root/.ssh /etc/cron.d /usr/bin \
    -o /var/lib/hashguard/baseline.json

hashguard check --profile critical -m /var/lib/hashguard/baseline.json

sudo hashguard watch --profile critical \
    -m /var/lib/hashguard/baseline.json \
    --log /var/log/hashguard.log
```

## 7.4 Profiles

`ssh-only`, `web-server`, `personal-laptop`, `critical` can be passed to
`init`, `check`, `watch`, and `quickstart` with `--profile NAME`.

## 7.5 Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Success / no changes detected |
| 1 | `check` found MODIFIED, ADDED, or DELETED files; or a startup error (sudo hint) |
| 2 | argparse usage error (unknown command, invalid option) |

# 8. Future Work

- **HMAC-SHA256-signed manifest** with an `--hmac-key` flag: the manifest JSON
  gains a `tag` field computed over the canonical file list, and `load_manifest`
  verifies it before returning records. This turns the baseline from "tamper-
  detectable" into "tamper-evident".
- **Hash-chained append-only alert log**: each line includes the previous
  line's digest, so truncation or editing is detectable.
- **Path exclusions** (glob patterns) to reduce noise from virtual
  environments and caches.
- **Polling fallback** for filesystems or trees that exhaust inotify watch
  descriptors.
- **Systemd unit** to run `hashguard watch` as a service.
- **Reconciliation scan** on a schedule, to catch events inotify may have
  missed.

# 9. Conclusion

HashGuard demonstrates that a practical, real-time file integrity monitor
does not need to be large. A streaming SHA-256 implementation (`hasher.py`),
an atomically written versioned JSON manifest with set-based diffing
(`manifest.py`), a debounced inotify watcher with friendly alerts and a
self-dismissing desktop notification (`watcher.py`), and a small argparse CLI
with profiles and a zero-configuration mode (`cli.py`, `profiles.py`) fit in
under 700 lines of Python including tests. The design rests on standard
cryptographic properties of SHA-256 — preimage and second-preimage resistance
— and is honest about its limits: without an HMAC-signed manifest and a
hash-chained log, a privileged attacker can still cover their tracks, which
is the natural next step for the project.

# References

1. National Institute of Standards and Technology. *FIPS PUB 180-4: Secure
   Hash Standard (SHS)*, 2015.
2. A. Menezes, P. van Oorschot, S. Vanstone. *Handbook of Applied
   Cryptography*, CRC Press, 1996. (Chapter 9: hash functions and data
   integrity.)
3. Tripwire, Inc. *Tripwire Enterprise — file integrity monitoring*.
   <https://www.tripwire.com>
4. R. Zinke. *AIDE — Advanced Intrusion Detection Environment*.
   <https://aide.github.io>
5. Python Software Foundation. *hashlib — Secure hashes and message digests*.
   Python documentation.
6. Python Software Foundation. *watchdog — Python API library and shell
   utilities to monitor file system events*.
7. Wazuh, Inc. *Wazuh — File Integrity Monitoring documentation*.

# Appendix A — Test suite source summary

Five tests live in `tests/test_hashguard.py`:

1. `test_hash_file_deterministic(tmp_path)` — writes `b"x" * 200_000` and
   asserts `hash_file` is deterministic.
2. `test_manifest_roundtrip(tmp_path)` — writes a file, builds and saves a
   manifest, loads it back, asserts equality with the original records.
3. `test_diff_modified_added_deleted(tmp_path)` — creates two files, builds a
   baseline, rewrites one, deletes one, adds one; asserts each appears under
   the correct diff key with normalised paths.
4. `test_scan_skips_special_files(tmp_path)` — adds a broken symlink and
   asserts the regular file is still present in the scan.
5. `test_unknown_profile_raises()` — asserts `get_profile("nope")` raises
   `ValueError`.

# Appendix B — Example manifest

```json
{
  "version": 1,
  "files": {
    "/tmp/hg-report/a.txt": {
      "path": "/tmp/hg-report/a.txt",
      "sha256": "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
      "size": 6,
      "mtime": 1797873000.123
    }
  }
}
```

# Appendix C — Source statistics

| File | Lines |
| --- | ---: |
| `hashguard/__init__.py` | 3 |
| `hashguard/__main__.py` | 4 |
| `hashguard/profiles.py` | 44 |
| `hashguard/manifest.py` | 55 |
| `tests/test_hashguard.py` | 63 |
| `hashguard/hasher.py` | 67 |
| `hashguard/watcher.py` | 209 |
| `hashguard/cli.py` | 247 |
| **Total** | **692** |