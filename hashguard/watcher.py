"""watchdog observer with debounce for editor save bursts."""

from __future__ import annotations

import errno
import logging
import os
import subprocess
import threading
import time
from collections import deque
from typing import Iterable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .hasher import SKIP_DIRS, SKIP_NAMES, FileRecord, hash_file, normalize
from .manifest import save_manifest

try:
    from watchdog.observers.inotify import (
        InotifyEmitter,
        InotifyObserver,
        InotifyWatchGroup,
    )
except ImportError:  
    InotifyEmitter = None
    InotifyObserver = None
    InotifyWatchGroup = None

log = logging.getLogger(__name__)


SMALL_BASELINE_LIMIT = 5000
PERSIST_SMALL_INTERVAL = 1.0
PERSIST_LARGE_INTERVAL = 300.0


def friendly_reason(path: str) -> str:
    """Plain-English explanation for why a path matters."""
    name = os.path.basename(path)
    if name == "authorized_keys":
        return "SSH login keys changed — check for unauthorized keys."
    if "/etc/cron.d/" in path or "/etc/crontab" == path:
        return "Cron job changed — verify it is legitimate."
    if path.startswith("/etc/ssh/"):
        return "SSH server config changed — verify no rogue settings."
    if path.startswith("/usr/bin/") or path.startswith("/usr/sbin/"):
        return "System binary modified — possible tampering."
    if "/.ssh/" in path:
        return "User SSH file changed — possible key injection."
    return "File content changed since baseline."


def send_desktop_notification(title: str, message: str) -> None:
    """Pop up a desktop banner alert that auto-dismisses after 5 seconds."""
    command = [
        "notify-send", "-u", "normal", "-t", "5000",
        "-i", "dialog-warning", title, message,
    ]
    options: dict = {
        "check": True,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    env = os.environ.copy()
    if os.geteuid() == 0 and env.get("SUDO_UID"):
        
        try:
            uid = int(env["SUDO_UID"])
            gid = int(env.get("SUDO_GID", ""))
        except ValueError:
            uid = gid = None
        runtime = f"/run/user/{uid}" if uid is not None else ""
        if runtime and os.path.exists(os.path.join(runtime, "bus")):
            env["XDG_RUNTIME_DIR"] = runtime
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime}/bus"
            options["user"] = uid
            options["group"] = gid
    try:
        subprocess.run(command, env=env, **options)
    except (FileNotFoundError, subprocess.CalledProcessError, PermissionError):
        
        return


def _is_ignored_dir(path: "str | bytes") -> bool:
    """Return True if ``path`` is a virtual/high-churn directory to skip."""
    decoded = os.fsdecode(path)
    return normalize(decoded) in SKIP_DIRS or os.path.basename(decoded) in SKIP_NAMES


if InotifyEmitter is not None:

    class _PrunedWatchGroup(InotifyWatchGroup):
        """Recursive inotify watch group that prunes SKIP_DIRS and tolerates limits.

        Watchdog's default group walks every subdirectory unpruned (including
        /proc, /sys and /snap) and aborts the whole observer when the kernel's
        inotify watch limit is reached. A whole-machine watch needs both fixed:
        descending into virtual filesystems is useless, and a tree larger than
        ``max_user_watches`` should still be watched as far as the budget allows.
        The walk is breadth-first so the watch budget buys coverage of every
        shallow directory (``/etc``, ``/usr/bin``, ``~/.ssh``, …) before deep
        dependency trees.
        """

        def _add_all_callbacks(self, path: bytes) -> None:
            try:
                self._add_callback(path)
            except OSError as exc:
                if exc.errno in (errno.ENOSPC, errno.EMFILE) and path != self.path:
                    
                    log.warning(
                        "inotify watch limit reached; cannot watch new directory %s",
                        os.fsdecode(path),
                    )
                    return
                raise
            if not (os.path.isdir(path) and self.is_recursive):
                return
            limit_hit = False
            pending: deque[bytes] = deque([path])
            while pending and not limit_hit:
                current = pending.popleft()
                try:
                    with os.scandir(current) as entries:
                        children = []
                        for entry in entries:
                            if not entry.is_dir(follow_symlinks=self.follow_symlink):
                                continue
                            if _is_ignored_dir(entry.path):
                                continue
                            if not os.access(entry.path, os.R_OK | os.X_OK):
                                continue
                            children.append(entry.path)
                except OSError:
                    continue
                for full_path in sorted(children):
                    try:
                        self._add_callback(full_path)
                    except OSError as exc:
                        if exc.errno in (errno.ENOSPC, errno.EMFILE) and full_path != path:
                            limit_hit = True
                            break
                        raise
                    pending.append(full_path)
                if limit_hit:
                    log.warning(
                        "inotify watch limit reached (%d directories watched); "
                        "watching only the shallowest part of %s. Raise "
                        "fs.inotify.max_user_watches (e.g. to 262144) for full "
                        "coverage.",
                        len(self._nodes_by_wd),
                        os.fsdecode(path),
                    )


    class _PrunedEmitter(InotifyEmitter):
        """Inotify emitter that installs :class:`_PrunedWatchGroup`."""

        def on_thread_start(self) -> None:
            path = os.fsencode(self.watch.path)
            event_mask = self.get_event_mask_from_filter()
            self._inotify = _PrunedWatchGroup(
                self._inotify_fd,
                path,
                is_recursive=self.watch.is_recursive,
                event_mask=event_mask,
                follow_symlink=self.watch.follow_symlink,
            )


    class _PrunedObserver(InotifyObserver):
        """Inotify observer using the pruning emitter."""

        def __init__(self, **kwargs) -> None:
            super().__init__(**kwargs)
            self._emitter_class = _PrunedEmitter
else:  
    _PrunedObserver = None


class _DebouncedHandler(FileSystemEventHandler):
    """Queues file events, coalesces bursts, then hashes + alerts."""

    def __init__(
        self,
        baseline: dict[str, FileRecord],
        *,
        debounce: float = 0.4,
        retries: int = 3,
    ) -> None:
        super().__init__()
        self.baseline = baseline
        self.debounce = debounce
        self.retries = retries
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._baseline_lock = threading.Lock()
        self._dirty = False
        self._worker = threading.Thread(target=self._flush_loop, daemon=True)
        self._worker.start()

    #  event capture 
    def _queue(self, path: str) -> None:
        real = normalize(path)

        noisy_prefixes = (
            "/proc/", "/sys/", "/dev/", "/run/", "/snap/",
            "/var/cache/", "/var/log/", "/tmp/", "/lost+found/",
            "/var/lib/hashguard/",
        )
        noisy_parts = (
            "/.cache/", "/.local/", "/.git/", "/node_modules/",
            "/__pycache__/", "/.venv/", "/venv/",
        )
        if real.startswith(noisy_prefixes) or any(p in real for p in noisy_parts):
            return

        with self._lock:
            self._pending[real] = time.time()

    def on_created(self, event) -> None:
        if not event.is_directory:
            self._queue(event.src_path)

    def on_modified(self, event) -> None:
        if not event.is_directory:
            self._queue(event.src_path)

    def on_deleted(self, event) -> None:
        if not event.is_directory:
            self._queue(event.src_path)

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self._queue(event.src_path)
            if event.dest_path:
                self._queue(event.dest_path)

    # ---- debounce flusher ---------------------------------------------
    def _flush_loop(self) -> None:
        while True:
            time.sleep(0.1)
            now = time.time()
            ready: list[str] = []
            with self._lock:
                for p, t in list(self._pending.items()):
                    if now - t >= self.debounce:
                        ready.append(p)
                        del self._pending[p]
            for p in ready:
                self._evaluate(p)

    def _evaluate(self, path: str) -> None:
        record: FileRecord | None = None
        for _ in range(self.retries):
            try:
                digest = hash_file(path)
                st = os.stat(path)
                record = FileRecord(path, digest, st.st_size, st.st_mtime)
                break
            except FileNotFoundError:
                record = None
                break
            except (PermissionError, OSError):
                time.sleep(0.1)
        self._alert(path, record)

    def _alert(self, path: str, record: FileRecord | None) -> None:
        reason = friendly_reason(path)
        with self._baseline_lock:
            old = self.baseline.get(path)
            if record is None:
                if old is not None:
                    log.warning("[ALERT] DELETED  %s — %s", path, reason)
                    send_desktop_notification(
                        "🚨 HashGuard: File Deleted", f"{path}\n{reason}"
                    )
                    del self.baseline[path]
                    self._dirty = True
                return
            if old is None:
                log.warning("[ALERT] ADDED    %s — %s", path, reason)
                send_desktop_notification(
                    "🚨 HashGuard: File Added", f"{path}\n{reason}"
                )
                self.baseline[path] = record
                self._dirty = True
            elif old.sha256 != record.sha256:
                log.warning(
                    "[ALERT] MODIFIED %s  (%s -> %s) — %s",
                    path,
                    old.sha256[:12],
                    record.sha256[:12],
                    reason,
                )
                send_desktop_notification(
                    "🚨 HashGuard: File Modified", f"{path}\n{reason}"
                )
                self.baseline[path] = record
                self._dirty = True

    def snapshot(self) -> dict[str, FileRecord]:
        """Return a consistent copy of the baseline for persistence."""
        with self._baseline_lock:
            return dict(self.baseline)

    def take_dirty(self) -> bool:
        """Return True (once) if the baseline changed since the last call."""
        with self._baseline_lock:
            dirty, self._dirty = self._dirty, False
            return dirty


def watch(
    paths: Iterable[str],
    baseline: dict[str, FileRecord],
    *,
    debounce: float = 0.4,
    persist_manifest: str | None = None,
) -> None:
    """Run the real-time watcher until Ctrl-C.

    Paths that do not exist are skipped with a warning rather than aborting
    the run, because profiles routinely list directories a given machine
    lacks (``/etc/nginx``, ``/root/.ssh``).
    """
    handler = _DebouncedHandler(baseline, debounce=debounce)
  
    observer = _PrunedObserver() if _PrunedObserver is not None else Observer()
    scheduled: list[str] = []
    for p in paths:
        target = normalize(p)
        if not os.path.exists(target):
            log.warning("Path does not exist, not watching: %s", target)
            continue
        observer.schedule(handler, target, recursive=True)
        scheduled.append(target)
    if not scheduled:
        raise SystemExit("error: none of the given paths exist — nothing to watch")
    observer.start()
    log.info("Watching: %s (Ctrl-C to stop)", ", ".join(scheduled))
    persist_warned = False
    persist_pending = False
    last_persist = 0.0
    large_baseline = len(baseline) > SMALL_BASELINE_LIMIT
    persist_interval = (
        PERSIST_LARGE_INTERVAL if large_baseline else PERSIST_SMALL_INTERVAL
    )
    try:
        while True:
            time.sleep(1)
            if not persist_manifest:
                continue
            if large_baseline:
                persist_pending = handler.take_dirty() or persist_pending
                should_save = (
                    persist_pending
                    and time.monotonic() - last_persist >= persist_interval
                )
            else:
                should_save = True
            if not should_save:
                continue
            try:
                save_manifest(handler.snapshot(), persist_manifest)
                persist_pending = False
                last_persist = time.monotonic()
            except OSError as exc:
                if not persist_warned:
                    log.warning(
                        "Cannot update manifest %s: %s (alerts continue)",
                        persist_manifest,
                        exc,
                    )
                    persist_warned = True
    except KeyboardInterrupt:
        log.info("Stopping watcher…")
    finally:
        if persist_manifest and handler.take_dirty():
            try:
                save_manifest(handler.snapshot(), persist_manifest)
            except OSError:
                pass
        observer.stop()
        observer.join()
