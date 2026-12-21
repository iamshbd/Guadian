"""watchdog observer with debounce for editor save bursts."""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
from typing import Iterable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .hasher import FileRecord, hash_file, normalize
from .manifest import save_manifest

log = logging.getLogger(__name__)

NOTIFICATION_TIMEOUT = 15  # seconds a desktop banner stays on screen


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
    """Pop up a Linux desktop banner alert that clears itself after 15s."""
    try:
        # -u critical keeps the banner on screen for the full timeout; -p prints
        # the notification id so we can close it explicitly afterwards.
        result = subprocess.run(
            [
                "notify-send", "-u", "critical", "-i", "dialog-warning",
                "-t", str(NOTIFICATION_TIMEOUT * 1000), "-p", title, message,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        # Fails silently if user doesn't have a desktop environment (e.g., on a server)
        return

    try:
        notification_id = int(result.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return

    # KDE ignores -t for critical notifications, so close the banner ourselves
    # once the timeout elapses.
    timer = threading.Timer(
        NOTIFICATION_TIMEOUT, _close_notification, args=(notification_id,)
    )
    timer.daemon = True
    timer.start()


def _close_notification(notification_id: int) -> None:
    """Ask the desktop notification daemon to withdraw a banner by id."""
    attempts = (
        [
            "gdbus", "call", "--session",
            "--dest", "org.freedesktop.Notifications",
            "--object-path", "/org/freedesktop/Notifications",
            "--method", "org.freedesktop.Notifications.CloseNotification",
            str(notification_id),
        ],
        [
            "dbus-send", "--session", "--type=method_call",
            "--dest=org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications.CloseNotification",
            f"uint32:{notification_id}",
        ],
    )
    for argv in attempts:
        try:
            subprocess.run(
                argv,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except (FileNotFoundError, subprocess.CalledProcessError):
            continue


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
        self._worker = threading.Thread(target=self._flush_loop, daemon=True)
        self._worker.start()

    # ---- event capture ------------------------------------------------
    def _queue(self, path: str) -> None:
        real = normalize(path)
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
                return
            if old is None:
                log.warning("[ALERT] ADDED    %s — %s", path, reason)
                send_desktop_notification(
                    "🚨 HashGuard: File Added", f"{path}\n{reason}"
                )
                self.baseline[path] = record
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

    def snapshot(self) -> dict[str, FileRecord]:
        """Return a consistent copy of the baseline for persistence."""
        with self._baseline_lock:
            return dict(self.baseline)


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
    observer = Observer()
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
    try:
        while True:
            time.sleep(1)
            if persist_manifest:
                try:
                    save_manifest(handler.snapshot(), persist_manifest)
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
        observer.stop()
        observer.join()