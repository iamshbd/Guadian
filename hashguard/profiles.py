"""Curated default path sets so users don't have to know what to monitor."""

from __future__ import annotations

import os

PROFILES: dict[str, list[str]] = {
    "ssh-only": [
        "/etc/ssh",
        "~/.ssh",
    ],
    "web-server": [
        "/etc/ssh",
        "/etc/cron.d",
        "/etc/nginx",
        "/var/www",
    ],
    "personal-laptop": [
        "~/.ssh",
        "/etc/ssh",
        "/etc/cron.d",
    ],
    "critical": [
        "/etc/ssh",
        "/root/.ssh",
        "/etc/cron.d",
        "/usr/bin",
    ],
}

DEFAULT_PROFILE = "personal-laptop"


def get_profile(name: str) -> list[str]:
    """Return the expanded, absolute path list for a named profile."""
    if name not in PROFILES:
        raise ValueError(
            f"Unknown profile '{name}'. "
            f"Choose from: {', '.join(sorted(PROFILES))}"
        )
    return [
        os.path.realpath(os.path.abspath(os.path.expanduser(p)))
        for p in PROFILES[name]
    ]
