# HashGuard

HashGuard is a lightweight, real-time **file integrity monitor** for Linux.
It builds a baseline of SHA-256 hashes for security-critical paths, then
watches those paths continuously and alerts you the moment a file is
modified, added, or deleted — the same technique used by Tripwire and AIDE,
without the enterprise overhead.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Zero-Configuration Usage

HashGuard can monitor the **entire machine** with no flags and no paths.

First time (one-time setup):

```bash
sudo hashguard setup
```

This fingerprints the whole filesystem starting from `/`, while automatically
excluding virtual and high-churn directories (`/proc`, `/sys`, `/dev`, `/run`,
`/snap`, `/var/cache`, `/var/log`, `/tmp`, `/lost+found`, `~/.cache`, `~/.local`,
`.git`, `node_modules`, `__pycache__`, `.venv`, `venv`) so the scan finishes
quickly and does not flood you with noise.

Every time after that:

```bash
sudo hashguard
```

Bare `hashguard` is the same as `hashguard watch` with the default paths and
the default baseline. If the baseline is missing it is created automatically
on the first run. If `/var/lib/hashguard` is not writable by the current user,
HashGuard prints a clear `sudo` hint instead of crashing.

Any file added, modified, or deleted anywhere else on the machine triggers an
immediate alert (terminal + desktop popup).

## Quickstart (zero config)

```bash
sudo hashguard quickstart --profile critical
```

This picks a sensible profile, saves a baseline to
`/var/lib/hashguard/baseline.json`, and starts watching.

## Three core commands

### `init` — build a baseline

```bash
hashguard init /etc/ssh /root/.ssh /etc/cron.d /usr/bin \
    -o /var/lib/hashguard/baseline.json
```

Or use a profile:

```bash
hashguard init --profile critical -o /var/lib/hashguard/baseline.json
```

### `check` — one-shot verification (non-zero exit on issues)

```bash
hashguard check --profile critical -m /var/lib/hashguard/baseline.json
```

Example output:

```text
[MODIFIED] /etc/ssh/sshd_config
[DELETED] /usr/bin/old-tool

2 issue(s) found.
```

### `watch` — real-time monitoring

```bash
sudo hashguard watch --profile critical \
    -m /var/lib/hashguard/baseline.json \
    --log /var/log/hashguard.log
```

Example alert:

```text
[2026-12-01 14:22:10] [WARNING] [ALERT] MODIFIED /root/.ssh/authorized_keys
  (a1b2c3d4e5f6 -> 9f8e7d6c5b4a) — SSH login keys changed — check for unauthorized keys.
```

## Profiles

| Profile | Paths |
| --- | --- |
| `ssh-only` | `/etc/ssh`, `~/.ssh` |
| `web-server` | `/etc/ssh`, `/etc/cron.d`, `/etc/nginx`, `/var/www` |
| `personal-laptop` | `~/.ssh`, `/etc/ssh`, `/etc/cron.d` |
| `critical` | `/etc/ssh`, `/root/.ssh`, `/etc/cron.d`, `/usr/bin` |

## Who is this for?

- Developers protecting SSH keys and dotfiles
- Homelab owners watching their servers
- Small businesses needing PCI/HIPAA-style file monitoring on a budget
- Students learning cryptography and intrusion detection

## Crypto design

- SHA-256 for file fingerprints (streamed in 64 KiB chunks)
- Collision resistance guarantees a changed file cannot share the
  baseline hash by accident
- Atomic manifest writes (tmp file + `os.replace`) so a crash cannot
  corrupt the baseline

## Limitations & Future Work

- Cryptographic hashes detect changes but do not prevent them. A root
  attacker can disable HashGuard; pair it with a hash-chained alert log.
- Stretch goals: HMAC-SHA256-signed manifest (tamper-evident baseline)
  and hash-chained append-only alert log (tamper-evident evidence).
- Keep the manifest and log file outside the watched paths to avoid
  self-noise alerts.

## Tests

```bash
pytest -q
```
