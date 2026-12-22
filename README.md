# SSH Manager for Sophos Firewall (Linux and macOS shell, Python)

Python replica of the PowerShell tool **[Sophos-Firewall-SSH-Manager-Powershell](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell)** in the Sophos GitHub organisation, for Linux and macOS. The PowerShell tool is the original and the reference: this edition rebuilds it feature for feature, with the same security model, the same firewall-side behavior, status texts and critical-command rules, and the same approach: a console dashboard in the shell, started from its folder, nothing to install but Python. Only the operating system mechanisms differ (key storage, scheduled runs, file permissions): [docs/design.md](docs/design.md).

On Windows, use the PowerShell tool. This edition does not replace it.

> **Stable since 1.0.0.** All features of the PowerShell tool 1.1.0 are replicated and tested on macOS and Linux (Ubuntu 26.04) against SFOS 23. The fleet command stays EXPERIMENTAL, as in the PowerShell tool.

## Features

- One live row per firewall: DNS, TCP/22, pinned host key, key login, Advanced Shell, `uptime`, HA role.
- Monitor-only dashboard: never changes a firewall.
- History of every status change (OK, WARN, FAIL) in `dashboard-history.log`, so a failure at night is still visible in the morning.
- Optional fleet command (EXPERIMENTAL): one command on many firewalls (Advanced Shell or Device Console), only after typing `RUN`; critical commands need a second confirmation. `[X]` on the dashboard or `./sophos-ssh-manager --fleet`. Every run is logged per firewall.
- Fleet file download: `[4]` in the fleet command copies one log file from `/log` of every selected firewall to this computer, see [Download file](#download-file).
- Scheduled one-shot fleet commands (launchd on macOS; systemd user timers on Linux).
- Import of firewall list and pinned host keys from the Windows edition: `./sophos-ssh-manager --import-windows <copy of %LOCALAPPDATA%\SophosSshManager>`.

## Requirements

| | Linux | macOS |
|---|---|---|
| Shell | local terminal or SSH session, no desktop needed | Terminal.app, iTerm2 or SSH session |
| Python 3.10+, standard library only | `/usr/bin/python3` (Debian 12+, Ubuntu 22.04+) | python.org or Homebrew; stock `/usr/bin/python3` (3.9) is too old |
| OpenSSH client 8.4+ | `/usr/bin/ssh` (`openssh-client`) | built in |

No pip packages. Every tool needed to run, develop and test, and how to run it from a Windows machine (WSL 2): [docs/tools.md](docs/tools.md).

## Start

```bash
mkdir -p ~/Tools && cd ~/Tools
git clone https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python.git ssh-manager-Sophos-Firewall-py
cd ssh-manager-Sophos-Firewall-py
./sophos-ssh-manager
```

Keep the folder somewhere only you can write, such as `~/Tools`. On macOS not in `~/Downloads`, `~/Desktop` or `~/Documents`: background jobs cannot start a tool there, so scheduled runs are refused.

The first start walks through key creation, the firewall setup and adding the first firewall. Keys on the dashboard: `[A]` add, `[D]` remove, `[R]` recheck all, `[T]` review a changed host key, `[K]` public key, `[H]` setup guide, `[Q]` quit; PgDn/PgUp or the arrow keys page through many firewalls. On the firewall the tool only logs in, runs `uptime` in the Advanced Shell and exits.

**Key type: RSA.** For admin public key authentication on the firewall (*Administration > Device access > Public key authentication for admin*) the tool uses an RSA 4096 key with SHA-2 signatures only, and offers to replace any other key type at start.

**History.** The dashboard shows the current state only. Every status change goes to `dashboard-history.log` in the log folder (`~/Library/Logs/sophos-ssh-manager` on macOS, `~/.local/state/sophos-ssh-manager/logs` on Linux, `--log-path` to change), one line each, with how long the previous state lasted:

```
2026-12-15 17:37:41 | FAIL | fw-berlin [203.0.113.10] | SSH - | was OK/Shell OK for 5m | No answer on TCP/22 - ...
2026-12-15 17:39:21 | OK   | fw-berlin [203.0.113.10] | SSH Shell OK | was FAIL/- for 1m | up 39 days, 4:01 | ...
```

Dashboard start and stop and the HA events are logged too. The file is owner-only and rotated at 5 MB (one older file, `.1`, is kept). Check intervals run on a steady clock: an NTP correction, a restored VM snapshot or a daylight saving change neither holds nor rushes the checks.

**Monitoring host.** The dashboard needs a terminal. On a headless Linux machine run it in `tmux` (or `screen`) and detach; it keeps running after you log out. Run `loginctl enable-linger $USER` once, though: tmux may place the dashboard under your systemd user manager, which without lingering can stop when your last session ends. For alerts from cron or a systemd timer, use `--check`. Full server setup, start at boot, alerts and a Proxmox VE VM: [docs/headless-linux.md](docs/headless-linux.md).

Without the dashboard, e.g. for scripts: `./sophos-ssh-manager --check` runs one full check of every firewall and exits non-zero if one is not OK. All options: `./sophos-ssh-manager --help`.

Tests: `python3 -m unittest`. Test machine setup: [docs/test-setup.md](docs/test-setup.md). Scale test with up to 300 firewalls: [docs/scale.md](docs/scale.md).

## Download file

`[4] Download file` in the fleet command copies one log file from `/log` of every target, e.g. `access_server.log` or a rotated `access_server.log-20261127_021126.gz`. Type the file name (a leading `/log/` is dropped), then `RUN`, or `DRY` to see where each file would be saved. Each firewall gets its own folder; a second download of the same file is saved next to the first with the run's time stamp:

```
transfer/fw-berlin/access_server.log
transfer/fw-hamburg/access_server.log
transfer/fw-hamburg/access_server-20261127-153553.log
```

The `transfer` folder is `~/Library/Logs/sophos-ssh-manager/transfer` on macOS and `~/.local/state/sophos-ssh-manager/transfer` on Linux (`--transfer-path` to change). It is owner-only like the logs and never cleaned up automatically: downloads can hold configs, captures or keys.

How it works: SCP/SFTP on SFOS runs as the Unix user `admin`, which cannot read `/log`. So per firewall the tool copies the file in the Advanced Shell to `/tmp/ssm-xfer-<random>` (readable by `admin` only), downloads that copy with `scp` over the same key, pinned host key and ssh options as every other session, and deletes the copy again, also after an error or a stop. The log file itself is not touched.

- Only `/log`, only a file name: letters, digits, `.`, `_`, `-`, max 128 characters. No subfolders or wildcards. Windows device names (`CON`, `NUL`, ...) are refused too, like in the Windows edition.
- `/tmp` on the firewall is in RAM, so the copy uses firewall memory while the download runs. It is refused if it would leave less than 512 MB free in `/tmp`, or less than 20% of the firewall's memory available. On a firewall with 8 GB of memory, half of it free, that allows files up to about 2.3 GB.
- Limits per firewall: `--max-download-mb` (default 2048, checked before copying) and `--transfer-timeout` (default 600 s, for the copy and the download each).
- The file arrives as `<name>.part` and is renamed when complete; a failure, timeout or stop deletes it. `S`, `Esc` or `Ctrl+C` aborts all downloads.
- The firewall log gets the full local path, size and SHA-256 of each file. Not schedulable.

## Security

The private key is encrypted and its passphrase is sealed for your user (login keychain on macOS, `systemd-creds` on Linux); the data folder is owner-only; every SSH call uses hardened options and pinned host keys. Run the tool under a dedicated non-admin account: it does not protect against malware running as the same user. Details, known limitations and private reporting: [SECURITY.md](SECURITY.md).

## License and disclaimer

[MIT](LICENSE). Provided "as is", without warranty. Use on production firewalls at your own risk.

Copyright 2026 Sophos Ltd. Developed by LucarToni.

## Support and Contribution

This project is an open-source tool developed by an engineer within Sophos (LucarToni), who also maintains the project.
The tool is provided to help the Sophos Firewall community and is not part of an officially supported Sophos product.
For questions, issues, feature requests, or contributions, please open a GitHub issue. Do not contact Sophos Support regarding this tool.
"Sophos" and "Sophos Firewall" are trademarks of Sophos Ltd. and are used solely to describe compatibility.
