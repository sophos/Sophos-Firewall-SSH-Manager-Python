# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-16

First release. Linux and macOS edition of [SSH Manager for Sophos Firewall](https://github.com/LucarToni/ssh-manager-Sophos-Firewall) (Windows, PowerShell), with the same features and the same security model. One codebase for both platforms, Python 3.10+, standard library only: nothing to install but Python and the OpenSSH client. Tested on macOS (Apple silicon) and Ubuntu 26.04 against SFOS 23.

### Added

- `./sophos-ssh-manager`: POSIX `sh` launcher, started from the tool's folder. It picks Python 3.10+ from fixed absolute paths per OS (on macOS python.org or Homebrew, never the stock 3.9) and runs it isolated.
- Monitor-only dashboard: one live row per firewall with DNS, TCP/22, pinned host key, key login, Advanced Shell and `uptime`; problems sort to the top with their likely cause. Header with counts, key fingerprint, check intervals and OpenSSH version. Paging for large fleets (tested with 300 firewalls, [docs/scale.md](docs/scale.md)). Text from firewalls and data files is shown without control characters.
- Onboarding: RSA 4096 key with a random passphrase that never appears on a command line, sealed in the login keychain on macOS and with `systemd-creds --user` on Linux (systemd 256+; otherwise an owner-only file with a warning at every start). Owner-only data folder, key health check at every start, setup guide for the firewall side.
- Host key pinning in the tool's own `known_hosts`: fingerprint check when a firewall is added, no automatic trust, review of changed keys with `T`.
- HA support: HA role per firewall, separate handling of key changes on HA pairs, Standalone warning when the peer does not rejoin.
- Schedule: probe and full check at start, on `R` and every 2 h; offline firewalls are probed without login and checked as soon as they answer. Intervals and ages run on a steady clock, so clock steps and sleep do not delay checks.
- Dashboard history: every status change of a firewall, dashboard start and stop and the dashboard events go to `dashboard-history.log` (owner-only, rotated at 5 MB).
- Commands without the dashboard, e.g. for scripts: `--check` (exits non-zero when a firewall is not OK, for cron or a systemd timer), `--add-firewall`, `--new-key`, and `--import-windows DIR` to import `firewalls.json` and the pinned host keys from a copy of the Windows edition's data folder.
- Fleet command (EXPERIMENTAL, `X` in the dashboard or `--fleet`): runs one command on selected firewalls (Advanced Shell or Device Console) after you type `RUN`, or downloads one log file from `/log` of each. Live result table, stop and force-stop, per-firewall timeout, dry run, confirmation for critical commands, optional auto-yes for `y/n` questions, one log file per firewall, and scheduled one-shot runs (launchd on macOS, a systemd user timer on Linux).
- Docs: security model ([SECURITY.md](SECURITY.md)), platform design ([docs/design.md](docs/design.md)), headless Ubuntu monitoring server ([docs/headless-linux.md](docs/headless-linux.md)), required tools ([docs/tools.md](docs/tools.md)), test machine setup ([docs/test-setup.md](docs/test-setup.md)).

### Known limitations

- The fleet command stays EXPERIMENTAL, as on Windows: it can change firewall configuration.
- The tool does not run natively on Windows: use the Windows edition there, or WSL 2.

[Unreleased]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/releases/tag/v1.0.0
