# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions: [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-22

In step with the PowerShell tool's [1.1.0](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/compare/v1.0.0...v1.1.0). Two of its fixes were already in this edition's 1.0.0: the download size check with `stat` instead of `wc -c`, and check times on a steady clock instead of the wall clock. Its scheduled job fix needed no change here: the job file check never had that fault; the same bad job files are now tested.

### Changed

- Dashboard: the `NAME` and `HOST:PORT` columns are 30 characters wide (before: 18 and 26), so most FQDNs fit. In a window too narrow for that (below about 132 columns), width that no entry uses goes to `DETAIL / UPTIME` first, then `HOST:PORT` is shortened before `NAME`.
- Fleet command: when no critical rule matches, the prompt before `RUN` and the dry run say what the check cannot see (commands hidden in a script, a variable or encoded text).

### Fixed

- Dashboard: the note after `[R]` ("Recheck started ...") is timed on the steady clock as well, so a wall clock set back no longer keeps it on screen.
- Dashboard: an HA cluster seen Standalone at steady clock time 0 kept restarting its wait for the peer instead of warning after 15 minutes. Practically unreachable, fixed for exactness as in the PowerShell tool.

## [1.0.0] - 2026-12-22

First release. Python replica of the PowerShell tool [Sophos-Firewall-SSH-Manager-Powershell](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell) for Linux and macOS (feature level of its 1.0.0), tested on macOS 27 (Apple silicon) and Ubuntu 26.04 against SFOS 23, including an HA pair. Version numbering starts here; the development tags before it (0.1.0 to 1.2.2) were removed.

### Added

- Monitor-only dashboard: one live row per firewall (DNS, TCP/22, pinned host key, key login, Advanced Shell, `uptime`, HA role), problems first, paged with PgDn/PgUp and the arrow keys. Keys `[A]` add, `[D]` remove, `[R]` recheck all, `[T]` review a changed host key, `[K]` public key, `[H]` setup guide, `[X]` fleet command, `[Q]` quit. Checks run on a steady clock that keeps counting during sleep; HA clusters running Standalone are rescanned and warned about.
- Dashboard history: every status change and every dashboard event goes to `dashboard-history.log`, owner-only, rotated at 5 MB.
- Key management: RSA 4096 manager key encrypted with a random passphrase, sealed in the macOS login keychain or with `systemd-creds --user` on Linux (owner-only file with a warning where systemd 256+ is missing). Key health check at every start; the askpass helper answers only passphrase prompts.
- Host key pinning with optional out-of-band fingerprint check; a changed key is never trusted automatically.
- Fleet command (EXPERIMENTAL): one command on many firewalls in the Advanced Shell or Device Console, only after typing `RUN` (`CONFIRM <n>` for critical commands), dry-run mode, opt-in auto-yes for y/n questions, per-firewall logs. Commands whose shell end marker would never run are refused when typed.
- Fleet file download: `[4]` copies one log file from `/log` of every selected firewall to this computer, with free space, memory and size checks on the firewall.
- Scheduled one-shot fleet commands (launchd on macOS, systemd user timers on Linux).
- `--import-windows`: imports the firewall list and pinned host keys from the Windows edition.
- Commands for scripts: `--check`, `--add-firewall`, `--new-key`, `--fleet`.
- Docs: design, test setup, tools, scale test with up to 300 firewalls, headless Linux monitoring server, security policy.

### Known limitations

- The fleet command stays EXPERIMENTAL, as on Windows: it can change firewall configuration.
- Tested only by automated tests, not yet on a real machine: `systemd-creds` sealing with a TPM2, the passphrase file fallback on systemd older than 256, an HA pair from Linux, and a scheduled job after logging out with lingering enabled.

[Unreleased]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/releases/tag/v1.0.0
