# Design

Python 3.10+ on **Linux and macOS**, shell only, standard library only, one codebase for both. A replica of the PowerShell tool [Sophos-Firewall-SSH-Manager-Powershell](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell) (Sophos GitHub organisation), with the same features and the same security model. The PowerShell tool is the reference: shared behavior follows it, and only the platform mechanisms below differ. It stays maintained; this project does not replace it.

## Same approach as the Windows edition

- **Shell only.** A console dashboard in the terminal (local or over SSH), redrawn in place, driven by single keys. No GUI, no full-screen UI framework.
- **No installation of the tool.** Copy or clone the folder and start `./sophos-ssh-manager`, like `.\SophosSshManager.ps1`.
- **Standard library only.** No pip packages at runtime. `tests/test_repo.py` enforces it.
- **System tools by absolute path**, never via `PATH`.

## Platforms

| | Linux | macOS |
|---|---|---|
| Python 3.10+ | `/usr/bin/python3` (Debian 12+, Ubuntu 22.04+; RHEL 9 ships 3.9: too old) | not shipped: stock `/usr/bin/python3` is 3.9 and needs the Xcode Command Line Tools. Install from python.org or Homebrew |
| OpenSSH 8.4+ | `openssh-client` package, `/usr/bin/ssh` | built in, `/usr/bin/ssh` (9.x) |
| Terminal | any xterm-compatible terminal or SSH session | Terminal.app, iTerm2 or SSH session |

The launcher `sophos-ssh-manager` is a POSIX `sh` script. It sets `PATH=/usr/bin:/bin`, picks the first Python 3.10+ from a fixed list of absolute paths and starts it with `-I` (isolated mode):

- Linux: `/usr/bin/python3`, `/usr/local/bin/python3`
- macOS: `/opt/homebrew/bin/python3` (Homebrew, Apple silicon), `/usr/local/bin/python3` (Homebrew Intel, python.org), `/Library/Frameworks/Python.framework/Versions/Current/bin/python3` (python.org). Never `/usr/bin/python3`: on a Mac without Command Line Tools it opens an install dialog, and it is 3.9.

## Ground rules (carried over)

- Dashboard is monitor-only. It sends only menu navigation and `uptime`.
- Only the fleet command screen sends user commands, and only after the user types `RUN`.
- Every ssh call goes through one hardened argument builder (`-F none`, `StrictHostKeyChecking=yes`, publickey only, modern algorithms). `-F none` also disables Apple's keychain options (`UseKeychain`).
- Never weaken: host allow-list, `StrictHostKeyChecking=yes`, sealed key passphrase, owner-only data folder, no automatic host key trust.
- Menu numbers are read from the menu text, never guessed.
- Output capped (64 KB dashboard session, 1 MB fleet command per firewall), ANSI escapes and control characters stripped.

## Building blocks

Shared (standard library, identical on both):

| Need | Windows edition | Linux and macOS |
|---|---|---|
| Screen output, colors | `Write-Host -ForegroundColor`, `Clear-Host` | ANSI escape codes |
| Window width | `[Console]::WindowWidth` | `shutil.get_terminal_size()` |
| Single keys | `[Console]::ReadKey` | `termios` + `tty` raw mode, `select` with timeout so redraws keep running |
| Paging | PgUp/PgDn, arrows, Home | same; arrows matter on macOS: Terminal.app keeps PgUp/PgDn for its own scrollback |
| Text prompts | `Read-Host` | `input()` |
| Run ssh, ssh-keygen | `System.Diagnostics.Process` | `subprocess` with argument lists, never `shell=True`; `pty` only if the SFOS console needs a real terminal |
| Parallel checks | runspace pool | `concurrent.futures.ThreadPoolExecutor(max_parallel)` |
| DNS, TCP probe | .NET `Dns`, `TcpClient` | `socket`, `ipaddress` |
| Firewall list, job files | `ConvertFrom-Json` | `json` |
| Single instance | lock file | `fcntl.flock` |
| Stray ssh / scp cleanup | kill orphan `ssh.exe` / `scp.exe` at next start | `os.setsid` + process-group kill on exit |

Platform modules (small, one per area, selected by `sys.platform`):

| Area | Windows edition | Linux | macOS |
|---|---|---|---|
| Passphrase sealing (D1) | DPAPI | `systemd-creds --user` (systemd 256+), fallback `0600` file with warning | Keychain via `/usr/bin/security` |
| Scheduled run (D3) | Task Scheduler | `systemd-run --user --on-calendar` | launchd LaunchAgent |
| Data folder | `%LOCALAPPDATA%\SophosSshManager` | `$XDG_DATA_HOME/sophos-ssh-manager` (`~/.local/share/...`) | `~/Library/Application Support/sophos-ssh-manager` |
| Log folder | `logs` next to the scripts | `$XDG_STATE_HOME/sophos-ssh-manager/logs` (`~/.local/state/...`) | `~/Library/Logs/sophos-ssh-manager` |
| Download folder | `transfer` next to the scripts | `$XDG_STATE_HOME/sophos-ssh-manager/transfer` | `~/Library/Logs/sophos-ssh-manager/transfer` |
| Owner-only check | NTFS ACL | mode `0700`/`0600`, owner uid, symlinks refused; clearing the group bits also masks POSIX ACL entries | same, plus extended ACL entries: detected with `/bin/ls -led`, removed with `/bin/chmod -N` (not visible to `os.stat`) |
| Copy public key | clipboard | print; optional OSC 52 escape | `/usr/bin/pbcopy`; print as well |

`curses` is also standard library, but it is a full-screen framework and harder to test; ANSI + `termios` stays closest to the PowerShell loop.

## Decisions

**D1 Passphrase sealing (replaces DPAPI).**

- Linux: `systemd-creds --user encrypt`, bound to this host and user (TPM2 if present), credential name `sophos-ssh-manager-passphrase`, in `key/passphrase.cred`. Needs systemd 256+ (Debian 13 yes, Ubuntu 24.04 no: 255). Secret and credential go over stdin and stdout only. Written only after a successful encrypt + decrypt round trip; a passphrase file is moved into a credential at the next start. Otherwise a passphrase file, mode `0600`, owner-only folder, with a warning at every start: protects against other users, not against a stolen disk or backup. Not used: `secret-tool` (needs a desktop session), kernel keyring (lost at reboot).
- macOS: generic password item in the user's login keychain, written and read with `/usr/bin/security`. The passphrase goes over stdin (`security -i`), never as a command-line argument (visible in `ps`). Item access limited to `/usr/bin/security` (`-T`). Replacing an item = delete + add: `-U` (update) rewrites the access list and needs a GUI confirmation. Limitation: the login keychain is locked in an SSH session without a GUI login; the tool then asks to unlock it (`security unlock-keychain`) instead of falling back to a file.

**D2 SSH transport.** System OpenSSH client on both, no Python SSH library: one audited client, identical options and behavior to the Windows edition, PQ key exchange when supported.

**D3 Scheduled runs.** One-shot job per run, removed after the run. Same rules as Windows: no stored password, the user must be logged in, a start more than 15 min late is skipped.

- Linux: `systemd-run --user --on-calendar=<time>` transient timer. Needs a running user manager: logged in, or once `loginctl enable-linger $USER`. Not used: `at` (atd often not installed), cron (not one-shot).
- macOS: LaunchAgent plist in `~/Library/LaunchAgents` with `StartCalendarInterval`, loaded with `launchctl bootstrap gui/<uid>`. The run deletes only its plist (a `bootout` would end the run itself); the job list unloads it afterwards. A tool kept in `~/Downloads`, `~/Desktop` or `~/Documents` cannot be started by launchd (privacy protection), so scheduling is refused there. Runs only while the user is logged in to the GUI session (the keychain must be unlocked). Not used: `at` (disabled by default), cron.

## Test strategy

- Unit tests with `unittest` (standard library): `python3 -m unittest` runs them from a plain checkout, no install. Validation and critical-rule cases match the Windows edition's Pester tests, so all editions agree. Platform modules get tests for both platforms where the logic is pure (paths, plist and command building).
- Developer tools (optional, CI only): `ruff`, `mypy`.
- CI: GitHub Actions `ubuntu-latest` (Python 3.10 to 3.13) and `macos-latest` (3.10, 3.13); tests run before any pip install; launcher smoke test with the system interpreter.
- Integration: a fake SFOS console (scripted process) for menu and prompt handling; then a real SFOS VM (standalone and HA) before each release.
- Real testing on separate Linux and macOS machines: [test-setup.md](test-setup.md).
