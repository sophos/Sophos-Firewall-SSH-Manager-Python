# Test machine setup (Linux and macOS)

Steps to prepare a Linux or macOS machine that runs the tests. Shell only: a Linux server without desktop is fine; on macOS use Terminal.app, iTerm2 or an SSH session.

## Requirements

| | Linux | macOS |
|---|---|---|
| Python 3.10+ | `/usr/bin/python3` | python.org installer or Homebrew (stock `/usr/bin/python3` is 3.9: too old) |
| OpenSSH 8.4+ | `openssh-client` at `/usr/bin/ssh` | built in |
| git | package `git` | `git` from Homebrew or Command Line Tools (or copy the folder another way) |
| Key sealing, scheduled runs | systemd (256+ for sealed passphrase) | login keychain; GUI login for scheduled runs |

Checks against a firewall need a network path to at least one Sophos Firewall (SFOS 21 or later), ideally a standalone VM and an HA pair. No pip packages, ever. Full tool list, including a Windows machine with WSL 2: [tools.md](tools.md).

### Linux (Debian/Ubuntu)

```bash
sudo apt install -y python3 openssh-client git
```

### macOS

Either the installer from [python.org](https://www.python.org/downloads/macos/) or Homebrew:

```bash
brew install python git
```

The launcher finds Python only at these paths: `/opt/homebrew/bin/python3`, `/usr/local/bin/python3`, `/Library/Frameworks/Python.framework/Versions/Current/bin/python3`.

## Get the code

```bash
git clone https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python.git ssh-manager-Sophos-Firewall-py
cd ssh-manager-Sophos-Firewall-py
```

Clone into a folder only you can write (e.g. `~/tools/`). If the clone asks for a user name, the repository is not public (yet) and you need access to it: authenticate first, for example with `gh auth login`, a personal access token or an SSH deploy key.

This page sets up a machine for testing. For a permanent headless monitoring server (dedicated user, start at boot, alerts, Proxmox VE VM) see [headless-linux.md](headless-linux.md).

## Run the tests

Use a Python 3.10+ interpreter (on macOS: `/opt/homebrew/bin/python3` or `/usr/local/bin/python3`, not `/usr/bin/python3`):

```bash
python3 -m unittest -v
```

Expected last line: `OK`.

## Run the tool

```bash
./sophos-ssh-manager --version
./sophos-ssh-manager
```

If `./sophos-ssh-manager` reports `Permission denied`, the executable bit got lost on copy: `chmod +x sophos-ssh-manager`. If it reports that no Python 3.10+ was found, install one at a path listed above. `./sophos-ssh-manager` starts the dashboard (onboarding on the first start). Without the dashboard: `--new-key` creates the key, `--add-firewall HOST[:PORT]` pins a host key after confirmation, `--check` runs one full check of every firewall. Use `--data-path` with a test folder so a test key does not end up in the default folder.

## Optional: developer tools

Only for code changes; CI runs them on every push.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && mypy
```

On Debian/Ubuntu `python3 -m venv` needs `sudo apt install -y python3-venv` first.

## Report results

Send the OS and version (Linux: `cat /etc/os-release`; macOS: `sw_vers`), `python3 --version`, `ssh -V`, on Linux `systemctl --version | head -1`, and the test output. Never paste real `firewalls.json`, `known_hosts`, key files or logs.
