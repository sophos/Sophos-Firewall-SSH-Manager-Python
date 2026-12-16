# Tools to install

What a machine needs to run SSH Manager for Sophos Firewall (Linux/macOS shell edition), to develop it, and what works on Windows. No pip packages are needed at runtime, ever.

## Run the tool

| Tool | Linux (Debian/Ubuntu) | macOS | Used for |
|---|---|---|---|
| POSIX shell | `/bin/sh` (built in) | built in | `./sophos-ssh-manager` launcher |
| Python 3.10+ | `/usr/bin/python3` (Debian 12+, Ubuntu 22.04+) or `/usr/local/bin/python3` | `/opt/homebrew/bin/python3`, `/usr/local/bin/python3` or python.org (`/Library/Frameworks/...`). Stock `/usr/bin/python3` is 3.9: too old | everything |
| OpenSSH client 8.4+ | `/usr/bin/ssh`, `/usr/bin/ssh-keygen`, `/usr/bin/scp` (package `openssh-client`) | built in | checks, key login, fleet command, fleet download |
| git | package `git` | Homebrew or Command Line Tools | getting the code (optional: copy the folder) |
| systemd 256+ | `/usr/bin/systemd-creds` (Debian 13, Ubuntu 26.04; Ubuntu 24.04 has 255) | - | sealed key passphrase. Older systemd: `0600` file with a warning at every start |
| systemd user manager | `/usr/bin/systemd-run`, `/usr/bin/systemctl`; logged in, or once `loginctl enable-linger $USER` | - | scheduled fleet runs |
| Keychain, launchd | - | `/usr/bin/security`, `/bin/launchctl` (built in); GUI login for scheduled runs | sealed passphrase, scheduled runs |
| Clipboard | none (public key is shown on screen) | `/usr/bin/pbcopy` (built in) | copy public key |

The launcher looks for Python only at the absolute paths above and ignores `PATH`. A Python installed elsewhere (pyenv, conda, `~/.local`) is not found.

Install commands:

```bash
# Debian / Ubuntu
sudo apt install -y python3 openssh-client git

# macOS (or use the python.org installer)
brew install python git
```

Network: a path to the firewalls on TCP/22, SFOS 21 or later.

## Develop and run the checks

| Tool | Install | Notes |
|---|---|---|
| unittest | part of Python | `python3 -m unittest -v`, no install |
| ruff 0.6+, mypy 1.10+ | `python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"` | Debian/Ubuntu need `sudo apt install -y python3-venv` first |
| ShellCheck | `sudo apt install -y shellcheck` / `brew install shellcheck` | CI checks the launcher with it (Linux job only) |
| GitHub CLI | `sudo apt install -y gh` / `brew install gh` | private repository: `gh auth login` before `git clone`; releases |

## Windows

The tool does not run natively on Windows; use the PowerShell edition there. Result of a test on Windows 11 with Python 3.13.3:

| Check | Result |
|---|---|
| `./sophos-ssh-manager` in Git Bash | refuses: `runs on Linux and macOS only.` (exit 2) |
| `python -m sophos_ssh_manager` (with `src` on `PYTHONPATH`) | refuses: `This edition runs on Linux and macOS only.` (exit 2) |
| `ruff check .` | passes |
| `mypy --platform linux` and `--platform darwin` | pass (plain `mypy` on Windows checks against win32 and is not meaningful) |
| `python -m unittest` | only the portable modules pass (`test_entry`, `test_keys`, `test_repo`, `test_validate`). The others import POSIX-only modules (`grp`, `pwd`, `fcntl`, `termios`) or expect POSIX paths: run them on Linux or macOS |

To run and test it on a Windows machine, use WSL 2 with a Linux distribution:

1. In an administrator PowerShell: `wsl --install` (needs a reboot), then pick a distribution, for example from `wsl --list --online`. Ubuntu 26.04 or Debian 13 for systemd 256+.
2. Inside the distribution: `sudo apt install -y python3 openssh-client git`.
3. Clone into the Linux file system (for example `~/tools/`), not under `/mnt/c/...`: Windows drives mounted in WSL do not keep Unix owner and mode bits, so the owner-only folder checks and `chmod 600` fail there.
4. Systemd must be enabled in WSL for sealing and scheduled runs (`[boot] systemd=true` in `/etc/wsl.conf`; default in current Ubuntu images). Scheduled runs only fire while the WSL VM is running.

A Linux VM (Hyper-V, VirtualBox) or a Docker container works the same way.
