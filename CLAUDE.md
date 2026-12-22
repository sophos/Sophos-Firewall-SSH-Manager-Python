# SSH Manager for Sophos Firewall - Linux and macOS shell / Python port

Targets: Linux and macOS, one codebase. Python 3.10+ port of the Windows PowerShell tool (public repo `sophos/Sophos-Firewall-SSH-Manager-Powershell`, numbered from 1.0.0; the private pre-release repo `LucarToni/ssh-manager-Sophos-Firewall` (2.x numbering) has its local clone usually at `../Sophos SSH Manager`); all features ported in 1.0.0, in step with its 1.1.0 since this edition's 1.1.0. Platforms, building blocks and decisions D1-D3: `docs/design.md`. Changes to shared behavior (validation, status texts, critical command rules, file formats) should stay in step with the Windows edition: check the matching PowerShell function first.

## Layout

- `sophos-ssh-manager`: POSIX `sh` launcher, started from the folder like the `.ps1`. Picks Python 3.10+ from a fixed absolute path list per OS and runs it with `-I`. No install step.
- `src/sophos_ssh_manager/`: package. One module per area: validate, paths, fsguard (owner-only folder, private writes), acl, store, sshargs, keys (wire format, parsing), keymgr (manager key), passstore (+ `_darwin`, `_linux`: D1), askpass, hostkeys, engine (ssh session, expect loop, menus), checks (check worker), native (run system tools), session, term (raw keys, ANSI), clock (steady clock for due times and ages), scheduler, history (dashboard-history.log), dashboard (render + loop), screens (text screens), lock, clipboard, commands (non-interactive `--check` / `--add-firewall`), fleet (fleet command core: worker, critical rules, logs), transfer (fleet file download: worker, names, folders), fleetui (fleet screen), jobs (scheduled jobs) with jobsched_darwin / jobsched_linux (D3), winimport.
- Platform differences live only in small platform modules selected by `sys.platform` ("linux", "darwin"): secret store (D1: `passstore_darwin`, `passstore_linux`), job scheduler (D3: `jobsched_darwin`, `jobsched_linux`), paths, permissions (`acl`) and `clipboard`. Everything else is shared; no `if darwin` outside these modules.
- `tests/`: `unittest`. Validation and critical-rule cases mirror the Pester cases of the Windows repo. `tests/fake_sfos.py` is a scripted SFOS console (layout from a real SFOS 23 HA pair) that logs every line sent; keep the monitor-only assertions. Its shell also runs fake commands for the fleet tests (`ask`, `more`, `sleepy`, `stubborn`, `reboot`, Device Console). With a third argument it runs the download's stage and clean-up lines in the real `/bin/sh` on a sandbox `/log` and `/tmp`; `tests/fake_scp.py` stands in for `/usr/bin/scp`.
- Development happens on a Mac (Apple silicon, python.org Python 3.14 at `/Library/Frameworks/Python.framework/Versions/Current/bin/python3`, dev tools in `.venv`): macOS is tested directly. The working copy is in `~/Downloads`, where launchd cannot start the tool: test scheduled runs from the clone in `~/Tools/ssh-manager-Sophos-Firewall-py`. Linux is covered by CI and a separate machine (`docs/test-setup.md`). POSIX-only code (`termios`, `fcntl`, `pty`, `os.getuid`) lives behind small modules.

## Rules

- Shell only. ANSI escape codes + `termios`/`select` for the dashboard, `input()` for prompts. No GUI, no desktop dependency, no full-screen UI framework.
- Standard library only at runtime. No pip packages; `tests/test_repo.py` enforces it. Test with `unittest`, not pytest.
- Dashboard is monitor-only: it never sends commands that change a firewall. Only the fleet command screen sends user commands, and only after the user types `RUN`.
- Call system tools by absolute path only (both: `/usr/bin/ssh`, `/usr/bin/scp`, `/usr/bin/ssh-keygen`; Linux: `/usr/bin/systemd-creds`, `/usr/bin/systemd-run`; macOS: `/usr/bin/security`, `/bin/launchctl`, `/usr/bin/pbcopy`, `/bin/ls`, `/bin/chmod`); every ssh and scp call goes through the one hardened argument builder.
- Secrets never as command-line arguments (visible in `ps`): stdin or files only.
- Never weaken: host allow-list, `StrictHostKeyChecking=yes`, sealed key passphrase, owner-only data folder, no automatic host key trust.
- Never `shell=True`; pass argument lists to `subprocess`.
- Regex: `re.fullmatch` and `re.ASCII` for validation (`$` matches before a trailing newline, `\d` matches non-ASCII digits).
- Keep source files ASCII. Comments say "why" only.

## Versioning

Semantic Versioning, single source `__version__` in `src/sophos_ssh_manager/__init__.py`; `tests/test_repo.py` checks it against the newest `CHANGELOG.md` release. Every commit that changes shipped files (`sophos-ssh-manager`, `src/`, `README.md`, `SECURITY.md`, `docs/`) bumps the version and adds a changelog section in the same commit. Repo tooling only (`tests/`, `.github/`, `CLAUDE.md`, `pyproject.toml` tool settings) goes under `[Unreleased]`. After the commit: annotated tag `vx.y.z`, push with main, GitHub release with the changelog section as notes. Since 1.0.0: major = incompatible change (data folder, `firewalls.json` or job file format, command-line options), minor = new feature, patch = fix or docs.

## Checks

`python3 -m unittest` (no install). Developer tools: `pip install -e ".[dev]"`, then `ruff check .` and `mypy`. All must pass before a commit; CI runs them on `ubuntu-latest` (Python 3.10 to 3.13) and `macos-latest` (3.10, 3.13). A change is done only when it works on both platforms.
