# SSH Manager for Sophos Firewall (Linux and macOS shell, Python)

Monitor-only shell dashboard for Sophos Firewalls on Linux and macOS. One live row per firewall: reachability (DNS, TCP/22), SSH state (pinned host key, key login, Advanced Shell), `uptime` and HA role. Problems sort to the top with their likely cause.

The dashboard never changes a firewall. A full check is: key login as `admin`, *Device Management > Advanced Shell*, `uptime`, exit. Only the optional [fleet command](README-Fleet.md) sends commands or downloads log files from `/log`.

This is the Python replica of the PowerShell tool **[Sophos-Firewall-SSH-Manager-Powershell](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell)**. The PowerShell tool is the original and the reference: this edition rebuilds it feature for feature, with the same security model, firewall-side behavior, status texts and critical-command rules. Only the operating system mechanisms differ (key storage, scheduled runs, file permissions): [docs/design.md](docs/design.md). On Windows, use the PowerShell tool.

## Requirements

| | Linux | macOS |
|---|---|---|
| Shell | local terminal or SSH session, no desktop needed | Terminal.app, iTerm2 or SSH session |
| Python 3.10+, standard library only | `/usr/bin/python3` (Debian 12+, Ubuntu 22.04+) | python.org or Homebrew; stock `/usr/bin/python3` (3.9) is too old |
| OpenSSH client 8.4+ | `/usr/bin/ssh` (`openssh-client`) | built in |
| Key passphrase store | `systemd-creds --user` (systemd 256+); older systemd: owner-only file with a warning | login keychain |

No pip packages, installer, services or root rights. Every tool needed to run, develop and test, and how to run it from a Windows machine (WSL 2): [docs/tools.md](docs/tools.md).

Tested with SFOS 23.0 (standalone virtual appliance and XGS HA cluster), macOS 27 (Apple silicon), Ubuntu 26.04, and up to 300 firewalls ([scale test](docs/scale.md)).

## Installation

Clone the repository or extract the ZIP from the latest release into a fixed folder only you can write, such as `~/Tools`. The tool warns when other users can change its files, and scheduled runs are refused then. On macOS not in `~/Downloads`, `~/Desktop` or `~/Documents`: macOS keeps background jobs out of these folders, so scheduled runs could not start.

```bash
mkdir -p ~/Tools && cd ~/Tools
git clone https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python.git ssh-manager-Sophos-Firewall-py
```

No install step: the `sophos-ssh-manager` launcher picks a Python 3.10+ from a fixed list of absolute paths and runs the tool from this folder.

## First start

```bash
cd ~/Tools/ssh-manager-Sophos-Firewall-py
./sophos-ssh-manager
```

Onboarding creates an RSA 4096 key, copies the public key to the clipboard (macOS; on Linux it is printed for you to copy), shows the firewall setup steps and adds your firewalls (IP or FQDN). `H` shows the setup steps again.

On each firewall ([Sophos docs: Device access](https://docs.sophos.com/nsg/sophos-firewall/23.0/help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/DeviceAccess/index.html)):

1. *Administration > Device access > Public key authentication for admin*: enable, paste the key under *Authorized keys*, **+**, *Apply* (default admin only).
2. *Local service ACL exception rule > Add*: source zone (WAN/LAN/VPN), source network = this host (FQDN/DDNS if dynamic), destination = firewall interface IP, service SSH, accept. Do not open SSH for the whole WAN zone.

Many firewalls: use Sophos Central firewall groups. The XML API cannot deploy public key auth.

**Key type: RSA.** Admin public key authentication on the firewall uses an RSA 4096 key with SHA-2 signatures only. Firmware that accepts only SHA-1 RSA is refused on purpose. A key of another type in the `key` folder is offered for replacement at start.

**Coming from Windows:** `./sophos-ssh-manager --import-windows <copy of %LOCALAPPDATA%\SophosSshManager>` imports the firewall list and the pinned host keys. The key is not imported (DPAPI-sealed for the Windows user): create a new one here and add its public key on the firewalls.

## Dashboard

| Key | Action |
|---|---|
| `A` / `D` | Add / remove firewall |
| `R` | Recheck all |
| `PgDn` / `PgUp` (or arrows), `Home` | Next / previous / first page. Problems always sort to page 1; numbers run over all pages |
| `T` | Review and pin a changed host key (e.g. HA failover) |
| `K` | Show / copy public key |
| `H` | Setup guide |
| `X` | [Fleet command](README-Fleet.md) (experimental) |
| `Q` / `Ctrl+C` | Quit and close all SSH sessions. Closing the terminal window ends them too |

Only one dashboard runs per data folder at a time.

**Schedule:** one full check per firewall at start, on `R` and every 2 h. An offline firewall is probed (DNS + TCP, no login) every 2 h; when it answers, a full check follows at once. OK rows show e.g. `up 14 days, 19:29 | load 0.37 0.41 0.46 | SFOS 23.0.0 GA-Build371 | login 35m ago`. Intervals run on a steady clock: an NTP correction, a restored VM snapshot or a daylight saving change neither holds nor rushes the checks.

| Option | Default | Meaning |
|---|---|---|
| `--data-path` | macOS `~/Library/Application Support/sophos-ssh-manager`, Linux `~/.local/share/sophos-ssh-manager` | key, known_hosts, firewall list |
| `--log-path` | macOS `~/Library/Logs/sophos-ssh-manager`, Linux `~/.local/state/sophos-ssh-manager/logs` | dashboard history and fleet logs |
| `--probe-interval` | 7200 | DNS + TCP probe in seconds, no login (a full check includes it) |
| `--ssh-interval` | 7200 | full check in seconds (logged admin login on the firewall) |
| `--ha-rescan` | 180 | full check interval while an HA cluster runs Standalone |
| `--ha-give-up` | 900 | wait for the HA peer to rejoin, then flag Standalone WARN |
| `--max-parallel` | 8 | parallel checks = SSH sessions at once (1 to 32) |
| `--timeout` | 10 | seconds per network step |

On Linux the defaults follow `XDG_DATA_HOME` and `XDG_STATE_HOME` when set. Fleet command options: [README-Fleet.md](README-Fleet.md#options). All options: `./sophos-ssh-manager --help`.

### Status reasons

| SSH column | Likely cause |
|---|---|
| `-` DNS failed | wrong FQDN or DNS unreachable; for internal names (`.local`, `.lan`, `.corp`, ...): VPN off? |
| `-` Private address not reachable | private/ULA/link-local target times out: VPN or tunnel down, offline, route or ACL |
| `-` No answer on TCP/22 | offline, wrong IP/route, or Device access / ACL drops SSH |
| `-` TCP refused | SSH not enabled on this interface/zone (Device access), or wrong port |
| `Closed` | IP blocked after failed logins (Login security), too many sessions, or source IP not in ACL exception |
| `KEY-CHG!` (FAIL) | key changed, no HA: possible MITM or device replaced/reset. Verify, `T` |
| `HA-Key?` (WARN) | key changed on HA: likely failover. `T`, add key |
| `Unpinned` | no pinned key for this firewall. `T` |
| `Denied` | key not authorized, feature off, wrong user, or firmware accepts only SHA-1 RSA (refused on purpose) |
| `LocalKey` | local key unlock failed: other user, keychain or credential not readable, or key file permissions too open |
| `NoCipher` | no common algorithms (very old firmware) |
| `Login OK` (WARN) | login works, menu/Advanced Shell not reached |
| `Shell OK` (WARN) + HA Standalone | HA peer did not rejoin within 15 min: no redundancy |
| `Shell OK` (OK) | all good, uptime shown |

### History

The dashboard shows the current state only. Every status change goes to `dashboard-history.log` in the log folder, one line each, with how long the previous state lasted, so a failure at night is still visible in the morning:

```
2026-12-15 17:37:41 | FAIL | fw-berlin [203.0.113.10] | SSH - | was OK/Shell OK for 5m | No answer on TCP/22 - ...
2026-12-15 17:39:21 | OK   | fw-berlin [203.0.113.10] | SSH Shell OK | was FAIL/- for 1m | up 39 days, 4:01 | ...
```

Dashboard start and stop and the HA events are logged too. The file is owner-only and rotated at 5 MB (one older file, `.1`, is kept).

## Host keys and HA

Adding a firewall reads its host key without sending any credential and asks you to approve the fingerprint. You can paste a fingerprint read on the device itself (Enter skips it, normal over a trusted LAN); a mismatch is refused. The key is then pinned in the tool's own `known_hosts` (`StrictHostKeyChecking=yes`), and any later change is refused. Add firewalls over a trusted path (e.g. LAN IP); the key is the same on all interfaces.

Each HA node has its own host key, so a failover changes the key. The HA role is read after each login and shown in the `HA` column (`-` = standalone).

- Key change on a known HA pair: yellow `HA-Key?`. Otherwise: red `KEY-CHG!`. Both can be a MITM: from the network, a failover and an attacker look the same.
- `T` shows pinned and presented keys: `[1]` adds the key (HA), `[2]` replaces all (replaced or reset device). Nothing is trusted automatically. Confirm the failover in *System services > High availability* first.
- Standalone (peer missing): the row stays OK and is rechecked every 3 min. If the peer is not back after 15 min, the row turns yellow WARN `HA cluster Standalone ... no redundancy` until the cluster re-forms.

## Commands without the dashboard

For scripts, cron and systemd timers:

| Command | Meaning |
|---|---|
| `--check` | one full check of every firewall, prints the result, exits non-zero if one is not OK |
| `--add-firewall HOST[:PORT]` | add a firewall and pin its host key after confirmation; `--name` sets the display name, `--trust SHA256:...` pins without a prompt if the firewall presents this key |
| `--new-key` | create the RSA 4096 key if there is none yet |
| `--import-windows DIR` | import `firewalls.json` and the pinned `known_hosts` from a copy of the Windows data folder |
| `--fleet` | open the [fleet command](README-Fleet.md) screen without the dashboard |
| `--version` | show the version |

**Monitoring host.** The dashboard needs a terminal. On a headless Linux machine run it in `tmux` (or `screen`) and detach; it keeps running after you log out. Run `loginctl enable-linger $USER` once, though: tmux may place the dashboard under your systemd user manager, which without lingering can stop when your last session ends. For alerts, run `--check` from cron or a systemd timer. Full server setup, start at boot, alerts and a Proxmox VE VM: [docs/headless-linux.md](docs/headless-linux.md).

## Data folder

| File in `--data-path` | Content |
|---|---|
| `key/id_sshmgr` / `.pub` | encrypted private key / public key |
| `key/passphrase.cred` (Linux) | passphrase sealed with `systemd-creds --user` for your user |
| `key/passphrase` (Linux, older systemd) | passphrase in an owner-only file, not sealed (warning at every start); moved into `systemd-creds` once available |
| macOS login keychain | passphrase as generic password, service `sophos-ssh-manager` (not in the folder) |
| `known_hosts` | pinned host keys (several per HA pair) |
| `firewalls.json` | firewall list, fingerprints, last HA role (no secrets) |
| `jobs/<id>.json` | [scheduled fleet jobs](README-Fleet.md#scheduled-run) |
| `dashboard.lock` | one dashboard per data folder |

The folder and everything in it are owner-only; wider permissions are repaired at start. `firewalls.json` and `known_hosts` have the same format as in the Windows edition. There is no separate askpass file: ssh calls the launcher itself as askpass helper, and it answers only the key passphrase prompt.

### Key rotation

Quit, delete the `key` folder, restart (onboarding creates a new key), then replace the public key on every firewall. A non-RSA key found in the `key` folder is offered for replacement at start.

## Tests

`python3 -m unittest`, no install. Test machine setup: [docs/test-setup.md](docs/test-setup.md). Scale test with up to 300 firewalls: [docs/scale.md](docs/scale.md).

## Security

The private key is encrypted and its passphrase is sealed for your user (login keychain on macOS, `systemd-creds` on Linux); the data folder is owner-only; every SSH call uses hardened options and pinned host keys; secrets never appear on a command line. Run the tool under a dedicated non-admin account: it does not protect against malware running as the same user. Details, known limitations and private reporting: [SECURITY.md](SECURITY.md).

## License and disclaimer

[MIT](LICENSE). Provided "as is", without warranty. Use on production firewalls at your own risk.

Copyright 2026 Sophos Ltd.

## Support and Contribution

This project is an open-source tool developed and maintained by an engineer within Sophos (LucarToni). It is provided to help the Sophos Firewall community and is not part of an officially supported Sophos product.

For questions, issues, feature requests, or contributions, please open a GitHub issue. Do not contact Sophos Support regarding this tool.

"Sophos" and "Sophos Firewall" are trademarks of Sophos Ltd. and are used solely to describe compatibility.
