# Security

## Reporting a vulnerability

Do not open a public issue for security problems. Report them privately through GitHub: [Security > Report a vulnerability](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python/security/advisories/new). Include the version (`sophos-ssh-manager --version`), OS and version (Linux distribution or macOS), Python and OpenSSH versions, and steps to reproduce.

You get a first answer within 7 days. Only the latest version on the default branch gets fixes.

Never attach real logs, `firewalls.json`, `known_hosts` or key files to issues or reports. They contain IP addresses, hostnames, serial numbers and user names.

## Security model

Same as the [Windows edition](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/blob/main/SECURITY.md), with Linux and macOS mechanisms:

- **Key:** RSA 4096, SHA-2 signatures only, encrypted with a random 256-bit passphrase (bcrypt KDF).
- **Passphrase at rest** (replaces DPAPI, decision D1 in [docs/design.md](docs/design.md)). Never on a command line or in an environment variable.
  - Linux: sealed with `systemd-creds --user` (bound to host and user, TPM2 if present; credential name checked on decrypt) where systemd 256+ is available. A copied data folder cannot be unsealed on another computer or by another user: it needs a new key, like DPAPI on Windows. Otherwise a passphrase file with mode `0600` in the owner-only folder, with a warning at every start: it protects against other users, not against a stolen disk or backup. Such a file is moved into a credential at the next start where sealing works, and overwritten before it is deleted (best effort: journaling and SSD wear leveling may keep old blocks).
  - macOS: item in the user's login keychain (one per data folder), written and read only through `/usr/bin/security`, passed over stdin; only `/usr/bin/security` may read it without a prompt. Over SSH without a GUI login the keychain is locked: unlock it with `security unlock-keychain`.
- **Askpass:** ssh and ssh-keygen get the passphrase from the tool's own launcher in askpass mode. It answers only passphrase prompts, never password, host key or keyboard-interactive prompts.
- **No third-party code:** Python standard library and system OpenSSH only. The launcher uses Python only from fixed absolute paths and runs it in isolated mode (`-I`), so `PYTHONPATH` and user site-packages are ignored.
- **Data folder:** mode `0700`, files `0600`, owner = current user, links and special files refused, files replaced atomically; on macOS extended ACL entries are removed as well. A data folder path with characters ssh would expand (`%`, `$`, `"`, `\`) is refused.
- **SSH:** `/usr/bin/ssh` by absolute path, own process group so no session outlives the tool (ended on quit, Ctrl+C, SIGTERM and a closed terminal), `-F none` (also disables Apple's keychain options), publickey only, `StrictHostKeyChecking=yes`, no agent, forwarding, tunnels, `ProxyCommand` or `LocalCommand`, modern algorithms only.
- **Host keys:** pinned in the tool's own `known_hosts`, never trusted automatically.
- **Input and output:** strict host and user allow-list. A new firewall is also refused on `0.0.0.0`, `::`, broadcast, multicast and names the resolver would read as an IPv4 address (`0x7f000001`). Output is capped (64 KB per dashboard session, 1 MB per fleet command firewall), ANSI escapes and control characters are stripped (also from names and texts read from `firewalls.json`, on every screen and in `--check` output), files the tool reads are capped at 16 MB. Menu numbers are read from the menu text, never guessed.
- **Monitor-only dashboard;** user commands only in the fleet command screen after `RUN`. Critical commands (reboot, rm, iptables -F, ...) need `CONFIRM <n>` as well: an accident guard, not a security boundary. Questions from a command are never answered unless auto-yes is chosen for that run, and passwords never. Fleet logs (commands and firewall output) live in an owner-only folder. File download (`[4]`): only a plain file name in `/log` (allow-list, no paths, wildcards or shell characters, because the name goes into an Advanced Shell line); the Advanced Shell copies it to `/tmp/ssm-xfer-<random>` (umask 077, then mode 640 for group 0; refused if it would leave less than 512 MB free in `/tmp`, a tmpfs in RAM, or less than 20% of the firewall's memory available), `/usr/bin/scp` fetches that copy by absolute path in SFTP mode with the same hardened options and `-S /usr/bin/ssh`, in its own process group like a session, and the copy is deleted on every path. Downloads land in an owner-only folder as `.part` files (mode 600) and never overwrite an earlier download. Scheduled jobs are owner-only JSON files, re-validated before an unattended run; the critical check runs again at that time and stops a command whose new matches were never confirmed; nothing is stored to run without you logged in.

**Does not protect against:** malware running as the same user, as on Windows. The python.org Python on macOS is writable by the `admin` group; like Administrators on Windows this is not flagged, so a dedicated non-admin account matters. On macOS a Python from Homebrew lives in a folder the user can write, so whoever runs code as that user can replace the interpreter. Run the tool under a dedicated non-admin account.

## Known limitations

Accepted by design, not vulnerabilities:

- **Same-user malware.** Any process running as your user can unlock the key: on macOS by calling `/usr/bin/security` (the keychain item allows it without a prompt), on Linux by calling `systemd-creds --user decrypt` or reading the passphrase file. Same as DPAPI without extra entropy on Windows.
- **Linux without systemd 256+:** the passphrase is an owner-only file, not sealed. It protects against other users, not against a stolen disk or backup. The tool warns at every start.
- **First contact is trust-on-first-use** unless you check the fingerprint read on the device itself (`--trust SHA256:...` or the prompt). A mismatch refuses to pin.
- **Tool killed with SIGKILL.** Quit, Ctrl+C, SIGTERM and a closed terminal end every ssh session; a SIGKILL cannot be caught, so running sessions may stay logged in until the firewall's idle timeout.
- **Critical-command check is an accident guard, not a boundary.** Device Console mode only flags reboot and shutdown, and the Advanced Shell rules do not catch every destructive command (for example `sed -i`, `tee` or `cp` into `/conf`, or a command hidden in a script, a variable or encoded text).
- **Fleet logs are unredacted.** They contain commands and firewall output, in an owner-only folder.
- **The `/log` rule for downloads is the tool's, not the firewall's.** The root shell can read any file, and SFOS serves any file the `admin` user can read over SCP/SFTP. This is no extra exposure: the same user reaches a root shell anyway.
- **A download leaves a temporary copy in `/tmp` on the firewall for its duration,** readable by group 0 only, and it takes firewall memory (`/tmp` is a tmpfs) until it is deleted. If the clean-up fails (session and new login both lost, or the tool killed with SIGKILL), the result names the file to delete by hand.
- **Scheduled runs need your session:** on macOS a logged-in desktop session (unlocked login keychain), on Linux a running systemd user manager (logged in, or lingering enabled). A run that cannot start in time is marked Missed: it never runs more than 15 minutes late.

## Scope

In scope: anything that weakens the security model above, for example:

- host key checks that can be bypassed or downgraded
- the private key or its passphrase readable by other users
- the dashboard sending commands that change a firewall
- command or option injection through firewall names, hosts, paths, job files or firewall output
- terminal escape sequences from a firewall or a data file reaching your terminal

Out of scope: vulnerabilities in Sophos Firewall, Linux, macOS, Python or OpenSSH themselves.
