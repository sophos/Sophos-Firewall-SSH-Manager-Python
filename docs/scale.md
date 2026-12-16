# Scale test

Test setup: 1 to 300 entries of one real firewall per platform, default `--max-parallel 8`. All 8 parallel sessions went to that one firewall. Each size is one `--fleet` session: select all, pre-check, then `date` and `ping -c 3 8.8.8.8` in the Advanced Shell, typed in a 140 x 40 terminal. Same method as the Windows edition's scale test.

| | macOS | Linux |
|---|---|---|
| Machine | macOS 27.3, Apple silicon (M3), 16 GB | Ubuntu 26.04.1, Hyper-V VM, 2 vCPU, 4 GB |
| Python, OpenSSH | 3.14.10, 10.5p1 | 3.14.4, 10.2p1 |
| Firewall | SFOS 23.0.0 HA pair (XGS3380) | SFOS 23.0.0 standalone (virtual, SFV6C8) |

## Full check round

The fleet pre-check is the same full check as the dashboard round (start or `R`) and `--check`: key login, Advanced Shell, `uptime`.

| Firewalls | 1 | 10 | 25 | 100 | 200 | 300 |
|---|---|---|---|---|---|---|
| macOS | 4 s | 9 s | 18 s | 53 s | 103 s | 157 s |
| Linux | 1 s | 4 s | 11 s | 47 s | 88 s | 158 s |
| Linux: blocked | 0 | 4 | 2 | 1 | 2 | 5 |

- Round time grows linearly, about 0.5 s per firewall on both platforms (Windows: 0.33 s).
- macOS: every check OK, no failed logins, closed connections or timeouts in more than 1,900 logins.
- Linux: 14 of 636 checks failed with "SSH closed by firewall before login" or "SSH session ended unexpectedly", always among the first 17 entries of a round, when 8 logins start at once. The virtual firewall throttles that first burst of new SSH connections; the HA pair (and the Windows test) did not. The fleet command dropped these entries as `BLOCKED` before sending anything.
- Memory: 26 to 35 MB at any of these sizes (Windows: 130 to 200 MB). Never more than 8 `ssh` processes at once.

## Fleet command

Run time is about `targets / max-parallel x time per firewall`. The pre-check adds about the same again for short commands.

| Command | 1 | 10 | 25 | 100 | 200 | 300 | Per firewall |
|---|---|---|---|---|---|---|---|
| `date`, macOS | 4 s | 9 s | 17 s | 50 s | 103 s | 144 s | about 4 s |
| `date`, Linux | 1 s | 4 s | 10 s | 53 s | 87 s | 144 s | about 3.5 s |
| `ping -c 3 8.8.8.8`, macOS | 6 s | 13 s | 25 s | 79 s | 150 s | 228 s | about 6 s |
| `ping -c 3 8.8.8.8`, Linux | 3 s | 7 s | 16 s | 53 s | 149 s | 157 s | 4 to 6 s |

- macOS: every command OK on every target (636 `date`, 636 `ping`).
- Linux: every command OK on every target that passed the pre-check (622 each), except one `ping` at 300 that got no replies (100% packet loss, exit code 1) and counts as `FAILED`, as in the Windows test.
