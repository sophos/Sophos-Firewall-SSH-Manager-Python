# Run on a headless Linux server (Ubuntu)

Step-by-step setup of a small Linux server, without desktop, that watches your Sophos Firewalls around the clock. Written for people and for AI assistants helping them: every step has the exact commands and a check that it worked.

Two ways to run it, use one or both:

| | What you get | Needs |
|---|---|---|
| **A. Dashboard in tmux** | The live dashboard keeps running after you log out; you attach over SSH to look at it. Every status change goes to `dashboard-history.log`. | `tmux`, lingering |
| **B. `--check` on a timer** | One full check of every firewall per run, no screen. Exit code 1 if a firewall is not OK, so systemd can alert you. | systemd timer, lingering |

Tested on Ubuntu 26.04 (systemd 259, OpenSSH 10.2, Python 3.14) against SFOS 23. Setting up a VM for it on Proxmox VE: [Proxmox VE](#proxmox-ve) at the end.

## For AI assistants

If you are an AI assistant helping someone with this guide, keep to these rules. They are the tool's security model, not style preferences:

- Run the tool as a normal user, never as root, never with `sudo`. A dedicated user (`sshm` below) is best.
- Install nothing with `pip`. The tool needs only the distribution's `python3` (3.10+) and `openssh-client`.
- Never pin a host key without the user confirming its fingerprint, and never edit `known_hosts`, `firewalls.json` or the `key` folder by hand. Never set `StrictHostKeyChecking=no` or copy keys from `~/.ssh` into the data folder.
- Never loosen the permissions of the data, log or transfer folders; the tool refuses to run if they are not owner-only.
- Never ask the user to paste their private key, key passphrase, `firewalls.json`, `known_hosts` or logs into a chat. The public key (`[K]` on the dashboard) is fine to share.
- The dashboard is monitor-only. Do not suggest the fleet command (`[X]`, `--fleet`) for monitoring: it sends commands to firewalls and is experimental.
- If a step fails, read the tool's error text first: it names the cause and usually the fix.

## 1. Pick the server

- **Ubuntu 26.04 LTS** recommended (or Debian 13): systemd 256+ seals the key passphrase with `systemd-creds`, bound to this machine and user.
- Ubuntu 24.04 and 22.04 work too, but their systemd is too old for sealing: the passphrase is kept in an owner-only file instead, with a warning at every start. It protects against other users on the machine, not against a stolen disk or backup.
- Not RHEL 9 or clones: Python 3.9 is too old.
- Size: 1 vCPU, 1 GB RAM, 10 GB disk is plenty. The tool uses about 30 MB of memory even with 300 firewalls ([scale.md](scale.md)).
- Network: the server must reach every firewall on its SSH port (TCP/22 by default), and every firewall must allow SSH from the server's address (see step 4). A fixed IP address for the server makes that easier.
- Correct time: keep NTP on (Ubuntu's default, `timedatectl` shows `System clock synchronized: yes`). Logs carry wall-clock times.

## 2. Prepare the server

Log in over SSH with your admin account, then:

```bash
sudo apt update
sudo apt install -y python3 openssh-client git tmux
```

Create a dedicated user and allow its systemd user manager to run without an open login session (lingering). Without lingering, systemd stops the dashboard and all timers of that user when the last SSH session ends:

```bash
sudo adduser --disabled-password --gecos "" sshm
sudo loginctl enable-linger sshm
```

Switch to that user. `machinectl shell` gives a full login session with a working systemd user manager; plain `sudo -u` or `su` does not, and `systemctl --user` then fails:

```bash
sudo apt install -y systemd-container
sudo machinectl shell sshm@
```

(Alternative: give `sshm` your SSH public key in `/home/sshm/.ssh/authorized_keys` and log in as `ssh sshm@<server>`.)

Check, as `sshm`:

```bash
python3 --version          # 3.10 or later
ssh -V                     # OpenSSH 8.4 or later
systemctl --user is-system-running   # running (degraded is fine)
systemctl --version | head -1        # 256 or later: passphrase sealed
```

## 3. Get the tool

As `sshm`:

```bash
mkdir -p ~/tools && cd ~/tools
git clone https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python.git ssh-manager-Sophos-Firewall-py
cd ssh-manager-Sophos-Firewall-py
./sophos-ssh-manager --version
```

Keep it in a folder only `sshm` can write. No install step: the launcher finds `/usr/bin/python3` itself.

## 4. First start (interactive, once)

The first start needs you at the keyboard, over SSH is fine:

```bash
cd ~/tools/ssh-manager-Sophos-Firewall-py
./sophos-ssh-manager
```

It walks through:

1. **Key.** Creates an RSA 4096 key with a random passphrase. The passphrase is sealed (systemd 256+) or kept in an owner-only file; you never type it.
2. **Firewall setup.** Shows the public key. On every firewall, in the web admin:
   - *Administration > Device access > Public key authentication for admin*: add the public key.
   - *Administration > Device access > Local service ACL exception*: allow SSH from this server's IP address to the firewall, if SSH is not already allowed on that zone.
3. **First firewall.** Type its address. The tool shows the SHA256 fingerprints of the firewall's host keys and asks before pinning them. On a network path you trust (your own LAN or management VLAN) accepting is normal; otherwise compare with a fingerprint read on the firewall itself, over its local console or another trusted path, and enter it when asked. After pinning, a changed host key is reported and refused.

Then the dashboard opens. `[A]` adds more firewalls, `[K]` shows the public key again, `[H]` shows the setup guide, `[Q]` quits.

Many firewalls without the dashboard: `--add-firewall` with the fingerprint you verified pins without a prompt:

```bash
./sophos-ssh-manager --add-firewall 203.0.113.10 --name fw-berlin --trust SHA256:...
./sophos-ssh-manager --check
```

`--check` prints one line per firewall. `OK` and `Shell OK` mean key login and Advanced Shell work. `Denied` means the public key is missing on that firewall.

## 5. Option A: dashboard in tmux

### Start it by hand

```bash
tmux new-session -s sshm ~/tools/ssh-manager-Sophos-Firewall-py/sophos-ssh-manager
```

Detach with `Ctrl+b`, then `d`. The dashboard keeps running; log out. Attach later, as `sshm`:

```bash
tmux attach -t sshm
```

Only one dashboard runs per data folder; a second start is refused.

### Start it at boot

A systemd user service starts the dashboard in its own tmux server (socket `sshm`, apart from any tmux you use yourself) at boot. As `sshm`:

```bash
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/sshm-dashboard.service <<'EOF'
[Unit]
Description=SSH Manager for Sophos Firewall - dashboard in tmux
After=network-online.target

[Service]
Type=forking
WorkingDirectory=%h/tools/ssh-manager-Sophos-Firewall-py
ExecStart=/usr/bin/tmux -L sshm new-session -d -s sshm -x 160 -y 45 %h/tools/ssh-manager-Sophos-Firewall-py/sophos-ssh-manager
ExecStop=/usr/bin/tmux -L sshm kill-server

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now sshm-dashboard.service
```

Check and attach:

```bash
systemctl --user status sshm-dashboard.service   # active (running)
tmux -L sshm attach -t sshm
```

Notes:

- `[Q]` in the dashboard ends the service. Start it again with `systemctl --user start sshm-dashboard.service`.
- Run the first start (step 4) before enabling the service: onboarding needs you at the keyboard.
- Extra options go at the end of `ExecStart`, e.g. `--ssh-interval 900` for a full check every 15 minutes (default 2 hours). All options: `./sophos-ssh-manager --help`.
- The dashboard does not alert anyone. Read `~/.local/state/sophos-ssh-manager/logs/dashboard-history.log`, or add option B for alerts.

## 6. Option B: `--check` on a timer, with an alert

`--check` runs one full check and exits with code 1 if any firewall is not OK. A systemd timer runs it on a schedule; `OnFailure=` starts an alert service when it fails.

The alert script. This one only writes to the system log; replace the `logger` line with what you use (mail, a chat webhook, your monitoring system):

```bash
mkdir -p ~/bin
cat > ~/bin/sshm-alert <<'EOF'
#!/bin/sh
# Called by systemd when the firewall check fails. The check output is in the journal:
#   journalctl --user -u sshm-check.service -n 50
/usr/bin/logger -t sshm "Firewall check failed on $(hostname): one or more firewalls are not OK"
EOF
chmod 700 ~/bin/sshm-alert
```

The units:

```bash
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/sshm-check.service <<'EOF'
[Unit]
Description=SSH Manager for Sophos Firewall - check all firewalls
After=network-online.target
OnFailure=sshm-alert.service

[Service]
Type=oneshot
WorkingDirectory=%h/tools/ssh-manager-Sophos-Firewall-py
ExecStart=%h/tools/ssh-manager-Sophos-Firewall-py/sophos-ssh-manager --check
StandardInput=null
EOF

cat > ~/.config/systemd/user/sshm-alert.service <<'EOF'
[Unit]
Description=SSH Manager for Sophos Firewall - alert on failed check

[Service]
Type=oneshot
ExecStart=%h/bin/sshm-alert
EOF

cat > ~/.config/systemd/user/sshm-check.timer <<'EOF'
[Unit]
Description=SSH Manager for Sophos Firewall - check every 30 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=30min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now sshm-check.timer
```

Test it now, without waiting:

```bash
systemctl --user start sshm-check.service
journalctl --user -u sshm-check.service -n 20 --no-pager
systemctl --user list-timers sshm-check.timer
```

Notes:

- Every run logs in to every firewall. Every 30 minutes is a sensible minimum; with many firewalls, a round takes about 0.5 s per firewall ([scale.md](scale.md)).
- The check output, including firewall names and addresses, goes to your user journal. On Ubuntu, members of the `adm` and `systemd-journal` groups can read it. Add `StandardOutput=null` under `[Service]` if that is too much; then only the exit code reaches the alert.
- Options A and B can run side by side.

## 7. Files, updates, backups

As `sshm`:

| What | Where |
|---|---|
| Key, pinned host keys, firewall list | `~/.local/share/sophos-ssh-manager` |
| Dashboard history, fleet logs | `~/.local/state/sophos-ssh-manager/logs` |
| Fleet downloads | `~/.local/state/sophos-ssh-manager/transfer` |

Update:

```bash
cd ~/tools/ssh-manager-Sophos-Firewall-py
git pull --ff-only
systemctl --user restart sshm-dashboard.service   # if you use option A
```

Read the [changelog](../CHANGELOG.md) first: a new major version can change file formats.

Backups: the data folder holds the private key. A sealed passphrase works only on this machine for this user, so a copy of the data folder on another machine needs a new key (`--new-key` after removing the old `key` folder, then the new public key on every firewall). A backup of the whole VM restores everything, including the sealing secret: treat VM backups like the key itself.

## 8. Troubleshooting

| Message or symptom | Cause and fix |
|---|---|
| `The dashboard needs a terminal. For scripts use --check.` | Started without a terminal (cron, a plain service). Use tmux (option A) or `--check` (option B). |
| `Failed to connect to bus` / `No systemd user manager is running` | Switched user with `sudo -u` or `su`. Use `sudo machinectl shell sshm@` or log in as `sshm` over SSH, and check `loginctl show-user sshm -p Linger` says `yes`. |
| Dashboard or timer gone after logout | Lingering is off: `sudo loginctl enable-linger sshm`. |
| Warning about the passphrase in an owner-only file | systemd older than 256 (Ubuntu 24.04 and earlier). Works; for sealing, use Ubuntu 26.04 or Debian 13. |
| `No answer on TCP/22` | Network path or firewall ACL: allow SSH from this server in *Local service ACL exception*. |
| `Denied` | Public key not added on that firewall (*Public key authentication for admin*). |
| `HOST KEY CHANGED` | The firewall presents another host key (re-install, HA failover to the other node, or an attack). Verify on the firewall, then review with `[T]`. |
| `Permission denied` starting `./sophos-ssh-manager` | Executable bit lost on copy: `chmod +x sophos-ssh-manager`. |
| Refused because a folder is not owner-only | Something changed its permissions. Find out what first; do not just `chmod` it back. |

## Proxmox VE

A small VM on Proxmox VE is a good monitoring host: it runs all the time, and its snapshots and backups are easy. Use a **VM**, not an LXC container: sealing (`systemd-creds`), the systemd user manager and lingering are tested in a VM; in an unprivileged container they depend on the container's settings (untested; if sealing fails, the tool falls back to the owner-only file with a warning).

### Create the VM

In the web UI (*Create VM*):

| Tab | Setting |
|---|---|
| General | Name e.g. `sshm`, *Start at boot* on |
| OS | Ubuntu 26.04 Server ISO (upload it to the ISO storage first), Linux 6.x kernel |
| System | Machine `q35`, BIOS `OVMF (UEFI)`, add EFI disk; *Qemu Agent* on; optional *Add TPM* (v2.0) |
| Disks | 16 GB, VirtIO SCSI single, *Discard* on if the storage is thin |
| CPU | 1 to 2 cores, type `host` |
| Memory | 1024 to 2048 MB |
| Network | VirtIO, the bridge (and VLAN tag) that can reach the firewalls' management addresses |

Or on the Proxmox host shell; change the VM ID, storage names, bridge and ISO file name to yours:

```bash
qm create 210 --name sshm --ostype l26 --machine q35 --bios ovmf \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=1 \
  --tpmstate0 local-lvm:1,version=v2.0 \
  --cores 2 --cpu host --memory 2048 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:16,discard=on \
  --net0 virtio,bridge=vmbr0 \
  --ide2 local:iso/ubuntu-26.04-live-server-amd64.iso,media=cdrom \
  --boot 'order=scsi0;ide2' --agent enabled=1 --onboot 1
qm start 210
```

Leave out the `--tpmstate0` line if you do not want a virtual TPM.

### Install Ubuntu

Open the VM's console in the web UI and install Ubuntu Server: minimal install is enough, enable *Install OpenSSH server*, give it a fixed IP address (or a DHCP reservation). After the first boot, log in over SSH and add the guest agent:

```bash
sudo apt install -y qemu-guest-agent
sudo systemctl start qemu-guest-agent
```

Remove the ISO from the VM's CD drive (*Hardware > CD/DVD Drive > Do not use any media*). Then continue with [step 2](#2-prepare-the-server).

### Proxmox notes

- **Virtual TPM.** With a vTPM, `systemd-creds` binds the sealed passphrase to it as well as to the VM's host secret. Proxmox stores the TPM state as a disk of the VM, so a full VM backup still restores a working credential. It adds protection against someone copying only the VM's main disk, not against someone with the whole backup.
- **Backups and snapshots** contain the private key and everything needed to use it. Keep Proxmox Backup Server or `vzdump` targets as protected as the key; encrypt PBS backups.
- **Snapshot restore and clock jumps** are fine: check intervals run on a steady clock, so a restored snapshot neither holds nor rushes the checks.
- **Cloning** the VM clones the key and the sealing secret. For a second monitoring host, install a fresh VM and create a new key there instead, so each host has its own key you can revoke on the firewalls.
- **Network.** If the firewalls' management addresses are on a separate VLAN, set the VLAN tag on the VM's network device (*Hardware > Network Device > VLAN Tag*), and allow the VM's address in each firewall's *Local service ACL exception*.
