"""Text screens opened from the dashboard: onboarding, setup guide, public key, add / remove firewall,
host key review, row selection. Port of the "Interactive screens" section and the prompt helpers
(Read-Valid, Read-Choice, Read-YesNo, Write-Title, Wait-Enter).

Every host key pin is an admin decision here; nothing is trusted automatically.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from . import APP_NAME, clipboard, passstore
from .clock import steady
from .commands import find_duplicate, pin_and_check, scan_new_firewall, verify_fingerprint
from .fsguard import read_private_text
from .hostkeys import (
    get_host_keys,
    normalize_fingerprint,
    pin_additional,
    pin_replace,
    pinned_fingerprints,
    remove_firewall,
    unpinned_keys,
)
from .keymgr import KEY_LABEL, KeyInfo, new_manager_key
from .keys import HostKey, private_key_protection
from .scheduler import Row, Scheduler
from .session import Session
from .store import Firewall, format_host_port, is_ha_pair, load_firewalls
from .term import clean, paint
from .validate import (
    NAME_HINT,
    default_name,
    is_valid_host,
    is_valid_name,
    is_valid_port,
    split_host_port,
    target_host_problem,
)


@dataclass
class Context:
    session: Session
    store: passstore.PassStore
    timeout: int
    scheduler: Scheduler | None = None
    key_info: KeyInfo | None = None


# --- prompt helpers ---

def write_lines(color: str, *lines: str) -> None:
    for line in lines:
        print(paint(f"  {line}", color))


def write_title(text: str) -> None:
    print("\x1b[2J\x1b[H", end="")
    print(paint(f"\n  {APP_NAME} - {text}", "Cyan"))
    print(paint("  " + "=" * min(76, len(text) + len(APP_NAME) + 3), "DarkCyan"))
    print()


def read_valid(prompt: str, test: Callable[[str], bool], hint: str, default: str = "") -> str:
    """Re-asks until test accepts the trimmed input: a typo must not silently become the default or a cancel.
    Enter returns default ('' = cancel)."""
    while True:
        answer = input(f"{prompt}: ").strip()
        if not answer:
            return default
        if test(answer):
            return answer
        write_lines("Yellow", hint)


def read_choice(prompt: str, allowed: list[str], hint: str) -> str:
    return read_valid(prompt, lambda a: a in allowed, f"Invalid input. {hint}")


def read_yes_no(question: str, default: bool = False) -> bool:
    answer = read_valid(
        f"{question} {'[Y/n]' if default else '[y/N]'}",
        lambda a: a.lower() in ("y", "yes", "j", "ja", "n", "no", "nein"),
        "Please answer y or n (Enter = default).",
    )
    return answer.lower()[0] in "yj" if answer else default


def wait_enter(text: str = "Press Enter to continue") -> None:
    input(f"  {text}")


# --- key screens ---

def show_public_key(ctx: Context) -> None:
    info = ctx.key_info
    if info is None:
        return
    write_title("Public key for your firewalls")
    write_lines("White", "Paste this ONE line into each firewall:",
                "Administration > Device access > Public key authentication for admin > Authorized keys", "")
    print(paint(info.line, "Green"))
    write_lines("Gray", "", f"Type        : {info.label}", f"Fingerprint : {info.fingerprint}",
                f"Comment     : {clean(info.comment)}", "")
    write_lines("DarkGray", "This is the PUBLIC half only. The private key never leaves this machine and is",
                f"stored encrypted (AES-256/bcrypt, passphrase in the {ctx.store.description}).", "")
    if clipboard.available() and read_yes_no("  Copy public key to clipboard?", True):
        if clipboard.copy(info.line):
            write_lines("Green", "Copied.")
        else:
            write_lines("Yellow", "Could not copy. Select the line above and copy it.")
    wait_enter()


def show_firewall_guide() -> None:
    write_title("Step 2 of 3: Prepare each firewall")
    write_lines("White", 'Do this in the web admin of every firewall (as the default "admin"):', "")
    write_lines("Cyan", "A) Add the public key")
    write_lines("Gray",
                "   Administration > Device access > Public key authentication for admin",
                '   - Turn on "Enable authentication"',
                '   - Paste the key line under "Authorized keys", click +, then Apply',
                "")
    write_lines("Cyan", "B) Allow SSH only from this computer")
    write_lines("Gray",
                "   Administration > Device access > Local service ACL exception rule > Add",
                "   - Rule name        : e.g. SSH-Manager",
                "   - Source zone      : zone this computer connects from (WAN, LAN or VPN)",
                "   - Source network   : IP host of this computer (FQDN/DDNS host if the IP changes)",
                "   - Destination host : firewall interface IP you connect to",
                "   - Services         : SSH          Action: Accept",
                "   This only adds access for this computer. It cannot lock you out.")
    write_lines("Yellow", "   Do NOT tick SSH for the whole WAN zone in the Device access matrix.", "")
    write_lines("Gray", "Many firewalls: Sophos Central firewall groups can roll out key and rule.",
                "HA cluster: add the cluster address once. After a failover press [T] once.", "")
    write_lines("DarkGray", 'On the firewall the tool only logs in, runs "uptime" in the Advanced Shell',
                "and exits - unless you start the fleet command [X] yourself.", "")
    wait_enter()


def start_onboarding(ctx: Context) -> None:
    paths = ctx.session.paths
    write_title("How it works")
    write_lines("Gray",
                "This tool MONITORS your Sophos Firewalls over SSH. It never changes anything.",
                "For every firewall it checks:",
                "  1. Reachable on TCP/22?               (no login)",
                "  2. Host key same as the pinned one?   (detects man-in-the-middle)",
                "  3. Key login as admin works?          (public key on the firewall?)",
                "  4. Advanced Shell + uptime works?     (console really usable?)",
                "Problems are shown on top, with the most likely reason.",
                "Each full check is a normal admin login and shows in the firewall's admin log.",
                "",
                f"Your key is encrypted. Only this user on this computer can use it ({ctx.store.description}).",
                f"Details: SECURITY.md.   Data folder: {paths.root}",
                "")
    wait_enter()
    if ctx.key_info is None:
        write_title("Step 1 of 3: Generate the SSH key")
        write_lines("White", f"Key: {KEY_LABEL}, encrypted, passphrase in the {ctx.store.description}.", "")
        wait_enter("Press Enter to generate the key")
        write_lines("DarkGray", "Generating key ...")
        ctx.key_info = new_manager_key(paths, ctx.store)
        prot = private_key_protection(read_private_text(paths.key) or "")
        detail = f" ({prot.cipher}, {prot.kdf})" if prot else ""
        write_lines("Green", f"Key created. Encryption verified{detail}.", "")
        wait_enter()
    show_public_key(ctx)
    show_firewall_guide()
    write_title("Step 3 of 3: Add firewalls")
    write_lines("Gray", "Add each firewall by internal IP, external IP or FQDN.",
                "Tip: add it the first time over your LAN, so nobody in between can fake it.", "")
    if read_yes_no("  Add a firewall now?", True):
        add_firewall_interactive(ctx)


# --- host keys ---

def write_host_keys(keys: list[HostKey], pinned_fps: set[str]) -> None:
    for k in keys:
        new = k.fingerprint not in pinned_fps
        tag = "NEW" if new else "already pinned"
        print(paint(f"    {k.type:<22} {k.fingerprint}  [{tag}]", "Yellow" if new else "Green"))


def fingerprint_out_of_band(keys: list[HostKey]) -> bool:
    """Optional check against a fingerprint read on the device itself (local console / other trusted path).
    Keys read here come over the same network path an attacker would sit on. False only on mismatch."""
    entered = read_valid(
        "  Fingerprint from the firewall (SHA256:...). Enter = skip (normal when adding over your LAN)",
        lambda a: normalize_fingerprint(a) is not None,
        "Not a SHA256 fingerprint (43 base64 characters after SHA256:). Try again or Enter to skip.",
    )
    return not entered or verify_fingerprint(keys, normalize_fingerprint(entered) or "", write_lines)


def add_firewall_interactive(ctx: Context) -> None:
    write_title("Add firewall")

    def valid(text: str) -> bool:
        h, p = split_host_port(text)
        return is_valid_host(h) and is_valid_port(p) and target_host_problem(h) is None

    entered = read_valid("  IP or FQDN (optional :port, IPv6 as [addr]:port)", valid,
                         "Invalid host or port. Allowed: IPv4, IPv6, DNS name of one device (not 0.0.0.0, ::, "
                         "broadcast or multicast). Try again or Enter to cancel.")
    if not entered:
        return
    host, port = split_host_port(entered)
    firewalls = load_firewalls(ctx.session.paths)
    dup = find_duplicate(firewalls, host, port)
    if dup:
        write_lines("Yellow", f"This firewall is already in the list as '{clean(dup.name)}'.")
        wait_enter()
        return
    name = read_valid(f"  Display name [{host}]", is_valid_name, NAME_HINT, default_name(host))
    fw = Firewall.new(name, host, port)
    keys = scan_new_firewall(ctx.session, fw, firewalls, ctx.timeout, write_lines, " (guide: [H])")
    if keys is None or not fingerprint_out_of_band(keys):
        wait_enter()
        return
    if not read_yes_no(f"  Trust and pin this host key for {host}?", False):
        print("  Not added.")
        wait_enter()
        return
    res, event = pin_and_check(ctx.session, fw, keys, ctx.timeout, write_lines)
    color = {"OK": "Green", "WARN": "Yellow", "FAIL": "Red"}.get(res.status, "DarkGray")
    write_lines(color, *[x for x in (f"Result: {res.status} / {res.ssh}", res.uptime, clean(res.reason)) if x])
    if res.ssh == "Denied":
        write_lines("Yellow", "-> Add the public key on the firewall ([K] shows it). "
                    "The dashboard will turn green once it works.")
    if res.ha_role or res.ha_node:
        state = f" ({res.ha_state})" if res.ha_state else ""
        write_lines("Cyan", "", f"HA cluster detected: {format_ha(fw)}{state}.",
                    "After a failover press [T] once to trust the second node.")
    if event:
        write_lines("Yellow", event)
    wait_enter()


def format_ha(fw: Firewall, state: str | None = None) -> str:
    if not fw.ha_role:
        return "-"
    s = state if state and state != "Active" else fw.ha_role  # e.g. "Node2 Standalone"
    return f"{fw.ha_node} {s}" if fw.ha_node else s


def select_dashboard_row(ctx: Context, title: str, verb: str, fmt: Callable[[Row], None]) -> Row | None:
    """Lists every row by its dashboard number, all pages, and asks for a number. None = cancelled."""
    if ctx.scheduler is None:
        return None
    rows = sorted((r for r in ctx.scheduler.rows.values() if r.index > 0), key=lambda r: r.index)
    if not rows:
        return None
    write_title(title)
    for r in rows:
        fmt(r)
    print()
    n = read_choice(f"  Number to {verb} (Enter = cancel)", [str(r.index) for r in rows],
                    "Enter a listed number, or Enter to cancel.")
    return next((r for r in rows if str(r.index) == n), None)


def approve_host_key_interactive(ctx: Context) -> None:
    """Review a changed/unknown host key and pin it - never automatic, always admin decision."""
    paths = ctx.session.paths

    def fmt(r: Row) -> None:
        flags = {"Unpinned": "<- not pinned", "KEY-CHG!": "<- host key changed", "HA-Key?": "<- host key changed"}
        flag = flags.get(r.ssh, "")
        line = (f"   {r.index:>3}  {clean(r.fw.name)[:20]:<20} {format_host_port(r.fw)[:24]:<24} "
                f"HA: {format_ha(r.fw)[:15]:<15} keys pinned: {len(r.fw.host_keys)}  {flag}")
        print(paint(line, "Yellow" if flag else "Gray"))

    row = select_dashboard_row(ctx, "Review changed host key", "review", fmt)
    if row is None:
        return
    fw = row.fw
    write_lines("DarkGray", "Reading the host key the firewall presents now ...")
    scan = get_host_keys(fw, paths, ctx.timeout, ctx.session.algos)
    if not scan.keys:
        write_lines("Red", f"Could not read a host key - firewall offline or SSH not allowed from this computer. "
                    f"{clean(scan.error)}")
        wait_enter()
        return
    pinned = list(fw.host_keys)
    print(paint("\n  Pinned (trusted) host keys:", "White"))
    for k in pinned:
        note = f"  ({clean(k.get('Note'))}, {clean(k.get('Added'))})" if k.get("Note") else ""
        print(f"    {clean(k.get('Type')):<22} {clean(k.get('Fingerprint'))}{note}")
    print(paint("  Presented now:", "White"))
    write_host_keys(scan.keys, pinned_fingerprints(fw))
    new = unpinned_keys(fw, scan.keys)
    if not new:
        write_lines("Green", "", "The presented key is already trusted. Nothing to do.")
        row.next_ssh = steady()
        wait_enter()
        return
    print()
    ha_pair = is_ha_pair(fw)
    if ha_pair:
        write_lines("Cyan", f"This firewall was an HA cluster before (last: {format_ha(fw)}, {fw.ha_seen}).",
                    "After a failover the other node answers with its own host key.")
        write_lines("Yellow", "A man-in-the-middle looks the same from here. Confirm the failover first:",
                    "web admin > System services > High availability (or Sophos Central).")
        write_lines("Cyan", "If it really happened: [1] keeps the old key and adds this one.")
    else:
        write_lines("Red",
                    "WARNING: no HA cluster was ever seen on this firewall.",
                    "An unexpected host key change can mean a man-in-the-middle attack. Legit causes:",
                    "firmware re-install, factory reset, device replacement (RMA), or an HA pair not yet",
                    "detected. Check on the firewall itself (or ask its admin) BEFORE accepting.")
    write_lines("Gray", "", " [1] Add as additional trusted key (HA pair: both nodes trusted)",
                " [2] Replace all pinned keys (device replaced / reset)",
                " [Enter] Cancel - keep refusing the new key (choose this if unsure)")
    choice = read_choice("  Choice", ["1", "2"], "Enter 1 or 2, or Enter to cancel.")
    if not choice:
        return
    if not fingerprint_out_of_band(new):
        wait_enter()
        return
    if not read_yes_no(f"  Confirm: trust the NEW host key for '{clean(fw.name)}'?", False):
        return
    if choice == "1":
        pin_additional(paths, fw, new)
    else:
        pin_replace(paths, fw, scan.keys)
    row.next_ssh, row.net_down = steady(), False
    write_lines("Green", f"Pinned. '{clean(fw.name)}' now trusts {len(fw.host_keys)} host key(s). Rechecking.")
    wait_enter()


def remove_firewall_interactive(ctx: Context) -> None:
    def fmt(r: Row) -> None:
        print(f"   {r.index:>3}  {clean(r.fw.name)[:20]:<20} {format_host_port(r.fw)}")

    row = select_dashboard_row(ctx, "Remove firewall", "remove", fmt)
    if row is None or not read_yes_no(f"  Remove '{clean(row.fw.name)}' and its pinned host key?", False):
        return
    remove_firewall(ctx.session.paths, row.fw)
    write_lines("Green",
                "Removed. If the firewall is no longer used, also delete the public key and ACL rule on it.")
    wait_enter()

