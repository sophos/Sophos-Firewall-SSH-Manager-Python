"""Command line: ./sophos-ssh-manager starts the dashboard (onboarding first if there is no key yet).
Commands without the dashboard, e.g. for scripts: --new-key, --add-firewall, --check.
Reached only through __main__, after its platform check: this module imports POSIX-only modules.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
from collections.abc import Callable
from pathlib import Path
from types import FrameType

from . import APP_NAME, __version__, askpass, commands, fleetui, passstore
from .dashboard import Dashboard
from .engine import kill_all_sessions
from .errors import ToolError
from .keymgr import KEY_LABEL, PUB_TYPE, check_key_health, key_present, new_manager_key, public_key_info
from .lock import DashboardLock
from .paths import Paths, default_data_dir, default_log_dir, default_transfer_dir
from .scheduler import Config
from .screens import Context, read_yes_no, show_public_key, start_onboarding, write_lines
from .session import Session, initialize_session
from .store import load_firewalls
from .term import clean
from .validate import is_guid
from .winimport import import_windows


def _ranged(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be {low} to {high}")
        return value

    return parse


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sophos-ssh-manager", description=f"{APP_NAME}. Without options: the dashboard.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--data-path", metavar="DIR", help=f"key, pinned host keys, firewall list (default: {default_data_dir()})"
    )
    d = Config()
    p.add_argument("--probe-interval", type=_ranged(5, 86400), default=d.probe_interval, metavar="SEC",
                   help="DNS + TCP probe interval, no login (default 7200)")
    p.add_argument("--ssh-interval", type=_ranged(15, 86400), default=d.ssh_interval, metavar="SEC",
                   help="full check interval: key login + Advanced Shell + uptime (default 7200)")
    p.add_argument("--ha-rescan", type=_ranged(30, 3600), default=d.ha_rescan, metavar="SEC",
                   help="full check interval while an HA cluster runs Standalone (default 180)")
    p.add_argument("--ha-give-up", type=_ranged(60, 86400), default=d.ha_give_up, metavar="SEC",
                   help="how long to wait for the HA peer before flagging Standalone as WARN (default 900)")
    p.add_argument("--max-parallel", type=_ranged(1, 32), default=d.max_parallel, metavar="N",
                   help="maximum parallel checks (default 8)")
    p.add_argument("--timeout", type=_ranged(3, 60), default=d.timeout, metavar="SEC",
                   help="network timeout per step (default 10)")
    fl = p.add_argument_group("fleet command (EXPERIMENTAL; also [X] on the dashboard)")
    fl.add_argument("--fleet", action="store_true", help="open the fleet command screen without the dashboard")
    fl.add_argument("--dry-run", action="store_true", help="with --fleet: no SSH session, every command only shows "
                    "what a real run would do")
    fl.add_argument("--command-timeout", type=_ranged(5, 3600), default=60, metavar="SEC",
                    help="maximum run time of the command per firewall (default 60)")
    fl.add_argument("--log-path", metavar="DIR",
                    help=f"fleet command logs and the dashboard history (default: {default_log_dir()})")
    fl.add_argument("--transfer-path", metavar="DIR",
                    help=f"downloaded files, one folder per firewall (default: {default_transfer_dir()})")
    fl.add_argument("--transfer-timeout", type=_ranged(10, 86400), default=600, metavar="SEC",
                    help="maximum time of one file download per firewall (default 600)")
    fl.add_argument("--max-download-mb", type=_ranged(1, 102400), default=2048, metavar="MB",
                    help="largest file a download accepts per firewall (default 2048)")
    fl.add_argument("--run-job", metavar="ID", help=argparse.SUPPRESS)  # set only by the job's launchd / systemd entry
    cmds = p.add_argument_group("commands without the dashboard")
    cmd = cmds.add_mutually_exclusive_group()
    cmd.add_argument("--new-key", action="store_true", help=f"create the {KEY_LABEL} key if there is none yet")
    cmd.add_argument(
        "--add-firewall", metavar="HOST[:PORT]", help="add a firewall and pin its host key after confirmation"
    )
    cmd.add_argument("--check", action="store_true", help="run one full check of every firewall and print the result")
    cmd.add_argument("--import-windows", metavar="DIR",
                     help="import firewalls.json and pinned known_hosts from a copy of the Windows data folder")
    cmds.add_argument("--name", help="display name for --add-firewall (default: the host)")
    cmds.add_argument("--trust", metavar="SHA256:...", help="pin without a prompt if the firewall presents this key")
    return p


def _end_on_signal(signum: int, frame: FrameType | None) -> None:
    # Terminal closed (SIGHUP) or killed: end every ssh session first, none may outlive the tool.
    kill_all_sessions()
    sys.exit(128 + signum)


def main(argv: list[str] | None = None) -> int:
    # ssh / ssh-keygen run the launcher as $SSH_ASKPASS with the prompt as the only argument.
    if askpass.is_askpass_call():
        return askpass.main(sys.argv[1:] if argv is None else argv)

    args = _parser().parse_args(argv)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, _end_on_signal)
    try:
        session = initialize_session(Paths.under(args.data_path or default_data_dir()))
        store = passstore.for_paths(session.paths)
        # Here, not in askpass: one move per start, before any ssh or ssh-keygen call needs the passphrase.
        moved = store.upgrade()
        if moved:
            session.notices.append(moved)
        if store.warning:
            session.notices.append(store.warning)
        if args.run_job:
            return _run_job(args, session, store)
        if args.new_key or args.add_firewall or args.check or args.import_windows:
            return _command(args, session, store)
        if args.dry_run and not args.fleet:
            raise ToolError("--dry-run belongs to --fleet. On the dashboard, [X] asks for it.")
        return _dashboard(args, session, store)
    except (ToolError, OSError) as e:
        print(f"sophos-ssh-manager: {clean(e)}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130
    finally:
        kill_all_sessions()


def _dashboard(args: argparse.Namespace, session: Session, store: passstore.PassStore) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ToolError("The dashboard needs a terminal. For scripts use --check.")
    paths = session.paths
    cfg = Config(args.probe_interval, args.ssh_interval, args.ha_rescan, args.ha_give_up, args.max_parallel,
                 args.timeout)
    ctx = Context(session, store, cfg.timeout)
    with DashboardLock(paths):
        # The tool uses RSA keys: offer an RSA replacement for any other key type (e.g. one placed by hand).
        if key_present(paths, store) and (old := public_key_info(paths).type) != PUB_TYPE:
            write_lines("Yellow", f"The existing key is '{old}'. Sophos Firewall needs an RSA key; the new key must "
                        "then be added to every firewall.")
            if not read_yes_no("  Replace it with a new RSA 4096 key now (the old key is deleted)?", True):
                raise ToolError("An RSA key is required. Nothing changed.")
            ctx.key_info = new_manager_key(paths, store)
            write_lines("Green", "New RSA key created. Add the new public key to every firewall, remove the old one.")
            show_public_key(ctx)
        if not key_present(paths, store):
            start_onboarding(ctx)
        if not key_present(paths, store):
            raise ToolError("No key available. Run the tool again to start onboarding.")
        write_lines("DarkGray", "Verifying key ...")
        ctx.key_info = check_key_health(paths, store)
        fleet = _fleet_config(args, args.dry_run)
        if args.fleet:
            fleetui.start_standalone(ctx, fleet)
            return 0
        dashboard = Dashboard(ctx, cfg, session.notices, fleet)
        dashboard.run()
    print(f"{APP_NAME} stopped.")
    if dashboard.history:
        print(f"  History of status changes: {dashboard.history.path}")
    return 0


def _fleet_config(args: argparse.Namespace, dry_run: bool = False) -> fleetui.FleetConfig:
    log_dir = Paths.under(args.log_path).root if args.log_path else default_log_dir()
    transfer_dir = Path(os.path.abspath(args.transfer_path)) if args.transfer_path else default_transfer_dir()
    return fleetui.FleetConfig(args.max_parallel, args.timeout, args.command_timeout, log_dir, dry_run,
                               transfer_dir, args.transfer_timeout, args.max_download_mb)


def _run_job(args: argparse.Namespace, session: Session, store: passstore.PassStore) -> int:
    """Unattended scheduled run: never prompts. Errors go to stderr (the job's error log) and the job file."""
    if not is_guid(args.run_job):
        raise ToolError("--run-job needs a job Id.")
    return fleetui.run_scheduled_job(Context(session, store, args.timeout), _fleet_config(args), args.run_job)


def _command(args: argparse.Namespace, session: Session, store: passstore.PassStore) -> int:
    paths = session.paths
    created = None
    if not key_present(paths, store):
        if not args.new_key:
            raise ToolError("No key yet. Start the dashboard (./sophos-ssh-manager) or run --new-key first.")
        print(f"  Generating {KEY_LABEL} key ...")
        created = new_manager_key(paths, store)
    elif args.new_key:
        raise ToolError("A key already exists. Delete it only on purpose: every firewall then needs the new key.")
    info = check_key_health(paths, store)
    if info.type != PUB_TYPE:
        session.notices.append(f"The key is '{info.type}'. Sophos Firewall needs an RSA key.")

    print(f"{APP_NAME} {__version__}")
    for notice in session.notices:
        print(f"  ! {notice}")
    major, minor = session.ssh_version
    print(f"  Data folder:  {paths.root} (owner-only)")
    print(f"  OpenSSH:      {major}.{minor}")
    print(f"  Key:          {info.label} {info.fingerprint}, encrypted, passphrase in the {store.description}")
    print(f"  Firewalls:    {len(load_firewalls(paths))}\n")
    if created:
        print("  Public key - paste this ONE line into each firewall:")
        print("  Administration > Device access > Public key authentication for admin > Authorized keys\n")
        print(created.line + "\n")
    if args.import_windows:
        report = import_windows(Paths.under(args.import_windows).root, paths)
        for name in report.imported:
            print(f"  imported  {clean(name)}" + ("   (no usable pinned host key: review with [T])"
                                           if name in report.unpinned else ""))
        for line in report.skipped:
            print(f"  skipped   {clean(line)}")
        if report.imported:
            print("\n  The Windows key cannot move (DPAPI). Add this computer's public key to every imported firewall")
            print("  (Administration > Device access > Public key authentication for admin):\n")
            print(info.line + "\n")
        return 0
    if args.add_firewall:
        return commands.add_firewall(session, args.add_firewall, args.name, args.trust, args.timeout)
    if args.check:
        return commands.check_all(session, args.timeout)
    return 0
