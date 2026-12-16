"""Fleet file download: Pester cases of the Windows repo (names, folders, free paths, plan), the stage and clean-up
lines in the real /bin/sh, and the worker against the fake SFOS console and a fake scp."""

import contextlib
import hashlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from sophos_ssh_manager.engine import SshSession, start_helper
from sophos_ssh_manager.fleet import MAX_OUTPUT, ExecResult, Live, firewall_log_lines, run_state
from sophos_ssh_manager.store import Firewall
from sophos_ssh_manager.transfer import (
    clean_line,
    format_size,
    free_file_path,
    init_transfer_dir,
    is_transfer_name,
    run_download,
    stage_line,
    transfer_folder_name,
    transfer_plan,
)

HERE = Path(__file__).resolve().parent
FAKE = str(HERE / "fake_sfos.py")
FAKE_SCP = str(HERE / "fake_scp.py")
STAMP = "20261127-150000"


def fw(name: str, host: str = "10.0.0.1", fw_id: str | None = None) -> Firewall:
    return Firewall(fw_id, name, host, 22) if fw_id else Firewall.new(name, host, 22)


class NameTests(unittest.TestCase):
    def test_accepts(self) -> None:
        for n in ["capture.pcap", "a", "x-1_2.tar.gz", ".profile", "-rf", "a" * 128,
                  "access_server.log-20261127_021126.gz"]:
            with self.subTest(n=n):
                self.assertTrue(is_transfer_name(n))

    def test_rejects(self) -> None:
        cases = ["", ".", "..", "../etc/passwd", "a/b", "a\\b", "*", "a?.log", "a b", "a;rm -rf x", "$(id)", "file.",
                 "CON", "nul.txt", "com1", "a" * 129, "a\n", "caf\u00e9", "\uff41"]
        for n in cases:
            with self.subTest(n=n):
                self.assertFalse(is_transfer_name(n))

    def test_folder_names(self) -> None:
        cases = [("FW Berlin", "FW Berlin"), ("fw01.example.com", "fw01.example.com"), ("a/b:c*d", "a_b_c_d"),
                 ("..", "10.0.0.1"), (" . ", "10.0.0.1"), ("CON", "_CON"), ("aux.lab", "_aux.lab"),
                 ("x" * 70, "x" * 64)]
        for name, want in cases:
            with self.subTest(name=name):
                self.assertEqual(transfer_folder_name(fw(name)), want)
        self.assertEqual(transfer_folder_name(fw("", "2001:db8::1")), "2001_db8__1")

    def test_format_size(self) -> None:
        self.assertEqual(format_size(512), "512 bytes")
        self.assertEqual(format_size(1536), "1.5 KB")
        self.assertEqual(format_size(2048 << 20), "2,048.0 MB")


class PathTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_free_file_path(self) -> None:
        d = self.dir
        self.assertEqual(free_file_path(d, "a.pcap", STAMP), d / "a.pcap")
        (d / "a.pcap").write_text("x")
        self.assertEqual(free_file_path(d, "a.pcap", STAMP), d / f"a-{STAMP}.pcap")
        (d / f"a-{STAMP}.pcap").write_text("x")
        self.assertEqual(free_file_path(d, "a.pcap", STAMP), d / f"a-{STAMP}-2.pcap")
        (d / ".profile").write_text("x")
        self.assertEqual(free_file_path(d, ".profile", STAMP), d / f".profile-{STAMP}")
        (d / "link").symlink_to(d / "missing")  # a dangling link is taken too
        self.assertEqual(free_file_path(d, "link", STAMP), d / f"link-{STAMP}")

    def test_plan(self) -> None:
        a = fw("FW-A", fw_id="aaaaaaaa-0000-0000-0000-000000000001")
        b = fw("FW-B", "10.0.0.2", "bbbbbbbb-0000-0000-0000-000000000002")
        plan = transfer_plan([a, b], "x.log", STAMP, self.dir)
        self.assertEqual([p.dest for p in plan], [self.dir / "FW-A" / "x.log", self.dir / "FW-B" / "x.log"])
        # Same folder by case: macOS file systems would merge them.
        a2 = fw("Lab FW", fw_id="aaaaaaaa-0000-0000-0000-000000000001")
        b2 = fw("lab fw", "10.0.0.2", "bbbbbbbb-0000-0000-0000-000000000002")
        plan = transfer_plan([a2, b2], "x.log", STAMP, self.dir)
        self.assertEqual([p.folder.name for p in plan], ["Lab FW_aaaaaaaa", "lab fw_bbbbbbbb"])

    def test_init_transfer_dir_repairs(self) -> None:
        d = self.dir / "transfer"
        self.assertIsNone(init_transfer_dir(d))
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        os.chmod(d, 0o755)
        self.assertIn("now restricted to you", init_transfer_dir(d) or "")


class ShellLineTests(unittest.TestCase):
    """The lines that run in the firewall's Advanced Shell, here in the local /bin/sh."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src = Path(tmp.name) / "a.log"
        self.src.write_bytes(b"hello\n" * 100)
        self.src.chmod(0o644)
        self.stage = "ssm-xfer-test" + uuid.uuid4().hex[:8]
        self.addCleanup(Path(f"/tmp/{self.stage}").unlink, missing_ok=True)

    def sh(self, line: str, free_kb: int = 16_000_000, mem: tuple[int, int] | None = (8_000_000, 4_000_000)) -> str:
        """df of /tmp and /proc/meminfo replaced: the host's /tmp may be a small tmpfs, macOS has no /proc.
        mem: (MemTotal, MemAvailable) in KB, None = no meminfo file."""
        df = f"printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nnone 1 0 {free_kb} 0%% /tmp\\n'"
        meminfo = self.src.with_name("meminfo")
        if mem:
            meminfo.write_text(f"MemTotal:       {mem[0]} kB\nMemFree:         100 kB\nMemAvailable:   {mem[1]} kB\n")
        else:
            meminfo.unlink(missing_ok=True)
        if line.startswith("f="):
            self.assertIn("df -Pk /tmp", line)
            self.assertIn("/proc/meminfo", line)
        line = line.replace("df -Pk /tmp", df).replace("/proc/meminfo", str(meminfo))
        return subprocess.run(["/bin/sh", "-c", line], capture_output=True, text=True, check=True).stdout

    def test_real_df_output_is_parsed(self) -> None:
        # The same pipe on the real df: prints a number of free KB.
        out = self.sh("df -Pk /tmp | { read -r x; read -r x x x a x; echo \"$a\"; }")
        self.assertRegex(out, r"^\d+\n$")

    def test_copy_private_then_clean(self) -> None:
        self.assertEqual(self.sh(stage_line(str(self.src), self.stage, 1 << 20, "tok")), "SSM_STAGE_2_tok ok\n")
        copy = Path(f"/tmp/{self.stage}")
        self.assertEqual(copy.read_bytes(), self.src.read_bytes())
        self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o640)
        self.assertEqual(self.sh(clean_line(self.stage, "tok")), "SSM_CLEAN_2_tok\n")
        self.assertFalse(copy.exists())

    def test_refusals(self) -> None:
        self.assertEqual(self.sh(stage_line(str(self.src) + "x", self.stage, 1 << 20, "t")), "SSM_STAGE_2_t missing\n")
        self.assertEqual(self.sh(stage_line(str(self.src), self.stage, 599, "t")), "SSM_STAGE_2_t toobig\n")
        # 600 bytes = 0 KB + 512 MB reserve must stay free.
        self.assertEqual(self.sh(stage_line(str(self.src), self.stage, 1 << 20, "t"), 524287),
                         "SSM_STAGE_2_t nospace\n")
        self.assertEqual(self.sh(stage_line(str(self.src), self.stage, 1 << 20, "t"), 524288), "SSM_STAGE_2_t ok\n")
        Path(f"/tmp/{self.stage}").unlink()

    def test_size_comes_from_stat(self) -> None:
        # A stat that reports more than the file holds decides: the size is asked, not read from the file.
        line = stage_line(str(self.src), self.stage, 650, "t")
        self.assertEqual(self.sh("stat() { echo 700; }; " + line), "SSM_STAGE_2_t toobig\n")
        self.assertEqual(self.sh("stat() { echo 650; }; " + line), "SSM_STAGE_2_t ok\n")
        Path(f"/tmp/{self.stage}").unlink()

    def test_wc_when_stat_fails_or_prints_no_number(self) -> None:
        # Busybox without the stat applet, BSD stat (no -c), or odd output: the size from wc -c, as before.
        for fake in ("stat() { return 1; }; ", "stat() { echo x; }; ", "stat() { :; }; ", "stat() { echo -1; }; "):
            with self.subTest(fake=fake):
                self.assertEqual(self.sh(fake + stage_line(str(self.src), self.stage, 599, "t")),
                                 "SSM_STAGE_2_t toobig\n")
                self.assertEqual(self.sh(fake + stage_line(str(self.src), self.stage, 600, "t")), "SSM_STAGE_2_t ok\n")
                Path(f"/tmp/{self.stage}").unlink()

    def test_symlink_counts_with_the_target_size(self) -> None:
        # [ -f ] and cp follow the link: a 600-byte file behind a short link is still 600 bytes.
        link = self.src.with_name("link.log")
        link.symlink_to(self.src)
        self.assertEqual(self.sh(stage_line(str(link), self.stage, 599, "t")), "SSM_STAGE_2_t toobig\n")
        self.assertEqual(self.sh(stage_line(str(link), self.stage, 600, "t")), "SSM_STAGE_2_t ok\n")
        Path(f"/tmp/{self.stage}").unlink()

    def test_memory_reserve(self) -> None:
        # 600 bytes = 0 KB copy; 20% of 10,000,000 KB total must stay available.
        line = stage_line(str(self.src), self.stage, 1 << 20, "t")
        self.assertEqual(self.sh(line, mem=(10_000_000, 1_999_999)), "SSM_STAGE_2_t nomem\n")
        self.assertFalse(Path(f"/tmp/{self.stage}").exists())
        self.assertEqual(self.sh(line, mem=(10_000_000, 2_000_000)), "SSM_STAGE_2_t ok\n")
        Path(f"/tmp/{self.stage}").unlink()
        # The copy itself counts: 100 KB more than the reserve leaves.
        self.src.write_bytes(b"x" * 102_400)
        self.assertEqual(self.sh(line, mem=(10_000_000, 2_000_099)), "SSM_STAGE_2_t nomem\n")
        self.assertEqual(self.sh(line, mem=(10_000_000, 2_000_100)), "SSM_STAGE_2_t ok\n")
        Path(f"/tmp/{self.stage}").unlink()
        # No meminfo (or no MemAvailable line): no memory check, like a missing df number.
        self.assertEqual(self.sh(line, mem=None), "SSM_STAGE_2_t ok\n")

    def test_echo_never_looks_like_the_marker(self) -> None:
        # The terminal echoes the sent line: only the shell's own output may match.
        self.assertNotIn("SSM_STAGE_2_", stage_line("/log/a", self.stage, 1, "t"))
        self.assertNotIn("SSM_CLEAN_2_", clean_line(self.stage, "t"))


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fs = self.root / "fw"
        (self.fs / "log").mkdir(parents=True)
        (self.fs / "tmp").mkdir()
        self.addCleanup(os.chmod, self.fs / "tmp", 0o755)
        self.content = os.urandom(300_000)
        (self.fs / "log" / "a.log").write_bytes(self.content)
        self.out = self.root / "out"
        self.out.mkdir(mode=0o700)
        self.sent = self.root / "sent.log"
        self.sent.touch()

    def run_dl(self, name: str = "a.log", scenario: str = "ha", scp_mode: str = "ok", max_bytes: int = 1 << 20,
               live: Live | None = None, transfer_timeout: int = 20) -> ExecResult:
        live = live or Live()

        def opener(on_text):  # type: ignore[no-untyped-def]
            return SshSession(sys.executable, ["-I", FAKE, scenario, str(self.sent), str(self.fs)],
                              max_text=MAX_OUTPUT, on_text=on_text)

        def scp(remote: str, local: Path) -> "subprocess.Popen[bytes]":
            return start_helper(sys.executable, ["-I", FAKE_SCP, str(self.fs), scp_mode, "--", f"fw:{remote}",
                                                 str(local)])

        return run_download(f"/log/{name}", self.out / name, opener, scp, 3, transfer_timeout, max_bytes, live)

    def assert_clean(self) -> None:
        self.assertEqual(list((self.fs / "tmp").iterdir()), [], "stage left on the firewall")
        self.assertEqual([p.name for p in self.out.glob("*.part")], [], "partial file left")

    def test_ok(self) -> None:
        r = self.run_dl()
        self.assertEqual((r.status, run_state(r)), ("OK", "OK"), r.reason)
        dest = self.out / "a.log"
        self.assertEqual(dest.read_bytes(), self.content)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        self.assertEqual((r.file, r.size, r.sha256), (str(dest), 300_000, hashlib.sha256(self.content).hexdigest()))
        self.assertEqual(r.output, f"saved a.log  (293.0 KB, SHA-256 {r.sha256[:16]}...)")  # type: ignore[index]
        self.assertEqual(r.header.get("firmware"), "SFOS 23.0.0 GA-Build371")
        self.assert_clean()
        lines = self.sent.read_text().splitlines()
        self.assertTrue(lines[2].startswith("f='/log/a.log'; t='/tmp/ssm-xfer-"))
        self.assertTrue(lines[3].startswith("rm -f '/tmp/ssm-xfer-"))
        self.assertEqual(lines[-3:], ["exit", "0", "0"])  # left both menus cleanly

    def test_tmp_too_full(self) -> None:
        (self.fs / "tmp_free_kb").write_text("524500")  # 292 KB copy + 524288 KB reserve = 524580 KB needed
        r = self.run_dl()
        self.assertEqual((r.status, r.reason), ("FAIL", "Not enough free space in /tmp on the firewall (the copy must "
                                                        "leave 512 MB free) - nothing copied."))
        self.assert_clean()

    def test_low_memory(self) -> None:
        (self.fs / "meminfo").write_text("MemTotal: 8000000 kB\nMemAvailable: 1600200 kB\n")  # 1,600,000 + 293 KB
        r = self.run_dl()
        self.assertEqual((r.status, r.reason), ("FAIL", "Not enough free memory on the firewall (/tmp is in RAM; the "
                                                        "copy must leave 20% of its memory available) - nothing "
                                                        "copied."))
        self.assert_clean()
        (self.fs / "meminfo").write_text("MemTotal: 8000000 kB\nMemAvailable: 1600293 kB\n")
        self.assertEqual(self.run_dl().status, "OK")

    def test_missing_and_too_big(self) -> None:
        r = self.run_dl("b.log")
        self.assertEqual((r.status, r.reason), ("FAIL", "File not found on the firewall: /log/b.log"))
        r = self.run_dl(max_bytes=1000)
        self.assertEqual((r.status, r.reason),
                         ("FAIL", "File larger than 1000 bytes (--max-download-mb) - nothing copied."))
        self.assertIsNone(r.leftover)
        self.assert_clean()

    def test_scp_error(self) -> None:
        r = self.run_dl(scp_mode="fail")
        self.assertEqual(r.status, "FAIL")
        self.assertRegex(r.reason, r"^Download failed: scp: /tmp/ssm-xfer-\w+: No such file or directory$")
        self.assert_clean()

    def test_limit_during_transfer(self) -> None:
        (self.fs / "log" / "a.log").write_bytes(b"x" * 1000)  # passes the check before the copy, scp sends more
        r = self.run_dl(scp_mode="slow", max_bytes=20_000)
        self.assertEqual(r.status, "FAIL")
        self.assertEqual(r.reason, "File larger than 19.5 KB (--max-download-mb) - transfer aborted, partial file "
                         "deleted.")
        self.assert_clean()
        r = self.run_dl(scp_mode="slow", transfer_timeout=2)
        self.assertIn("Not complete within 2s (--transfer-timeout)", r.reason)
        self.assert_clean()

    def test_stop_during_transfer(self) -> None:
        live = Live()
        threading.Timer(1.5, lambda: setattr(live, "stop", True)).start()
        r = self.run_dl(scp_mode="slow", live=live)
        self.assertEqual((r.status, run_state(r)), ("STOPPED", "STOPPED"))
        self.assertEqual(r.reason, "Stopped by user - transfer aborted, partial file deleted.")
        self.assert_clean()

    def test_stop_during_copy(self) -> None:
        (self.fs / "slowcopy").touch()
        live = Live()
        threading.Timer(1.5, lambda: setattr(live, "stop", True)).start()
        r = self.run_dl(live=live)
        self.assertEqual((r.status, r.reason),
                         ("STOPPED", "Stopped by user while copying to /tmp - nothing downloaded."))
        self.assert_clean()

    def test_force_stop_cleans_up_with_a_new_login(self) -> None:
        live = Live()

        def force() -> None:
            live.stop = live.kill = True
            if live.session:
                live.session.kill()

        (self.fs / "slowcopy").touch()
        threading.Timer(1.5, force).start()
        r = self.run_dl(live=live)
        self.assertEqual(r.status, "STOPPED")
        self.assertIsNone(r.leftover)
        self.assertEqual(self.sent.read_text().splitlines().count("5"), 2, "logged in again for the clean-up")

    def test_leftover_is_reported(self) -> None:
        r = self.run_dl(scp_mode="lockdir")
        self.assertEqual(r.status, "OK")
        self.assertRegex(r.leftover or "", r"^/tmp/ssm-xfer-\w{12}$")
        self.assertIn(f"Temporary copy {r.leftover} could not be deleted on the firewall: remove it in the Advanced "
                      f"Shell (rm {r.leftover}).", r.reason)

    def test_nothing_copied(self) -> None:
        self.assertEqual(self.run_dl(live=Live(stop=True)).status, "NOTRUN")
        r = self.run_dl(scenario="noshell")
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(r.reason.endswith("Nothing copied."))
        r = self.run_dl(scenario="denied")
        self.assertIn("SSH login failed: admin@192.0.2.1: Permission denied (publickey).", r.reason)
        self.assertNotIn("/log/", self.sent.read_text())

    def test_refuses_a_path(self) -> None:
        for src in ["a.log", "/log/../etc/passwd", "/tmp/a.log", "/log/a b"]:
            with self.subTest(src=src), self.assertRaises(ValueError):
                run_download(src, self.out / "x", None, None, 3, 10, 1, Live())  # type: ignore[arg-type]


class RunFleetDownloadTests(unittest.TestCase):
    def test_run_saves_and_logs(self) -> None:
        from sophos_ssh_manager.fleetui import FleetConfig, run_fleet

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fs = root / "fw"
            (fs / "log").mkdir(parents=True)
            (fs / "tmp").mkdir()
            (fs / "log" / "x.log").write_text("log line\n")
            logs, transfer = root / "logs", root / "transfer"
            logs.mkdir(mode=0o700)
            transfer.mkdir(mode=0o700)
            sent = root / "sent.log"
            sent.touch()
            targets = [Firewall.new("fw-a", "192.0.2.1", 22), Firewall.new("fw-b", "192.0.2.2", 22)]
            scenario = {targets[0].id: "ha", targets[1].id: "noshell"}

            def opener(f):  # type: ignore[no-untyped-def]
                args = ["-I", FAKE, scenario[f.id], str(sent), str(fs)]
                return lambda on_text: SshSession(sys.executable, args, on_text=on_text)

            def scp(f):  # type: ignore[no-untyped-def]
                return lambda remote, local: start_helper(
                    sys.executable, ["-I", FAKE_SCP, str(fs), "ok", "--", f"fw:{remote}", str(local)])

            cfg = FleetConfig(2, 3, 20, logs, transfer_dir=transfer)
            for _ in range(2):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    done = run_fleet(None, targets, "download", "/log/x.log", False, [], cfg, [],  # type: ignore[arg-type]
                                     opener, scp=scp)
                self.assertEqual(done, "Done: OK 1  FAILED 1")
                time.sleep(1.1)  # the second run gets a new time stamp
            files = sorted(p.name for p in (transfer / "fw-a").iterdir())
            self.assertEqual(len(files), 2)
            self.assertIn("x.log", files)
            self.assertRegex(files[0], r"^x-\d{8}-\d{6}\.log$")
            self.assertEqual((transfer / "fw-a" / "x.log").read_text(), "log line\n")
            self.assertEqual(list((transfer / "fw-b").iterdir()), [])
            self.assertEqual(stat.S_IMODE(os.stat(transfer / "fw-b").st_mode), 0o700)
            index = (logs / "fleet-runs.log").read_text()
            self.assertIn("| Download > /log/x.log | 2 firewall(s) |", index)
            self.assertIn("OK     fw-a (192.0.2.1)", index)
            fw_log = (logs / "fw-a_192.0.2.1.log").read_text()
            self.assertIn("| Download > /log/x.log | RUN: OK |", fw_log)
            self.assertRegex(fw_log, r"File     : .+/fw-a/x\.log \| 9 bytes \| SHA-256 [0-9a-f]{64}\n")
            self.assertNotIn("Auto-yes", fw_log)
            self.assertIn(f"Files: {transfer} (one folder per firewall)", out.getvalue())

    def test_command_log_keeps_auto_yes(self) -> None:
        lines = firewall_log_lines(Firewall.new("a", "192.0.2.1", 22), ExecResult(status="OK"), "OK", "x", "now",
                                   "Advanced Shell", "uptime", False, [])
        self.assertIn("Auto-yes : off", lines)


if __name__ == "__main__":
    unittest.main()
