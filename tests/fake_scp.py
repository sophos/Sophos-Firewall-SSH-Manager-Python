"""Fake scp, started by the download tests in place of /usr/bin/scp.

Usage: python fake_scp.py <fs-root> <mode> -- <host>:<remote> <local>
Reads <fs-root><remote> (the fake firewall's /tmp) and writes <local> like scp. Modes: ok, fail (error line,
exit 1), slow (one chunk per 0.2 s, never ends), lockdir (copies, then makes <fs-root>/tmp read-only, so the
clean-up cannot delete the stage).
"""

import os
import sys
import time

root, mode = sys.argv[1], sys.argv[2]
remote, local = sys.argv[-2].split(":", 1)[1], sys.argv[-1]
src = root + remote
if mode == "fail":
    sys.stderr.write(f"scp: {remote}: No such file or directory\n")
    sys.exit(1)
with open(src, "rb") as f, open(local, "wb") as o:
    if mode == "slow":
        while True:
            o.write(b"x" * 4096)
            o.flush()
            time.sleep(0.2)
    o.write(f.read())
if mode == "lockdir":
    os.chmod(os.path.dirname(src), 0o555)
