# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the real program against ONE scratch loop device, which the released tool refuses.

Only that loop device is accepted; every real disk is refused. Used by test_media.py.
Usage: harness.py LOOPNAME SERIAL PATCHES(comma separated) -- <sterilize arguments>
"""

import errno
import os
import sys
import time
from pathlib import Path

import sterilize as s

loop, serial, patches = sys.argv[1:4]
assert loop.startswith("loop")
real_identify, real_pwrite = s.identify, os.pwrite


def identify(name, tools):
    dev = real_identify(name, tools)
    dev.model, dev.serial, dev.media_type = "SCRATCH DISK", serial, "loop test disk"
    return dev


s.is_candidate = lambda name: name == loop
# Saved answers go to the test's folder, never to the home of the person running the tests.
s.config_path = lambda: Path(os.environ["STERILIZE_TEST_CONFIG"])
s.identify = identify
if "STERILIZE_TEST_PASSPHRASE" in os.environ:    # never the real terminal's passphrase prompt
    s.read_passphrase = lambda prompt: os.environ["STERILIZE_TEST_PASSPHRASE"].encode()
for p in filter(None, patches.split(",")):
    if p == "slow":
        os.pwrite = lambda *a: (time.sleep(0.2), real_pwrite(*a))[1]
    elif p == "hidden":
        s.hidden_areas = lambda *a: {"status": "detected", "summary": "Detected: HPA (test).",
                                     "hpa": True, "dco": None, "native_sectors": 9}
    elif p == "kernel-only":         # our own checks disabled: only the kernel is left
        s.why_refused = lambda *a: None
    elif p == "readerror":
        def broken(path, scan, started, real=s.zerocheck.run_scan):
            if not path.startswith("/dev/"):
                return real(path, scan, started)
            scan.checked = 4096
            exc = OSError(errno.EIO, "Input/output error")
            exc.offset = 4096
            raise exc
        s.zerocheck.run_scan = broken
    elif p == "swapped":
        s.fingerprint = lambda name: (str(time.monotonic_ns()),)
    elif p == "shortwrite":          # claims to have written data that it did not write
        os.pwrite = lambda fd, view, at: len(view)
    else:
        raise SystemExit(f"unknown patch {p}")
sys.argv = ["sterilize", *sys.argv[5:]]
s.entry()
