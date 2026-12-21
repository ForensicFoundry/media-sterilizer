#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Purpose: Verify that a file or device contains only zero bytes (wipe/sterilization check).
"""zerocheck: verify that a file or block device contains only zero bytes.

Used to confirm that wiped media is sterile. The target is read from start to
end; by default the check stops at the first non-zero byte and reports its
offset. With --all it reads everything and reports how many bytes are non-zero
and where. While one chunk is checked the next is already being read, so the
media never waits on the check. Reads are direct (O_DIRECT): they bypass the page cache, so every
byte comes from the media, never from memory left over from the wipe. Where a
file system refuses direct reads, the target is read through the cache instead,
with its cached pages flushed and dropped as it goes, and the summary says so.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import os
import queue
import re
import signal
import stat
import sys
import threading
import time
from datetime import datetime
from typing import NoReturn

SCRIPT_NAME = os.path.basename(sys.argv[0])
VERSION = "26.12.10"

CHUNK = 8 * 1024 * 1024          # bytes read per call
BLOCK = 4096                     # granularity of reported non-zero regions
ALIGN = 4096                     # buffer alignment for direct reads (covers 512 and 4K sectors)
DROP_CACHE_EVERY = 256 * 1024 * 1024
REDRAW_INTERVAL = 0.2
MAX_LISTED_REGIONS = 10_000      # -l stops listing after this many regions

EXIT_ZERO = 0
EXIT_NONZERO = 1
EXIT_USAGE = 2
EXIT_NOT_FOUND = 3
EXIT_PERMISSION = 4
EXIT_READ_ERROR = 5
EXIT_EMPTY = 6
EXIT_CHANGED = 7
EXIT_WRITE_ERROR = 8
EXIT_INTERRUPTED = 130
EXIT_TERMINATED = 143
EXIT_BROKEN_PIPE = 141

# ---- color: tty-aware, honors --color, NO_COLOR, FORCE_COLOR -----------------
# Precedence: --color always|never > NO_COLOR > FORCE_COLOR > is the stream a tty.
COLOR_MODE = "auto"


def color_enabled(stream) -> bool:
    if COLOR_MODE == "always":
        return True
    if COLOR_MODE == "never":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR", "") not in ("", "0"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


class Palette:
    CODES = {
        "rst": "\033[0m", "bld": "\033[1m", "dim": "\033[2m",
        "red": "\033[31m", "grn": "\033[32m", "yel": "\033[33m",
        "blu": "\033[34m", "cyn": "\033[36m",
    }

    def __init__(self, stream):
        self.stream = stream

    def __getattr__(self, name):
        code = Palette.CODES.get(name)
        if code is None:
            raise AttributeError(name)
        return code if color_enabled(self.stream) else ""


def stderr_to_devnull() -> None:
    """Point fd 2 at /dev/null: for a closed stderr, or after a write to it failed."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        if fd != 2:
            os.dup2(fd, 2)
            os.close(fd)
    except OSError:
        pass


if sys.stderr is None:  # started with stderr closed (2>&-): messages go nowhere
    stderr_to_devnull()
    sys.stderr = open(2, "w", closefd=False)  # noqa: SIM115

C = Palette(sys.stdout)  # for stdout
E = Palette(sys.stderr)  # for stderr


def to_stderr(text: str) -> None:
    """Write to stderr and never fail: a closed, full or broken stderr is ignored,
    so a message can never raise or change the exit code."""
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (OSError, ValueError):
        stderr_to_devnull()  # the unwritten text then goes nowhere, also at exit


def prescan_color(argv: list[str]) -> None:
    """Set COLOR_MODE before argparse so early errors honor --color."""
    global COLOR_MODE
    prev = ""
    for a in argv:
        if a == "--":
            break
        if a.startswith("--color="):
            COLOR_MODE = a.split("=", 1)[1]
        elif prev == "--color":
            COLOR_MODE = a
        prev = a
    if prev == "--color":
        COLOR_MODE = "auto"
        die("--color requires a value (auto, always, or never)", EXIT_USAGE)
    if COLOR_MODE not in ("auto", "always", "never"):
        COLOR_MODE = "auto"
        die("invalid --color value (expected auto, always, or never)", EXIT_USAGE)


class Status:
    """One in-place status line on stderr, shown only when stderr is a terminal."""

    def __init__(self):
        self.live = sys.stderr.isatty()
        self.shown = False
        self.last = 0.0

    def show(self, text: str, force: bool = False) -> None:
        if not self.live:
            return
        now = time.monotonic()
        if not force and now - self.last < REDRAW_INTERVAL:
            return
        self.last = now
        try:
            cols = os.get_terminal_size(sys.stderr.fileno()).columns
        except (OSError, ValueError):
            cols = 0
        # 0 columns (unknown, as some ptys report) counts as 80; never below 20
        width = max((cols or 80) - 1, 20)
        to_stderr("\r\033[K" + text[:width])
        self.shown = True

    def clear(self) -> None:
        if self.shown:
            self.shown = False
            to_stderr("\r\033[K")


STATUS = Status()


def err(msg: str) -> None:
    STATUS.clear()
    sys.stdout.flush()
    to_stderr(f"  {E.red}error:{E.rst} {msg}\n")


def warn(msg: str) -> None:
    STATUS.clear()
    sys.stdout.flush()
    to_stderr(f"  {E.yel}warning:{E.rst} {msg}\n")


def die(msg: str, code: int = 1) -> NoReturn:
    err(msg)
    sys.exit(code)


class OutputError(Exception):
    """stdout could not be written (disk full, closed); kept apart from the
    OSError of a failed read so it is never reported as a read error."""


def out(line: str) -> None:
    """Print one line to stdout during the scan."""
    try:
        print(line)
    except BrokenPipeError:
        raise
    except OSError as exc:
        raise OutputError(exc.strerror or str(exc)) from exc


def write_failed(why: str) -> NoReturn:
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    err(f"could not write output: {shown(why)}")
    sys.exit(EXIT_WRITE_ERROR)


# ---- help and version (both start with a blank line, both colorized) --------
def usage() -> str:
    h = f"{C.bld}{C.cyn}"
    r = C.rst
    d = C.dim
    return f"""
{C.bld}{C.blu}{SCRIPT_NAME}{r} {d}{VERSION}{r}
Verify that a file or device contains only zero bytes (wipe/sterilization check).

{h}Usage:{r}
  {SCRIPT_NAME} [options] <file-or-device>

{h}Arguments:{r}
  <file-or-device>      File, image, or block device to check, e.g. /dev/sdb
                        {C.yel}(required){r}

{h}Options:{r}
  -a, --all             Read the whole target even after a non-zero byte is
                        found, and report how many bytes are non-zero and the
                        first and last offsets {d}(optional, default: off, stop
                        at the first non-zero byte){r}
  -l, --list            Print each non-zero region (in {BLOCK}-byte blocks) as
                        it is found; implies --all {d}(optional, default: off,
                        at most {MAX_LISTED_REGIONS:,} regions are printed){r}
      --color WHEN      auto, always, or never {d}(optional, default: auto){r}
  -h, --help            Show this help and exit {d}(optional){r}
  -v, --version         Show version and exit {d}(optional){r}

{h}Environment:{r}
  NO_COLOR              Disable color when set
  FORCE_COLOR           Force color when set (and not 0)

{h}Order of operations:{r}
  1. Wipe the media, e.g. {d}sudo dd if=/dev/zero of=/dev/sdX bs=8M oflag=direct status=progress{r}
  2. Verify it:           {d}sudo {SCRIPT_NAME} /dev/sdX{r}
  3. Optional, for a report of every remaining non-zero region:
                          {d}sudo {SCRIPT_NAME} --list /dev/sdX{r}

{h}Output:{r}
  On a terminal, one progress line updates in place on stderr. Then a
  summary on stdout with the target, size, bytes checked, the result, start
  and finish times, duration, and read speed. Errors are always shown.

{h}Notes:{r}
  - Cached pages of the target are flushed and dropped before and during the
    read, so the check reads the media, not data left in memory by the wipe.
  - Reading a device covers only the sectors the OS can see. Sectors hidden
    by an HPA or DCO, and an SSD's spare (over-provisioned) area, are not
    read; check for an HPA with {d}sudo hdparm -N /dev/sdX{r}.
  - An empty target is not reported as zero-filled (exit {EXIT_EMPTY}).
  - A file whose size changes while it is checked (still being written) is
    reported as CHANGED (exit {EXIT_CHANGED}), not as zero-filled.

{h}Exit status:{r}
  {EXIT_ZERO}    every byte is zero
  {EXIT_NONZERO}    a non-zero byte was found
  {EXIT_USAGE}    bad usage
  {EXIT_NOT_FOUND}    target not found
  {EXIT_PERMISSION}    permission denied (devices usually need sudo)
  {EXIT_READ_ERROR}    read error, or the target is not a regular file or block
       device (a FIFO or character device such as /dev/zero is refused)
  {EXIT_EMPTY}    the target is empty: nothing to check
  {EXIT_CHANGED}    the target's size changed during the check (it grew or shrank)
  {EXIT_WRITE_ERROR}    output could not be written (e.g. disk full or stdout closed)
  {EXIT_INTERRUPTED}  interrupted (Ctrl-C)
  {EXIT_TERMINATED}  terminated (SIGTERM)
  {EXIT_BROKEN_PIPE}  output pipe closed early (e.g. piped into head)
"""


class Parser(argparse.ArgumentParser):
    """argparse with our help text and colored errors on stderr."""

    def print_help(self, file=None):  # noqa: ARG002
        print(usage())

    def error(self, message) -> NoReturn:
        die(f"{shown(message)} (see --help)", EXIT_USAGE)


def build_parser() -> Parser:
    p = Parser(prog=SCRIPT_NAME, add_help=False, allow_abbrev=False)
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-v", "--version", action="store_true")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("-a", "--all", action="store_true")
    p.add_argument("-l", "--list", action="store_true")
    p.add_argument("target", nargs="?")
    return p


# ---- formatting ------------------------------------------------------------
def human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TiB"


def fmt_duration(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


# Characters shown() changes; text without any is returned as is (fast path).
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
                     "\udc80-\udcff]")


def shown(path: str) -> str:
    """A path safe to print on one line: control characters become visible
    escapes (\\n, \\t, \\xNN), bytes that are not valid UTF-8 become \\xNN, and
    direction marks, overrides and isolates (U+061C, U+200E, U+200F,
    U+202A to U+202E, U+2066 to U+2069) become \\uNNNN."""
    if not _UNSAFE.search(path):
        return path
    out = []
    for ch in path:
        o = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif o < 32 or o == 127 or 0x80 <= o < 0xA0:
            out.append(f"\\x{o:02x}")
        elif 0xDC80 <= o <= 0xDCFF:  # undecodable byte kept by surrogateescape
            out.append(f"\\x{o - 0xDC00:02x}")
        elif o in (0x061C, 0x200E, 0x200F) or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)


def n_bytes(n: int) -> str:
    return f"{n:,} byte" if n == 1 else f"{n:,} bytes"


def fmt_offset(n: int) -> str:
    return f"{n:,} (0x{n:x})"


# ---- reading ---------------------------------------------------------------
def drop_cache(fd: int) -> None:
    """Ask the kernel to drop cached pages of the target (no-op where unsupported)."""
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except (AttributeError, OSError):
        pass


class Scan:
    def __init__(self, size: int | None, want_all: bool, list_regions: bool):
        self.size = size
        self.want_all = want_all or list_regions
        self.list_regions = list_regions
        self.checked = 0
        self.direct = False      # True if every read bypassed the page cache
        self.nonzero_bytes = 0
        self.first: int | None = None
        self.last: int | None = None
        self.regions = 0
        self.listed = 0
        self.region_start: int | None = None
        self.region_end = 0

    def note_region(self, start: int, end: int) -> None:
        """Record a non-zero block range [start, end), merging adjacent ones."""
        if self.region_start is not None and start == self.region_end:
            self.region_end = end
            return
        self.flush_region()
        self.region_start, self.region_end = start, end

    def flush_region(self) -> None:
        if self.region_start is None:
            return
        self.regions += 1
        if self.list_regions:
            if self.listed < MAX_LISTED_REGIONS:
                STATUS.clear()
                length = self.region_end - self.region_start
                out(f"{C.yel}non-zero{C.rst}  {self.region_start:>18,} - "
                    f"{self.region_end - 1:<18,} {C.dim}({human_bytes(length)}){C.rst}")
            elif self.listed == MAX_LISTED_REGIONS:
                STATUS.clear()
                out(f"{C.dim}... more regions not listed (limit {MAX_LISTED_REGIONS:,}){C.rst}")
            self.listed += 1
        self.region_start = None


def examine_chunk(scan: Scan, view: bytes, base: int) -> None:
    """Called only for a chunk that is not all zero."""
    first_in_chunk = len(view) - len(view.lstrip(b"\0"))
    last_in_chunk = len(view.rstrip(b"\0")) - 1
    if scan.first is None:
        scan.first = base + first_in_chunk
    scan.last = base + last_in_chunk
    if not scan.want_all:
        return
    scan.nonzero_bytes += len(view) - view.count(0)
    zero_block = bytes(BLOCK)
    for off in range(0, len(view), BLOCK):
        block = view[off:off + BLOCK]
        if block != zero_block[:len(block)]:
            scan.note_region(base + off, base + off + len(block))


def progress_text(scan: Scan, started: float) -> str:
    elapsed = max(time.monotonic() - started, 1e-6)
    rate = scan.checked / elapsed
    found = ""
    if scan.first is not None:
        found = f"   non-zero: {human_bytes(scan.nonzero_bytes)}" if scan.want_all else ""
    if scan.size:
        pct = scan.checked * 100 / scan.size
        eta = (scan.size - scan.checked) / rate if rate > 0 else 0
        return (f"Checking  {pct:5.1f}%  {human_bytes(scan.checked)} of {human_bytes(scan.size)}"
                f"   {human_bytes(rate)}/s   ETA {fmt_duration(eta)}{found}")
    return f"Checking  {human_bytes(scan.checked)}   {human_bytes(rate)}/s{found}"


def aligned_window(size: int) -> tuple[bytearray, memoryview]:
    """A bytearray with a size-byte window that starts on an ALIGN boundary, as direct reads
    need. Reads go into the window only, so the bytes around it stay zero and the whole array
    can be compared with zeros in one step, with no copy and at full memcmp speed."""
    raw = bytearray(size + ALIGN)
    start = -ctypes.addressof(ctypes.c_char.from_buffer(raw)) % ALIGN
    return raw, memoryview(raw)[start:start + size]


def set_direct(fd: int, on: bool) -> bool:
    """Turn direct reads on or off for an open file. Returns whether they are now on: False
    where the system or file system does not allow them."""
    flag = getattr(os, "O_DIRECT", 0)
    if not flag:
        return False
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | flag if on else flags & ~flag)
    except OSError:
        return False
    return on


class Reader:
    """Reads the target in order on a background thread, into two buffers taken in turn, so
    the next chunk is on its way from the media while the current one is checked. The
    check holds a buffer until it hands it back; the reader never touches it meanwhile."""

    def __init__(self, f, scan: Scan):
        self.f, self.scan = f, scan
        self.buffers = [aligned_window(CHUNK) for _ in range(2)]
        self.free: queue.SimpleQueue[int | None] = queue.SimpleQueue()
        self.ready: queue.SimpleQueue[tuple[int, int, OSError | None]] = queue.SimpleQueue()
        for i in range(len(self.buffers)):
            self.free.put(i)
        self.thread = threading.Thread(target=self.work, name="zerocheck-reader", daemon=True)
        self.thread.start()

    def work(self) -> None:
        while (i := self.free.get()) is not None:
            window = self.buffers[i][1]
            try:
                n = self.f.readinto(window)
            except OSError as exc:
                if exc.errno == errno.EINVAL and self.scan.direct:
                    # Allowed when opened but refused on reading: read through the cache.
                    self.scan.direct = set_direct(self.f.fileno(), False)
                    self.free.put(i)
                    continue
                self.ready.put((i, 0, exc))
                return
            self.ready.put((i, n, None))
            if not n:
                return

    def next(self) -> tuple[bytearray, memoryview, int, int]:
        """The next chunk in order: (whole buffer, the window read into, bytes read, index)."""
        i, n, exc = self.ready.get()
        if exc is not None:
            raise exc
        raw, window = self.buffers[i]
        return raw, window, n, i

    def give_back(self, i: int) -> None:
        self.free.put(i)

    def stop(self) -> None:
        self.free.put(None)
        # A read already sent to the media finishes first; one stuck on a failed device
        # is left behind (the thread is a daemon) rather than hanging the program.
        self.thread.join(timeout=30)


def run_scan(path: str, scan: Scan, started: float) -> None:
    zero = bytes(CHUNK + ALIGN)
    with open(path, "rb", buffering=0) as f:
        fd = f.fileno()
        try:
            os.fsync(fd)          # write out anything still pending from the wipe
        except OSError:
            pass
        drop_cache(fd)
        scan.direct = set_direct(fd, True)
        since_drop = 0
        reader = Reader(f, scan)
        try:
            while True:
                try:
                    raw, window, n, i = reader.next()
                except OSError as exc:
                    exc.offset = scan.checked  # type: ignore[attr-defined]
                    raise
                if not n:
                    break
                if n == CHUNK:
                    if raw != zero:
                        examine_chunk(scan, bytes(window), scan.checked)
                else:
                    view = bytes(window[:n])
                    if view != zero[:n]:
                        examine_chunk(scan, view, scan.checked)
                reader.give_back(i)
                scan.checked += n
                if scan.first is not None and not scan.want_all:
                    break
                if not scan.direct:
                    since_drop += n
                    if since_drop >= DROP_CACHE_EVERY:
                        drop_cache(fd)
                        since_drop = 0
                STATUS.show(progress_text(scan, started))
        finally:
            reader.stop()
        drop_cache(fd)
    scan.flush_region()


def target_size(path: str, st: os.stat_result) -> int | None:
    if stat.S_ISREG(st.st_mode):
        return st.st_size
    if stat.S_ISBLK(st.st_mode):
        try:
            with open(path, "rb", buffering=0) as f:
                return f.seek(0, os.SEEK_END)
        except OSError:
            return None
    return None


# ---- summary ---------------------------------------------------------------
def print_summary(path: str, kind: str, scan: Scan, start_ts: str, started: float,
                  result: str, color: str, interrupted: bool = False) -> None:
    elapsed = time.monotonic() - started
    rate = scan.checked / elapsed if elapsed > 0 else 0

    def row(label: str, value: str, col: str = "") -> None:
        text = f"{label + ':':<16}{value}"
        print(f"{col}{text}{C.rst}" if col else text)

    STATUS.clear()
    print()
    print(f"{C.bld}Summary [{SCRIPT_NAME} v{VERSION}]{C.rst}")
    print("-" * 40)
    row("Target", f"{shown(path)} ({kind})")
    row("Size", human_bytes(scan.size) + f" ({n_bytes(scan.size)})" if scan.size is not None
        else "unknown")
    checked = f"{human_bytes(scan.checked)} ({n_bytes(scan.checked)})"
    if scan.size and scan.checked < scan.size:
        checked += f", {scan.checked * 100 / scan.size:.1f}% of the target"
    row("Checked", checked)
    row("Reads", "direct from the media (O_DIRECT, bypassing the page cache)" if scan.direct
        else "through the page cache (direct reads refused here), dropped as it goes")
    if scan.first is not None:
        row("First non-zero", f"byte {fmt_offset(scan.first)}")
        if scan.want_all:
            row("Last non-zero", f"byte {fmt_offset(scan.last or 0)}")
            row("Non-zero", f"{n_bytes(scan.nonzero_bytes)}"
                            f" in {scan.regions:,} region{'s' if scan.regions != 1 else ''}"
                            f" ({BLOCK}-byte blocks)")
    row("Started", start_ts)
    row("Stopped" if interrupted else "Finished", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    row("Duration", f"{fmt_duration(elapsed)}  ({human_bytes(rate)}/s)")
    if kind == "block device":
        row("Coverage", "sectors visible to the OS only (not HPA/DCO or SSD spare area)")
    row("Result", result, color)


# ---- main ------------------------------------------------------------------
def main(argv: list[str]) -> int:
    prescan_color(argv)
    args = build_parser().parse_args(argv)
    if args.help:
        print(usage())
        return 0
    if args.version:
        print(f"\n{C.bld}{C.blu}{SCRIPT_NAME}{C.rst} {C.dim}{VERSION}{C.rst}")
        return 0
    if not args.target:
        die("missing <file-or-device> (see --help)", EXIT_USAGE)

    path = args.target
    name = shown(path)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        die(f"not found: {name}", EXIT_NOT_FOUND)
    except PermissionError:
        die(f"permission denied: {name}", EXIT_PERMISSION)
    except OSError as exc:
        die(f"cannot read {name}: {exc.strerror or exc}", EXIT_READ_ERROR)

    if stat.S_ISDIR(st.st_mode):
        die(f"{name} is a directory; give a file or a device", EXIT_READ_ERROR)
    if stat.S_ISREG(st.st_mode):
        kind = "file"
    elif stat.S_ISBLK(st.st_mode):
        kind = "block device"
    else:
        # A FIFO or character device (/dev/zero, /dev/null) has no fixed size
        # and may never end, so the check could not finish or would mean nothing.
        what = "character device" if stat.S_ISCHR(st.st_mode) else (
            "FIFO" if stat.S_ISFIFO(st.st_mode) else "special file")
        die(f"{name} is a {what}; give a regular file or a block device", EXIT_READ_ERROR)

    scan = Scan(target_size(path, st), args.all, args.list)
    start_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    started = time.monotonic()

    try:
        run_scan(path, scan, started)
    except KeyboardInterrupt:
        scan.flush_region()
        word = "TERMINATED" if TERMINATED else "INTERRUPTED"
        print_summary(path, kind, scan, start_ts, started,
                      f"{word}: the check did not finish", C.yel, interrupted=True)
        return EXIT_TERMINATED if TERMINATED else EXIT_INTERRUPTED
    except BrokenPipeError:
        raise  # stdout closed (e.g. -l piped into head); not a read error
    except PermissionError:
        hint = " (devices usually need sudo)" if kind != "file" else ""
        die(f"permission denied: {name}{hint}", EXIT_PERMISSION)
    except OSError as exc:
        where = getattr(exc, "offset", None)
        at = f" at byte {fmt_offset(where)}" if isinstance(where, int) else ""
        err(f"read error on {name}{at}: {exc.strerror or exc}")
        print_summary(path, kind, scan, start_ts, started,
                      "READ ERROR: the check did not finish", C.red)
        return EXIT_READ_ERROR

    if scan.checked == 0:
        print_summary(path, kind, scan, start_ts, started,
                      "EMPTY: nothing was read, so nothing is verified", C.red)
        return EXIT_EMPTY
    now_size = None
    if kind == "file":
        try:
            now_size = os.stat(path).st_size
        except OSError:
            pass
    if scan.first is not None:
        how = "" if scan.want_all else " (stopped at the first one; use --all for a full count)"
        print_summary(path, kind, scan, start_ts, started,
                      f"NOT ZERO: non-zero data found{how}", C.red)
        return EXIT_NONZERO
    if kind == "file" and scan.size is not None and (
            scan.checked > scan.size or (now_size is not None and now_size != scan.size)):
        grew = scan.checked > scan.size or (now_size or 0) > scan.size
        after = now_size if now_size is not None else scan.checked
        print_summary(path, kind, scan, start_ts, started,
                      f"CHANGED: the file {'grew' if grew else 'shrank'} from "
                      f"{scan.size:,} to {n_bytes(after)} during the check; "
                      "run it again once nothing writes to it", C.red)
        return EXIT_CHANGED
    if scan.size and scan.checked != scan.size:
        print_summary(path, kind, scan, start_ts, started,
                      f"SHORT READ: read {scan.checked:,} of {n_bytes(scan.size)}", C.red)
        return EXIT_READ_ERROR
    print_summary(path, kind, scan, start_ts, started, "ZERO: every byte read is zero", C.grn)
    return EXIT_ZERO


TERMINATED = False  # set by SIGTERM, which then unwinds like Ctrl-C


def on_term(_signum, _frame):
    global TERMINATED
    TERMINATED = True
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, on_term)
    if sys.stdout is None:  # started with stdout closed (>&-)
        sys.stdout = open(os.devnull, "w")  # noqa: SIM115
        write_failed("Bad file descriptor")
    try:
        code = main(sys.argv[1:])
        sys.stdout.flush()  # a closed pipe shows up here, not at exit
        sys.exit(code)
    except KeyboardInterrupt:  # before the read started (e.g. a slow stat)
        err("terminated" if TERMINATED else "interrupted")
        sys.exit(EXIT_TERMINATED if TERMINATED else EXIT_INTERRUPTED)
    except BrokenPipeError:
        # Point stdout and stderr at devnull so the flush at exit cannot fail
        # again (stderr may be the same closed pipe, as with 2>&1).
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.dup2(devnull, sys.stderr.fileno())
        sys.exit(EXIT_BROKEN_PIPE)
    except OutputError as exc:
        write_failed(str(exc))
    except OSError as exc:  # stdout could not be written (e.g. disk full)
        write_failed(exc.strerror or str(exc))