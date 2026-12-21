#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Purpose: Sterilize destination media for forensic use: zero it, verify it, certify it.
"""sterilize: overwrite media with zeros, verify every byte, and certify the result.

Two jobs:
  wipe    sterilize one whole disk, verify it, write the certificate and record
  verify  verify one whole disk without writing to it, write the certificate and record

Verification is done by zerocheck (zerocheck.py), used unmodified. The disks that
this Ubuntu system runs from are always refused, and no option turns that off.
"""

from __future__ import annotations

import os
import sys

# The shebang only finds a python3 to start from. Run directly (or through a symlink, such
# as ~/bin/sterilize), the script re-runs itself on the Python of the .venv next to its real
# file, so no path is written into the script. The venv's Python is used directly, not uv,
# because under sudo uv is usually not on PATH and would write to the venv as root.
_HERE = os.path.dirname(os.path.realpath(__file__))
_VENV = os.path.join(_HERE, ".venv")   # only .venv: sudo would strip any setting
if __name__ == "__main__" and os.path.realpath(sys.prefix) != os.path.realpath(_VENV):
    # Plain syntax only from here to the exec, so an older Python can parse it.
    _python = os.path.join(_VENV, "bin", "python")
    _red, _rst = ("\033[31m", "\033[0m") if (
        sys.stderr.isatty() and not os.environ.get("NO_COLOR")
        and "--color=never" not in sys.argv) else ("", "")
    if os.environ.get("STERILIZE_REEXEC"):
        sys.stderr.write(f"  {_red}error:{_rst} {_python} did not start the project "
                         f"environment; run: uv sync --project {_HERE}\n")
        raise SystemExit(2)
    if not os.access(_python, os.X_OK):
        sys.stderr.write(f"  {_red}error:{_rst} no environment at {_VENV}; "
                         f"run: uv sync --project {_HERE}\n")
        raise SystemExit(2)
    os.environ["STERILIZE_REEXEC"] = "1"
    # Keep the path it was started by, so messages show the command the user typed.
    os.execv(_python, [_python, os.path.abspath(sys.argv[0]), *sys.argv[1:]])

import argparse
import contextlib
import errno
import fcntl
import getpass
import hashlib
import importlib.metadata
import json
import mmap
import platform
import pwd
import re
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time
import tomllib
import urllib.request
import warnings
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn

import reportlab

import certificate
import zerocheck
from zerocheck import C, E, fmt_duration, fmt_offset, human_bytes, n_bytes, shown

VERSION = "26.12.21"
SCRIPT_NAME = "sterilize"
RECORD_SCHEMA = 4

CHUNK = 8 * 1024 * 1024          # bytes written per call
SYS = Path("/sys")
PROC = Path("/proc")
ETC = Path("/etc")
DEV = Path("/dev")
TOOL_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"   # external tools are only taken from here
ATA_PASSWORD = "sterilize"       # temporary; the erase itself clears it  betterleaks:allow

# Whole physical disks only: no partitions, loop, device-mapper, RAID, RAM or network disks.
WHOLE_DISK = re.compile(r"(sd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)")

# ioctl numbers from linux/fs.h
BLKROGET = 0x125E
BLKRRPART = 0x125F
BLKFLSBUF = 0x1261
BLKGETSIZE64 = 0x80081272

EXIT_OK = 0
EXIT_NONZERO = 1
EXIT_USAGE = 2
EXIT_NOT_FOUND = 3
EXIT_PERMISSION = 4
EXIT_IO = 5
EXIT_REFUSED = 6
EXIT_INCOMPLETE = 7
EXIT_RECORD = 8
EXIT_DECLINED = 9
EXIT_TIMESTAMP = 10
EXIT_INTERRUPTED = 130
EXIT_TERMINATED = 143

METHODS = {
    "zero": "Single-pass overwrite of every addressable byte with 0x00",
    "ata-secure-erase": "ATA SECURITY ERASE UNIT, then a single-pass overwrite of every "
                        "addressable byte with 0x00",
    "nvme-sanitize": "NVMe Sanitize, then a single-pass overwrite of every addressable "
                     "byte with 0x00",
}

PASS, FAIL, INCOMPLETE = "PASS", "FAIL", "INCOMPLETE"


class Refused(Exception):
    """The tool will not touch this device."""


class Problem(Exception):
    """The run cannot give a pass; a certificate that says why is still written."""

    def __init__(self, message: str, outcome: str = INCOMPLETE, code: int = EXIT_INCOMPLETE):
        super().__init__(message)
        self.outcome = outcome
        self.code = code


class Stopped(KeyboardInterrupt):
    """SIGINT, SIGTERM or SIGHUP."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


# ---- small helpers -----------------------------------------------------------
def die(msg: str, code: int) -> NoReturn:
    zerocheck.die(msg, code)


def ok(msg: str) -> None:
    print(f"  {C.grn}ok:{C.rst} {msg}")


def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip("\0 \t\r\n")
    except OSError:
        return ""


def stamp() -> dict[str, str]:
    now = datetime.now(UTC)
    return {"utc": now.strftime("%Y-%m-%d %H:%M:%S (UTC)"),
            "local": now.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z (UTC%:z)")}


def boot_clock() -> float:
    """Seconds since boot, counting any time suspended; immune to clock changes."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def sha256_file(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def clean(text: str | None) -> str:
    return shown(" ".join((text or "").split()))


# ---- the record ----------------------------------------------------------------
class Record:
    """Everything that happened, saved as JSON from before the first write onward."""

    def __init__(self, kind: str):
        now = datetime.now(UTC)
        self.id = f"STZ-{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3).upper()}"
        self.base: Path | None = None
        self.data: dict[str, Any] = {
            "schema": RECORD_SCHEMA, "certificate_id": self.id, "kind": kind,
            "state": "in progress", "result": None, "device": None, "hidden_areas": None,
            "sterilization": None, "verification": None, "os_protection": None,
            "examiner": "", "case_number": "", "notes": "",
            "tool": tool_info(), "host": host_info(),
            "command_line": shlex.join([SCRIPT_NAME, *sys.argv[1:]]), "created": stamp(),
            "events": [], "commands": [],
        }

    def event(self, text: str) -> None:
        self.data["events"].append({"time": stamp()["utc"], "event": text})

    def open_in(self, folder: Path, serial: str) -> None:
        """Create the record on disk, so that even a power cut leaves a trace."""
        folder.mkdir(parents=True, exist_ok=True)
        give_to_user(folder)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", serial).strip("-.") or "no-serial"
        self.base = folder / f"{self.id}_{safe}"
        self.save()

    def path(self, suffix: str) -> Path:
        assert self.base is not None
        return self.base.with_name(self.base.name + suffix)

    def save(self) -> None:
        if self.base is not None:
            text = json.dumps(self.data, indent=2, ensure_ascii=False) + "\n"
            write_file(self.path(".json"), text.encode("utf-8", "backslashreplace"))


def write_file(path: Path, content: bytes, mode: int = 0o444) -> None:
    """Write through a temporary file, flushed to disk, so a file is never half written."""
    fd, tmp = tempfile.mkstemp(prefix=".sterilize-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        give_to_user(Path(tmp))
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def sudo_user() -> pwd.struct_passwd | None:
    try:
        uid = int(os.environ.get("SUDO_UID", ""))
        return pwd.getpwuid(uid) if uid else None
    except (ValueError, KeyError):
        return None


def give_to_user(path: Path) -> None:
    """Records belong to the person who ran sudo, not to root."""
    user = sudo_user()
    if user is not None and path.stat().st_uid == 0:
        os.chown(path, user.pw_uid, user.pw_gid)


def default_output() -> Path:
    """./sterilization-records, in the folder sterilize was run from (sudo keeps it)."""
    return Path.cwd() / "sterilization-records"


def config_path() -> Path:
    """Saved answers, in the home of the person who ran sudo, not root's."""
    user = sudo_user()
    home = Path(user.pw_dir) if user else Path.home()
    return home / ".config" / SCRIPT_NAME / "config.toml"


CONFIG_KEYS = ("examiner", "case", "output")


def load_config() -> dict[str, str]:
    """The examiner, case number and output folder used last time; empty if none."""
    path = config_path()
    try:
        saved = tomllib.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        zerocheck.warn(f"ignoring {shown(str(path))}: {exc}")
        return {}
    return {k: clean(v) for k in CONFIG_KEYS if isinstance(v := saved.get(k), str)}


def make_config_folder() -> None:
    path = config_path()
    for folder in (path.parent.parent, path.parent):
        if not folder.exists():
            folder.mkdir(mode=0o755)
            give_to_user(folder)


def save_config(values: dict[str, str]) -> None:
    """Remember answers for next time. Never stops a run: a failure is only a warning."""
    path = config_path()
    lines = [f"# Saved by {SCRIPT_NAME}: the answers last given. Edit or delete freely.\n"]
    # A JSON string is also a valid TOML basic string.
    lines += [f"{k} = {json.dumps(values[k], ensure_ascii=False)}\n"
              for k in CONFIG_KEYS if values.get(k)]
    try:
        make_config_folder()
        write_file(path, "".join(lines).encode(), mode=0o644)
    except OSError as exc:
        zerocheck.warn(f"could not save {shown(str(path))}: {exc.strerror or exc}")


# ---- signing the certificate ------------------------------------------------------------------
# The examiner's key and certificate live next to the saved answers. The first run makes a
# self-signed pair in the examiner's name; a certificate from a CA can replace it (same file
# name, PKCS#12, passphrase protected).
KEY_FILE = "signing.p12"
CERT_FILE = "signing-certificate.pem"
KEY_YEARS = 10
# An RFC 3161 timestamp authority certifies the time of the signature inside the PDF. Free,
# and only a hash of the signature is sent. PDF readers show its time in the signature.
DEFAULT_TSA = "http://timestamp.digicert.com"
# pyHanko imports a DSA class it never uses here; the warning about it would only confuse.
warnings.filterwarnings("ignore", message="DSA is deprecated", module="pyhanko")


def key_paths() -> tuple[Path, Path]:
    folder = config_path().parent
    return folder / KEY_FILE, folder / CERT_FILE


def read_passphrase(prompt: str) -> bytes:
    """Ask at the terminal without echo. Never read from a pipe or file."""
    if not sys.stdin or not sys.stdin.isatty():
        raise Refused("this step needs a person at a terminal")
    try:
        return getpass.getpass(prompt).encode()
    except EOFError:
        return b""


def open_key(data: bytes, passphrase: bytes) -> Any:
    """A pyHanko signer from PKCS#12 bytes, or None if the passphrase is wrong."""
    from cryptography.hazmat.primitives.serialization import pkcs12
    from pyhanko.sign import signers
    try:      # checked here first: pyHanko logs its own error for a wrong passphrase
        pkcs12.load_key_and_certificates(data, passphrase)
    except ValueError:
        return None
    return signers.SimpleSigner.load_pkcs12_data(data, other_certs=None, passphrase=passphrase)


def make_key(examiner: str) -> Any:
    """A new key and a self-signed certificate in the examiner's name, saved for next time."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    key_path, cert_path = key_paths()
    print(f"\nThere is no signing key yet. {SCRIPT_NAME} will make one for {C.bld}{examiner}{C.rst}"
          f": a private key and a self-signed certificate, kept in {shown(str(key_path.parent))}"
          f"\nand used to sign every certificate from now on. Choose a passphrase to protect it.")
    passphrase = read_passphrase("New passphrase (8 characters or more): ")
    if len(passphrase) < 8:
        die("the passphrase must be 8 characters or more", EXIT_USAGE)
    if read_passphrase("Type it again: ") != passphrase:
        die("the passphrases do not match", EXIT_USAGE)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, examiner)])
    now = dt.datetime.now(UTC)
    usage = x509.KeyUsage(digital_signature=True, content_commitment=True,
                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                          key_cert_sign=False, crl_sign=False, encipher_only=False,
                          decipher_only=False)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365 * KEY_YEARS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(usage, critical=True)
            .sign(key, hashes.SHA256()))
    data = pkcs12.serialize_key_and_certificates(
        examiner.encode(), key, cert, None, serialization.BestAvailableEncryption(passphrase))
    try:
        make_config_folder()
        write_file(key_path, data, mode=0o600)
        write_file(cert_path, cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    except OSError as exc:
        die(f"could not save the signing key: {exc.strerror or exc}", EXIT_RECORD)
    ok(f"saved the signing key {shown(str(key_path))} and its certificate "
                 f"{shown(str(cert_path))}")
    return open_key(data, passphrase)


def load_signer(examiner: str) -> Any:
    """The examiner's signer, made on first use; the passphrase is asked for each run."""
    key_path, _ = key_paths()
    try:
        data = key_path.read_bytes()
    except FileNotFoundError:
        return make_key(examiner)
    except OSError as exc:
        die(f"cannot read the signing key {shown(str(key_path))}: {exc.strerror or exc}",
            EXIT_USAGE)
    for _ in range(3):
        signer = open_key(data, read_passphrase("Passphrase for the signing key: "))
        if signer is not None:
            break
        zerocheck.err("that passphrase does not open the signing key")
    else:
        die("the signing key was not opened (use --no-sign to go on without it)", EXIT_USAGE)
    holder = signer_name(signer)
    if holder != examiner:
        die(f"the signing key is {holder}'s, not {examiner}'s. Give -e \"{holder}\", or move "
            f"{shown(str(key_path))} aside to make a key for {examiner}, or use --no-sign",
            EXIT_USAGE)
    return signer


def signer_name(signer: Any) -> str:
    return signer.signing_cert.subject.native.get("common_name", "")


def signature_info(signer: Any, tsa: str | None) -> dict[str, Any]:
    """What the record says about the signature, known before the PDF exists."""
    cert = signer.signing_cert
    issuer = cert.issuer.native.get("common_name", "")
    return {"method": "PDF digital signature (PAdES, SHA-256)",
            "signer": signer_name(signer),
            "certificate_sha256": hashlib.sha256(cert.dump()).hexdigest(),
            "certificate_issuer": "self-signed" if cert.self_signed else issuer,
            "certificate_valid_until": cert.not_valid_after.strftime("%Y-%m-%d"),
            "timestamp_authority": tsa}


def timestamper(url: str) -> Any:
    from pyhanko.sign.timestamps import HTTPTimeStamper
    return HTTPTimeStamper(url, timeout=15)


def sign_pdf(pdf: bytes, signer: Any, title: str, tsa: str | None = None) -> bytes:
    """The PDF with the examiner's digital signature added, and with a timestamp from the
    timestamp authority if one is given. Any change afterward breaks the signature."""
    import io

    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    meta = signers.PdfSignatureMetadata(
        field_name="Examiner", md_algorithm="sha256", reason=title,
        subfilter=fields.SigSeedSubFilter.PADES)
    writer = IncrementalPdfFileWriter(io.BytesIO(pdf))
    return signers.sign_pdf(writer, meta, signer=signer,
                            timestamper=timestamper(tsa) if tsa else None).getvalue()


def try_timestamped(pdf: bytes, signer: Any, title: str, tsa: str) -> tuple[bytes | None, str]:
    """Sign with the authority's timestamp: (PDF, "") or, if it cannot be had, (None, why)."""
    try:
        return sign_pdf(pdf, signer, title, tsa), ""
    except Exception as exc:     # network, HTTP or a bad reply: all mean no timestamp
        return None, f"{type(exc).__name__}: {exc}".strip(": ")


# ---- OpenTimestamps ---------------------------------------------------------------------------
# The .sha256 file (the hashes of the PDF and the JSON record, which hold the hashes of the
# tool's own files) is timestamped in the Bitcoin blockchain through the public
# OpenTimestamps calendars. Only a hash, salted by the client, leaves this computer.
def ots_command() -> list[str]:
    exe = Path(sys.executable).parent / "ots"      # installed with this tool
    return [str(exe) if exe.exists() else (shutil.which("ots") or "ots"), "--no-cache"]


def ots_attestations(proof: Path) -> tuple[bytes, list[tuple[int, bytes]]]:
    """The file digest a proof is for, and each Bitcoin block it is anchored in, with the
    merkle root that block must have. No blocks while the proof is still pending."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.serialize import StreamDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
    with open(proof, "rb") as f:
        try:
            found = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
        except Exception as exc:     # the library raises its own types for a bad file
            raise OSError(f"{proof.name} is not a valid OpenTimestamps proof ({exc})") from exc
    blocks = {(a.height, bytes(msg)) for msg, a in found.timestamp.all_attestations()
              if isinstance(a, BitcoinBlockHeaderAttestation)}
    return bytes(found.file_digest), sorted(blocks)


def ots_heights(proof: Path) -> list[int]:
    """The Bitcoin blocks a proof is anchored in; empty while it is still pending."""
    return sorted({height for height, _ in ots_attestations(proof)[1]})


# ---- the receipt: a readable account of a complete proof, checked against Bitcoin ------------
# Each block's header comes from two public block explorers, which must agree. The header is
# then checked here: its hash, its proof of work, and the merkle root the proof needs. Only
# the block number is asked for; nothing about the files leaves the computer.
EXPLORERS = ("https://mempool.space/api", "https://blockstream.info/api")


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def http_text(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": SCRIPT_NAME})
    with urllib.request.urlopen(request, timeout=20) as reply:
        return reply.read(4096).decode("ascii").strip()


def fetch_headers(height: int) -> list[tuple[str, bytes]]:
    """(explorer host, 80-byte header) from each explorer that answers consistently."""
    found = []
    for base in EXPLORERS:
        host = base.split("/")[2]
        try:
            block_hash = http_text(f"{base}/block-height/{height}")
            header = bytes.fromhex(http_text(f"{base}/block/{block_hash}/header"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if len(header) == 80 and sha256d(header)[::-1].hex() == block_hash.lower():
            found.append((host, header))
    return found


def check_block(height: int, root: bytes) -> dict[str, Any]:
    """What the receipt says about one block, from its header."""
    headers = fetch_headers(height)
    if not headers:
        raise OSError(f"no block explorer answered for block {height}")
    sources = [host for host, _ in headers]
    if len({header for _, header in headers}) > 1:
        return {"height": height, "sources": sources, "confirmed": False,
                "problem": "the block explorers disagree about this block"}
    header = headers[0][1]
    bits = int.from_bytes(header[72:76], "little")
    target = (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))
    work = int.from_bytes(sha256d(header), "little") <= target
    found_root = header[36:68]
    when = datetime.fromtimestamp(int.from_bytes(header[68:72], "little"), UTC)
    problem = ("" if found_root == root and work else
               "the block's merkle root is not the one the proof needs" if work else
               "the block hash does not meet its own difficulty target")
    return {"height": height, "hash": sha256d(header)[::-1].hex(), "time": when,
            "root_needed": root[::-1].hex(), "root_found": found_root[::-1].hex(),
            "work": work, "difficulty_bits": f"{bits:08x}", "sources": sources,
            "confirmed": not problem, "problem": problem}


def both_times(when: datetime) -> str:
    return (f"{when.astimezone():%Y-%m-%d %H:%M:%S %Z (UTC%:z)} / "
            f"{when:%Y-%m-%d %H:%M:%S} (UTC)")


def receipt_text(target: Path, proof: Path, digest: bytes, blocks: list[dict[str, Any]]) -> str:
    made = stamp()
    lines = ["OpenTimestamps receipt", "=" * 22,
             f"Made by {SCRIPT_NAME} {VERSION} on {made['local']} / {made['utc']}", "",
             f"File:           {target.name}",
             f"File SHA-256:   {digest.hex()}",
             f"Proof:          {proof.name}",
             f"Proof SHA-256:  {sha256_file(proof)}", ""]
    if target.is_file() and sha256_file(target) != digest.hex():
        lines += ["WARNING: the file next to the proof does not have this SHA-256.", ""]
    for b in blocks:
        rows = []
        if "hash" in b:
            match = "match" if b["root_needed"] == b["root_found"] else "NO MATCH"
            rows += [("Block hash", b["hash"]),
                     ("Block time", both_times(b["time"])),
                     ("Merkle root the proof needs", b["root_needed"]),
                     ("Merkle root in the block", f"{b['root_found']}  ({match})"),
                     ("Proof of work", f"{'valid' if b['work'] else 'NOT VALID'} (the block "
                      f"hash {'meets' if b['work'] else 'does not meet'} the target set by "
                      f"its difficulty bits 0x{b['difficulty_bits']})")]
        agree = " (both agree)" if len(b["sources"]) > 1 else " (the other did not answer)"
        rows += [("Header from", f"{', '.join(b['sources'])}{agree}"),
                 ("Result", "confirmed" if b["confirmed"] else b["problem"])]
        width = max(len(label) for label, _ in rows) + 2
        lines.append(f"Bitcoin block {b['height']}")
        lines += [f"  {label + ':':<{width}}{value}" for label, value in rows] + [""]
    good = [b for b in blocks if b["confirmed"]]
    if good:
        first = min(good, key=lambda b: b["time"])
        lines += [f"Result: CONFIRMED. The file existed, with the SHA-256 above, no later than "
                  f"the time of Bitcoin block {first['height']}:", f"  {both_times(first['time'])}"]
    else:
        lines.append("Result: NOT CONFIRMED. See the blocks above.")
    lines += ["", "Notes:",
              "- Bitcoin block times are set by the miner and can be off by up to about two",
              "  hours. The proof shows the file existed by then; it does not show when the",
              "  file was made, or that its contents are true.",
              "- This receipt is a readable account. The proof (.ots) is the evidence, and",
              "  anyone can check it independently: with the OpenTimestamps client, which",
              "  needs a Bitcoin node:",
              f"      ots verify {proof.name}",
              "  at https://opentimestamps.org, or by looking up the block in any block",
              "  explorer and comparing its merkle root with the one above.", ""]
    return "\n".join(lines)


def write_receipt(target: Path, proof: Path) -> tuple[Path, bool]:
    """Check a complete proof against Bitcoin and write FILE.receipt.txt beside it."""
    digest, anchors = ots_attestations(proof)
    blocks = [check_block(height, root) for height, root in anchors]
    path = target.with_name(target.name + ".receipt.txt")
    write_file(path, receipt_text(target, proof, digest, blocks).encode())
    return path, any(b["confirmed"] for b in blocks)


def ots_run(argv: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run([*ots_command(), *argv], capture_output=True, text=True,
                              timeout=120, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return proc.returncode, (proc.stderr + proc.stdout).strip()


def ots_stamp(target: Path) -> Path:
    """Ask the calendars to timestamp a file; returns its proof (FILE.ots)."""
    proof = target.with_name(target.name + ".ots")
    code, out = ots_run(["stamp", str(target)])
    if code != 0 or not proof.exists():
        last = out.splitlines()[-1] if out else f"exit status {code}"
        raise OSError(f"the timestamp was not made: {last}")
    give_to_user(proof)
    os.chmod(proof, 0o644)
    return proof


CALENDAR_LINE = re.compile(r"^Calendar (\S+?):? (.+)$")
PENDING_HOURS = (1, 3)           # usual time from submitting to a complete proof


def ots_upgrade(proof: Path) -> tuple[list[int], dict[str, str]]:
    """Fetch the Bitcoin part of a pending proof. Returns its blocks (empty if still
    pending) and what each calendar answered. A complete proof is left read-only, like the
    other records; it is made writable only while the client may add to it."""
    with contextlib.suppress(OSError):
        os.chmod(proof, 0o644)
    code, out = ots_run(["upgrade", str(proof)])
    heights = ots_heights(proof)
    with contextlib.suppress(OSError):
        os.chmod(proof, 0o444 if heights else 0o644)
    calendars = {m[1]: m[2] for line in out.splitlines()
                 if (m := CALENDAR_LINE.match(line.strip()))}
    if code != 0 and not heights and not calendars:
        last = out.splitlines()[-1] if out else f"exit status {code}"
        raise OSError(f"the timestamp could not be upgraded: {last}")
    with contextlib.suppress(OSError):
        proof.with_name(proof.name + ".bak").unlink()
    return heights, calendars


def rough_age(seconds: float) -> str:
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min"
    return f"{hours // 24} days"


IN_TRANSACTION = re.compile(r"Timestamped by transaction ([0-9a-f]{64}); "
                            r"waiting for (\d+) confirmations")
BLOCK_MINUTES = 10               # Bitcoin's average time between blocks


def tx_progress(txid: str) -> tuple[int, datetime, int] | None:
    """(block, block time, confirmations) for a mined transaction; None if not mined yet.
    Raises OSError if no block explorer answers."""
    for base in EXPLORERS:
        try:
            status = json.loads(http_text(f"{base}/tx/{txid}/status"))
            if not status.get("confirmed"):
                return None
            tip = int(http_text(f"{base}/blocks/tip/height"))
            height = int(status["block_height"])
            return height, datetime.fromtimestamp(status["block_time"], UTC), tip - height + 1
        except (OSError, ValueError, KeyError, TypeError):
            continue
    raise OSError("no block explorer answered")


def pending_lines(proof: Path, calendars: dict[str, str], rerun: bool = True) -> list[str]:
    """Where each calendar is with the proof, how long is left, and what to do."""
    lines: list[str] = []

    def say(text: str) -> None:
        lines.extend(text.split("\n"))

    say(f"  {C.yel}pending:{C.rst} {shown(str(proof))}")
    dated = datetime.fromtimestamp(proof.stat().st_mtime).astimezone()
    age = time.time() - proof.stat().st_mtime
    say(f"    The proof file is dated {dated:%Y-%m-%d %H:%M:%S %Z}, {rough_age(age)} ago.")
    if not calendars:
        say(f"    {C.yel}No calendar answered (offline?). The proof is unchanged.{C.rst}")
    else:
        say(f"    Progress at the {len(calendars)} calendars:")
    width = max((len(h.split("//")[-1]) for h in calendars), default=0)
    blocks_left: list[int] = []
    for url, said in sorted(calendars.items()):
        host = shown(url.split("//")[-1]).ljust(width)
        if said.startswith("Pending"):
            say(f"      {host}  {C.dim}waiting to put it in a Bitcoin transaction{C.rst}")
        elif m := IN_TRANSACTION.match(said):
            txid, need = m[1], int(m[2])
            try:
                mined = tx_progress(txid)
            except OSError:
                say(f"      {host}  in Bitcoin transaction {txid[:16]}..., waiting for "
                    f"{need} confirmations (could not look up how many it has)")
                continue
            if mined is None:
                say(f"      {host}  in Bitcoin transaction {txid[:16]}..., not yet in a block")
                blocks_left.append(need + 1)
            else:
                height, when, have = mined
                say(f"      {host}  {C.grn}in Bitcoin block {height} "
                    f"({when.astimezone():%H:%M:%S}), {min(have, need)} of {need} "
                    f"confirmations{C.rst}")
                blocks_left.append(max(need - have, 0))
        else:
            say(f"      {host}  {C.yel}{shown(said)}{C.rst}")
    low, high = PENDING_HOURS
    if blocks_left:
        left = min(blocks_left)
        if left == 0:
            say("    A calendar has its confirmations; the completed proof should be "
                "available within minutes.")
        else:
            say(f"    The proof is complete once any one calendar has its confirmations: "
                f"about {rough_age(left * BLOCK_MINUTES * 60)} more\n"
                f"    ({left} more Bitcoin block{'s' if left > 1 else ''}, about one every "
                f"{BLOCK_MINUTES} minutes, though the gaps vary).")
    elif age > 12 * 3600:
        say(f"    {C.yel}This is longer than usual ({low} to {high} hours). Check the "
            f"calendars at https://opentimestamps.org.{C.rst}")
    else:
        say(f"    This usually takes {low} to {high} hours from submitting, sometimes longer.")
    if rerun:
        say(f"    Nothing is lost by waiting. Run the same command again later:\n"
            f"      {SCRIPT_NAME} stamp {shown(str(proof))}")
    return lines


def explain_pending(proof: Path, calendars: dict[str, str]) -> None:
    print("\n".join(pending_lines(proof, calendars)))


ANSI = re.compile(r"\033\[[0-9;]*[A-Za-z]")


def screen_rows(lines: list[str]) -> int:
    """How many terminal rows these lines take, counting the ones that wrap."""
    cols = max(shutil.get_terminal_size().columns, 1)
    return sum(max(1, -(-len(ANSI.sub("", line)) // cols)) for line in lines)


class Board:
    """Lines drawn over the last ones on a terminal, so a status updates in place.
    Anywhere else (a pipe, a file) each new status is simply printed below the last."""

    def __init__(self) -> None:
        self.tty = sys.stdout.isatty()
        self.rows = 0

    def draw(self, lines: list[str]) -> None:
        up = f"\033[{self.rows}F" if self.rows else ""
        sys.stdout.write(f"{up}\033[J" if self.tty else "")
        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()
        self.rows = screen_rows(lines) if self.tty else 0

    def clear(self) -> None:
        if self.tty and self.rows:
            sys.stdout.write(f"\033[{self.rows}F\033[J")
            sys.stdout.flush()
        self.rows = 0


def finish_proof(proof: Path) -> int:
    """A complete proof: say so, check it against Bitcoin and write the receipt."""
    blocks = ", ".join(str(h) for h in ots_heights(proof))
    ok(f"{shown(str(proof))}: complete, in Bitcoin block {blocks}")
    target = proof.with_name(proof.name.removesuffix(".ots"))
    try:
        receipt, confirmed = write_receipt(target, proof)
    except OSError as exc:
        zerocheck.warn(f"no receipt was written: {exc.strerror or exc}")
        return EXIT_TIMESTAMP
    if confirmed:
        ok(f"{shown(str(receipt))}: checked against the Bitcoin blockchain")
        return EXIT_OK
    zerocheck.err(f"{shown(str(receipt))}: the proof does NOT check out against the Bitcoin "
                  f"blockchain; see the receipt")
    return EXIT_TIMESTAMP


def recheck(waiting: dict[Path, dict[str, str]], minutes: int, code: int) -> int:
    """Check the pending proofs every few minutes, the status drawn in place, until each is
    complete; then write its receipt. Ctrl-C stops and leaves the proofs as they are."""
    board = Board()
    try:
        while waiting:
            lines = [line for proof, calendars in waiting.items()
                     for line in pending_lines(proof, calendars, rerun=False)]
            due = time.time() + minutes * 60
            while (left := due - time.time()) > 0:
                at = datetime.fromtimestamp(due).astimezone()
                board.draw([*lines, f"    {C.dim}Next check at {at:%H:%M:%S}, in "
                                    f"{int(left) // 60}:{int(left) % 60:02d}. Ctrl-C stops; "
                                    f"the proof is kept as it is.{C.rst}"])
                time.sleep(min(1.0, left) if board.tty else left)
            for proof in list(waiting):
                try:
                    heights, waiting[proof] = ots_upgrade(proof)
                except OSError:
                    heights, waiting[proof] = [], {}    # shown as no answer; tried again
                if heights:
                    board.clear()
                    del waiting[proof]
                    code = max(code, finish_proof(proof))
    except Stopped:
        board.clear()
        names = " ".join(shown(str(p)) for p in waiting)
        zerocheck.warn(f"stopped; still pending, and unchanged. Run again later: "
                       f"{SCRIPT_NAME} stamp {names}")
        return EXIT_INCOMPLETE
    return code


def stamp_files(names: list[str], minutes: int | None = None) -> int:
    """sterilize stamp: timestamp each file, or complete the proof it already has. With
    minutes, pending proofs are checked again that often until they are complete."""
    if not names:
        die("stamp needs at least one file, e.g. FILE.sha256 (see --help)", EXIT_USAGE)
    code = EXIT_OK
    waiting: dict[Path, dict[str, str]] = {}
    for name in names:
        path = Path(name)
        proof = path if path.suffix == ".ots" else path.with_name(path.name + ".ots")
        try:
            if not proof.exists():
                if not path.is_file():
                    raise OSError(f"no such file: {shown(name)}")
                proof = ots_stamp(path)
                if not minutes:
                    ok(f"{shown(str(proof))}: submitted; Bitcoin confirmation takes a "
                       f"few hours. Run {SCRIPT_NAME} stamp {shown(str(proof))} then.")
                    continue
                ok(f"{shown(str(proof))}: submitted")
            heights, calendars = ots_upgrade(proof)
        except OSError as exc:
            zerocheck.err(f"{shown(name)}: {exc.strerror or exc}")
            code = EXIT_TIMESTAMP
            continue
        if heights:
            code = max(code, finish_proof(proof))
        elif minutes:
            waiting[proof] = calendars
        else:
            explain_pending(proof, calendars)
            if code == EXIT_OK:
                code = EXIT_INCOMPLETE
    if waiting:
        code = recheck(waiting, minutes or 0, code)
    return code


def tool_info() -> dict[str, Any]:
    files = {Path(m).name: sha256_file(Path(m))
             for m in (__file__, certificate.__file__, zerocheck.__file__)}
    return {"name": SCRIPT_NAME, "version": VERSION,
            "verification_engine": {"name": "zerocheck", "version": zerocheck.VERSION},
            "sha256": files, "python": platform.python_version(),
            "reportlab": reportlab.Version, "pyhanko": importlib.metadata.version("pyhanko")}


def host_info() -> dict[str, str]:
    try:
        os_name = platform.freedesktop_os_release().get("PRETTY_NAME", "unknown")
    except OSError:
        os_name = "unknown"
    sync = capture(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    return {"os": os_name, "kernel": platform.release(),
            "machine": platform.machine(),
            "clock_synchronized": {"yes": "yes", "no": "no"}.get(sync, "unknown")}


# ---- external tools ---------------------------------------------------------------
def capture(argv: list[str]) -> str:
    """Output of a harmless query, or an empty string."""
    exe = shutil.which(argv[0], path=TOOL_PATH)
    if exe is None:
        return ""
    try:
        done = subprocess.run([exe, *argv[1:]], capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.decode(errors="replace").strip() if done.returncode == 0 else ""


class Tools:
    """Runs disk utilities and keeps every command, exit code and output in the record."""

    def __init__(self, record: Record):
        self.record = record

    def have(self, name: str) -> bool:
        return shutil.which(name, path=TOOL_PATH) is not None

    def run(self, argv: list[str], status: str = "", timeout: float = 120) -> tuple[int, bytes]:
        """Run to completion. With a status text the command is one that must not be cut
        off (a firmware erase), so it has no time limit and Ctrl-C is held off."""
        exe = shutil.which(argv[0], path=TOOL_PATH)
        if exe is None:
            return 127, b""
        entry: dict[str, Any] = {"started": stamp()["utc"], "command": shlex.join(argv)}
        self.record.data["commands"].append(entry)
        guard = hold_signals() if status else contextlib.nullcontext()
        with guard, tempfile.TemporaryFile() as out:
            proc = subprocess.Popen([exe, *argv[1:]], stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            began = boot_clock()
            while True:
                try:
                    code = proc.wait(0.5 if status else timeout)
                    break
                except subprocess.TimeoutExpired:
                    if not status:
                        proc.kill()
                        code = proc.wait()
                        break
                    zerocheck.STATUS.show(f"{status}  {fmt_duration(boot_clock() - began)}")
            zerocheck.STATUS.clear()
            out.seek(0)
            output = out.read()
        text = output.decode("utf-8", "replace")
        binary = b"\0" in output
        entry |= {"finished": stamp()["utc"], "exit_code": code,
                  "output": f"({len(output)} bytes of binary data, sha256 "
                            f"{hashlib.sha256(output).hexdigest()})" if binary else text}
        return code, output

    def text(self, argv: list[str]) -> str:
        return self.run(argv)[1].decode("utf-8", "replace")

    def note(self, text: str) -> None:
        """Explain, next to it in the record, how the last command's output was judged."""
        if self.record.data["commands"]:
            self.record.data["commands"][-1]["note"] = text


@contextlib.contextmanager
def hold_signals():
    old = {s: signal.signal(s, signal.SIG_IGN)
           for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        yield
    finally:
        for s, handler in old.items():
            signal.signal(s, handler)


# ---- which disks does this system run from? ------------------------------------------
# What the record says about the safety checks. Only the result for the chosen disk is kept:
# other disks and the system's mount points have nothing to do with this media.
PROTECTION_CHECKS = ("Before use, the media was confirmed not to be the disk that holds the "
                     "running operating system, and not to be mounted, used as swap, listed in "
                     "/etc/fstab or /etc/crypttab, or in use by LVM, RAID or an unlocked "
                     "encrypted volume.")


@dataclass
class Protection:
    """Physical disks that must never be written, each with the reasons why."""
    disks: dict[str, set[str]] = field(default_factory=dict)
    root: set[str] = field(default_factory=set)

    def add(self, disks: set[str], reason: str) -> None:
        for d in disks:
            self.disks.setdefault(d, set()).add(reason)


def sys_block(name: str) -> Path:
    return SYS / "class/block" / name


def name_of_devno(devno: str) -> str | None:
    link = SYS / "dev/block" / devno
    return Path(os.path.realpath(link)).name if link.exists() else None


def name_of_path(path: str) -> str | None:
    """Kernel name of a block device node, following symlinks such as /dev/disk/by-uuid."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISBLK(st.st_mode):
        return None
    return name_of_devno(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}")


def underlying(name: str, seen: frozenset[str] = frozenset()) -> set[str]:
    """Every block device beneath this one: through partitions, LUKS, LVM, RAID and loops."""
    if name in seen:
        return set()
    seen = seen | {name}
    real = Path(os.path.realpath(sys_block(name)))
    if (real / "partition").exists():
        return underlying(real.parent.name, seen)
    found = {name}
    slaves = real / "slaves"
    if slaves.is_dir():
        for s in slaves.iterdir():
            found |= underlying(s.name, seen)
    backing = read_text(real / "loop/backing_file")
    if backing:
        with contextlib.suppress(OSError):
            st = os.stat(backing)
            below = name_of_devno(f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
            if below:
                found |= underlying(below, seen)
    return found


def unescape(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), text)


def zfs_devices() -> set[str]:
    out = capture(["zpool", "status", "-L", "-P"])
    names = {name_of_path(p) for p in re.findall(r"^\s+(/dev/\S+)", out, re.M)}
    return {n for n in names if n}


def find_protected() -> Protection:
    """Work out the disks in use by this system. Raises Refused if the disk holding the
    root filesystem cannot be positively identified: no answer means no writing."""
    prot = Protection()
    mounts: list[str] = []
    for who in ("self", "1"):
        with contextlib.suppress(OSError):
            mounts += (PROC / who / "mountinfo").read_text(errors="replace").splitlines()
    if not mounts:
        raise Refused("cannot read the list of mounted filesystems, so the OS disk is unknown")

    for line in dict.fromkeys(mounts):
        left, _, right = line.partition(" - ")
        cols, info = left.split(), right.split()
        if len(cols) < 5 or len(info) < 2:
            continue
        devno, where, fstype, source = cols[2], unescape(cols[4]), info[0], unescape(info[1])
        names: set[str] = set()
        direct = name_of_devno(devno)
        if direct:
            names.add(direct)
        if source.startswith("/dev/") and (n := name_of_path(source)):
            names.add(n)
        if fstype == "btrfs":    # may span several disks; its device number is anonymous
            names |= {p.name for p in (SYS / "fs/btrfs").glob("*/devices/*")}
        if fstype == "zfs":
            names |= zfs_devices()
        disks = set().union(*(underlying(n) for n in names)) if names else set()
        prot.add(disks, f"mounted at {where}")
        if where == "/":
            prot.root |= disks

    with contextlib.suppress(OSError):
        for line in (PROC / "swaps").read_text().splitlines()[1:]:
            path = unescape(line.split()[0])
            name = name_of_path(path)
            if name is None:
                with contextlib.suppress(OSError):
                    st = os.stat(path)
                    name = name_of_devno(f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
            if name:
                prot.add(underlying(name), "swap")

    # Disks this system is set up to use, even if not mounted right now.
    tags = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid",
            "PARTLABEL": "by-partlabel", "ID": "by-id"}
    for file, column in (("fstab", 0), ("crypttab", 1)):
        for line in read_text(ETC / file).splitlines():
            cols = line.split()
            if line.lstrip().startswith("#") or len(cols) <= column:
                continue
            spec = unescape(cols[column])
            tag, eq, value = spec.partition("=")
            if eq and tag in tags:
                spec = str(DEV / "disk" / tags[tag] / value.strip('"'))
            if name := name_of_path(spec):
                prot.add(underlying(name), f"listed in /etc/{file}")

    physical = {d for d in prot.root if WHOLE_DISK.fullmatch(d)}
    if not physical:
        raise Refused("cannot positively identify the physical disk this system runs from "
                      "(for example, a live USB session), so no disk can be ruled safe")
    return prot


def wwid(name: str) -> str:
    base = SYS / "block" / name
    return read_text(base / "wwid") or read_text(base / "device/wwid")


def holders(name: str) -> set[str]:
    real = Path(os.path.realpath(sys_block(name)))
    found = set()
    for folder in (real / "holders", *real.glob(f"{name}*/holders")):
        if folder.is_dir():
            found |= {p.name for p in folder.iterdir()}
    return found


def summarize(reasons: set[str], limit: int = 3) -> str:
    """A short form of the reasons a disk is protected: a few mount points, swap, and a
    count of snap mounts instead of one entry each."""
    mounts = sorted(r.removeprefix("mounted at ") for r in reasons if r.startswith("mounted at "))
    snaps = [m for m in mounts if m.startswith("/snap/")]
    others = [m for m in mounts if not m.startswith("/snap/")]
    parts = others[:limit]
    if len(others) > limit:
        parts.append(f"{len(others) - limit} more mounts")
    if parts:
        parts[0] = f"mounted at {parts[0]}"
    if "swap" in reasons:
        parts.append("swap")
    if snaps:
        parts.append(f"{len(snaps)} snap mount{'s' if len(snaps) != 1 else ''}")
    return ", ".join(parts or sorted(r for r in reasons if not r.startswith("mounted at ")))


def why_refused(name: str, prot: Protection, full: bool = False) -> str | None:
    """The reason this disk may not be used, or None. Short unless full is set."""
    if name in prot.disks:
        role = "holds the running operating system" if name in prot.root else "is in use"
        reasons = prot.disks[name]
        return f"{name} {role}: " + ("; ".join(sorted(reasons)) if full else summarize(reasons))
    mine = wwid(name)
    if mine:
        for other in prot.disks:
            if wwid(other) == mine:
                return f"{name} has the same hardware ID as {other}, which this system uses"
    if held := holders(name):
        return (f"{name} is in use by {', '.join(sorted(held))} "
                "(LVM, RAID or an unlocked encrypted volume)")
    return None


def is_candidate(name: str) -> bool:
    return WHOLE_DISK.fullmatch(name) is not None


def resolve_target(arg: str) -> str:
    try:
        st = os.stat(arg)
    except FileNotFoundError:
        die(f"not found: {shown(arg)}", EXIT_NOT_FOUND)
    except OSError as exc:
        die(f"cannot read {shown(arg)}: {exc.strerror}", EXIT_PERMISSION)
    if not stat.S_ISBLK(st.st_mode):
        die(f"{shown(arg)} is not a disk; give a whole disk such as /dev/sdb", EXIT_USAGE)
    name = name_of_devno(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}")
    if name is None:
        raise Refused(f"the kernel does not list {shown(arg)}")
    real = Path(os.path.realpath(sys_block(name)))
    if (real / "partition").exists():
        raise Refused(f"{name} is a partition; give the whole disk, /dev/{real.parent.name}")
    if not is_candidate(name):
        raise Refused(f"{name} is not a physical disk (loop, RAID, LVM, encrypted, optical, "
                      "RAM and network devices are not accepted)")
    return name


# ---- identity -----------------------------------------------------------------------
@dataclass
class Device:
    name: str
    path: str
    devno: str = ""
    diskseq: str = ""
    size: int = 0
    logical_sector: int = 0
    physical_sector: int = 0
    transport: str = ""
    media_type: str = ""
    make: str = ""
    make_basis: str = ""
    model: str = ""
    serial: str = ""
    firmware: str = ""
    identity_source: str = ""
    bridge: str = ""             # what a USB adapter calls itself, if not the drive's identity
    removable: bool = False      # media marked removable: flash drives, card readers
    ata_identity: str = ""       # whether the answer to `hdparm -I` was used, and why
    existing_content: list[str] = field(default_factory=list)
    ata: dict[str, Any] = field(default_factory=dict)


# How a USB card reader names itself, as opposed to a flash drive.
CARD_READER = re.compile(r"SD|MMC|CF|card|reader|multi", re.IGNORECASE)

# Model-number prefixes of ATA and NVMe drives, which do not report a manufacturer.
MAKES = (("WDC", "Western Digital"), ("WD ", "Western Digital"),
         ("WD_", "Western Digital"), ("WD", "Western Digital"), ("HGST", "HGST"),
         ("HITACHI", "Hitachi"), ("SAMSUNG", "Samsung"), ("SANDISK", "SanDisk"),
         ("TOSHIBA", "Toshiba"), ("KIOXIA", "Kioxia"), ("KINGSTON", "Kingston"),
         ("CRUCIAL", "Crucial"), ("CT", "Crucial"), ("MICRON", "Micron"), ("MTFD", "Micron"),
         ("INTEL", "Intel"), ("SEAGATE", "Seagate"), ("ST", "Seagate"), ("SK HYNIX", "SK hynix"),
         ("HFS", "SK hynix"), ("PNY", "PNY"), ("CORSAIR", "Corsair"), ("SABRENT", "Sabrent"),
         ("ADATA", "ADATA"), ("TRANSCEND", "Transcend"), ("LEXAR", "Lexar"))
SD_MAKERS = {0x02: "Toshiba/Kioxia", 0x03: "SanDisk", 0x1B: "Samsung", 0x28: "Lexar",
             0x74: "Transcend"}


def guess_make(model: str) -> str:
    up = model.upper()
    for prefix, make in MAKES:
        if up.startswith(prefix) and (len(prefix) > 2 or re.match(prefix + r"[ _-]?\d", up)):
            return make
    return ""


def parse_hdparm_identity(text: str) -> dict[str, Any]:
    """The parts of `hdparm -I` this tool relies on. Empty if it is not an ATA identity."""
    def grab(pattern: str) -> str:
        m = re.search(pattern, text, re.M)
        return m[1].strip() if m else ""

    model, serial = grab(r"^\s*Model Number:\s*(.+)$"), grab(r"^\s*Serial Number:\s*(.+)$")
    sectors = grab(r"LBA48\s+user addressable sectors:\s*(\d+)") or \
        grab(r"LBA\s+user addressable sectors:\s*(\d+)")
    if not (model and serial and sectors and (model + serial).isprintable()):
        return {}
    size = grab(r"Logical\s+Sector size:\s*(\d+)") or grab(r"Logical/Physical Sector size:\s*(\d+)")
    sec = text.split("\nSecurity:", 1)[1] if "\nSecurity:" in text else ""

    def flag(word: str) -> bool | None:
        m = re.search(rf"^[ \t]*(not)?[ \t]+{word}[ \t]*$", sec, re.M)
        return None if m is None else m[1] is None

    return {"model": model, "serial": serial, "firmware": grab(r"Firmware Revision:\s*(.+)$"),
            "sectors": int(sectors), "sector_size": int(size or 512),
            "rotation": grab(r"Nominal Media Rotation Rate:\s*(.+)$"),
            "security": {w: flag(w) for w in ("supported", "enabled", "locked", "frozen")},
            "erase_minutes": grab(r"(\d+)min for SECURITY ERASE UNIT")}


def kernel_size(name: str) -> int:
    return int(read_text(SYS / "block" / name / "size") or 0) * 512


def judge_ata_identity(ata: dict[str, Any], code: int, size: int) -> str:
    """Whether an `hdparm -I` answer describes this media. A USB adapter or flash drive may
    answer with an empty or invented identity, so it is believed only if the capacity fits."""
    if code == 127:
        return "Not checked: hdparm is not installed."
    if not ata:
        return ("Not used: the answer has no model number, serial number and sector count, so "
                "it is not an ATA identity. This device does not identify itself through ATA "
                "commands, and its identity comes from the Linux kernel and udev instead.")
    reported = ata["sectors"] * ata["sector_size"]
    if not 0 <= reported - size <= size * 0.05:
        return (f"Not used: it reports {n_bytes(reported)}, but the device has "
                f"{n_bytes(size)}, so it does not describe this media.")
    return "Used: the drive's own ATA IDENTIFY data, which matches the device's capacity."


def identify(name: str, tools: Tools | None) -> Device:
    """Read the disk's identity from the drive itself where possible."""
    base = SYS / "block" / name
    dev = Device(name=name, path=str(DEV / name), devno=read_text(base / "dev"),
                 diskseq=read_text(base / "diskseq"), size=kernel_size(name),
                 logical_sector=int(read_text(base / "queue/logical_block_size") or 0),
                 physical_sector=int(read_text(base / "queue/physical_block_size") or 0))
    columns = "VENDOR,MODEL,SERIAL,REV,TRAN,ROTA"
    try:
        listing = json.loads(capture(["lsblk", "-d", "-J", "-o", columns, dev.path]))
        info = {k: clean(str(v)) for k, v in listing["blockdevices"][0].items()
                if v not in (None, "")}
    except (ValueError, KeyError, IndexError):
        info = {}
    dev.transport = info.get("tran", "") or ("mmc" if name.startswith("mmcblk") else "")
    dev.model, dev.serial = info.get("model", ""), info.get("serial", "")
    dev.firmware = info.get("rev", "")
    dev.removable = read_text(base / "removable") == "1"
    vendor = info.get("vendor", "")
    dev.identity_source = "Linux kernel and udev"
    if name.startswith("nvme"):
        dev.model = clean(read_text(base / "device/model")) or dev.model
        dev.serial = clean(read_text(base / "device/serial")) or dev.serial
        dev.firmware = clean(read_text(base / "device/firmware_rev")) or dev.firmware
        dev.media_type, dev.identity_source = "NVMe SSD", "NVMe Identify Controller"
    elif name.startswith("mmcblk"):
        dev.model = clean(read_text(base / "device/name")) or dev.model
        dev.serial = clean(read_text(base / "device/serial")) or dev.serial
        dev.firmware = clean(read_text(base / "device/fwrev")) or dev.firmware
        dev.media_type = "SD card or eMMC"
        dev.identity_source = "card identification register (CID)"
        with contextlib.suppress(ValueError):
            manfid = int(read_text(base / "device/manfid"), 16)
            dev.make = SD_MAKERS.get(manfid, f"manufacturer ID 0x{manfid:02x}")
            dev.make_basis = f"from CID manufacturer ID 0x{manfid:02x}"
    elif dev.transport == "usb":
        if not dev.removable:
            dev.media_type = "USB mass storage device"
        elif CARD_READER.search(f"{vendor} {dev.model}"):
            dev.media_type = "Memory card in a USB card reader"
        else:
            dev.media_type = "USB flash drive"
    elif name.startswith("vd"):
        dev.media_type, vendor = "virtual disk", ""
    else:
        dev.media_type = "Hard disk drive" if info.get("rota") == "True" else "Solid state drive"

    if name.startswith("sd") and tools is not None:
        code, raw = tools.run(["hdparm", "-I", dev.path])
        ata = parse_hdparm_identity(raw.decode("utf-8", "replace"))
        dev.ata_identity = judge_ata_identity(ata, code, dev.size)
        if code != 127:
            tools.note(dev.ata_identity)
        if dev.ata_identity.startswith("Used"):
            dev.ata = ata
            if dev.transport == "usb" and clean(ata["serial"]) != dev.serial:
                dev.bridge = clean(f"{vendor} {dev.model}, serial {dev.serial or 'none'}")
            dev.model, dev.serial = clean(ata["model"]), clean(ata["serial"])
            dev.firmware = clean(ata["firmware"])
            dev.identity_source = "drive's own ATA IDENTIFY data"
            vendor = ""
            if ata["rotation"]:
                ssd = "solid" in ata["rotation"].lower()
                dev.media_type = "Solid state drive" if ssd else (
                    f"Hard disk drive, {ata['rotation']} rpm")
            if dev.transport == "usb":
                dev.media_type += " in a USB adapter"
    if not dev.make:
        if vendor and vendor.upper() != "ATA" and not vendor.startswith("0x"):
            dev.make, dev.make_basis = vendor, "reported by the device"
        elif made := guess_make(dev.model):
            dev.make, dev.make_basis = made, "inferred from the model number"
    return dev


def contents(name: str) -> list[str]:
    """One line for each thing found on the disk now, to help spot a wrong choice."""
    try:
        tree = json.loads(capture(["lsblk", "-J", "-o", "NAME,SIZE,FSTYPE,LABEL,PTTYPE",
                                   str(DEV / name)]))["blockdevices"][0]
    except (ValueError, KeyError, IndexError):
        return []
    lines = []

    def walk(node: dict[str, Any], top: bool) -> None:
        parts = [node.get("fstype") or "", f'"{node["label"]}"' if node.get("label") else ""]
        if top and node.get("pttype"):
            parts.insert(0, f"{node['pttype']} partition table")
        if not top or any(parts):
            lines.append(clean(" ".join([node["name"], node.get("size") or "", *parts])))
        for child in node.get("children", []):
            walk(child, False)

    walk(tree, True)
    return lines


def fingerprint(name: str) -> tuple[str, ...]:
    """Changes if the disk behind this name is swapped for another."""
    base = SYS / "block" / name
    return (read_text(base / "dev"), read_text(base / "diskseq"), wwid(name),
            read_text(base / "device/serial") or read_text(base / "serial"))


# ---- areas the operating system cannot see ----------------------------------------------
def parse_max_sectors(text: str) -> tuple[int, int] | None:
    """(visible, native) sectors from `hdparm -N`, or None if there is no sound answer."""
    m = re.search(r"max sectors\s*=\s*(\d+)/(\d+)", text)
    if not m or "invalid" in text:
        return None
    visible, native = int(m[1]), int(m[2])
    return (visible, native) if 1 < visible <= native else None


def parse_dco(text: str) -> int | None:
    m = re.search(r"Real max sectors:\s*(\d+)", text)
    return int(m[1]) if m and int(m[1]) > 1 else None


def hidden_areas(dev: Device, tools: Tools) -> dict[str, Any]:
    """Look for an HPA, DCO or adapter that hides sectors. Reads only; changes nothing."""
    out: dict[str, Any] = {"status": "undetermined", "summary": "", "visible_sectors": None,
                           "native_sectors": None, "dco_sectors": None, "hpa": None, "dco": None}

    def done(status: str, summary: str) -> dict[str, Any]:
        out.update(status=status, summary=summary)
        return out

    if dev.name.startswith("nvme"):
        text = "HPA and DCO are ATA features and do not exist on NVMe drives."
        ctrl = nvme_identify(dev.path, tools)
        if ctrl is None:
            text += " Unallocated NVMe capacity could not be read."
        elif ctrl["unallocated"]:
            text += (f" The drive reports {human_bytes(ctrl['unallocated'])} of capacity not "
                     "assigned to any namespace, which is not accessible here.")
        others = [n for n in nvme_namespaces(dev.name) if n != dev.name]
        if others:
            text += f" Other namespaces on this drive, not covered: {', '.join(others)}."
        return done("not applicable", text)
    if dev.name.startswith("mmcblk"):
        text = "HPA and DCO are ATA features and do not exist on SD cards or eMMC."
        if (SYS / "block" / f"{dev.name}boot0").exists():
            text += " The eMMC boot partitions are separate devices and are not covered."
        return done("not applicable", text)
    if not dev.ata:
        if dev.transport == "usb" and dev.removable:
            return done("not applicable", "HPA and DCO are ATA features. USB flash drives and "
                        "memory cards do not use ATA commands, so they have neither.")
        if not tools.have("hdparm"):
            return done("undetermined", "Could not be determined: hdparm is not installed.")
        if dev.transport == "usb":
            return done("undetermined", "Could not be determined: the device did not answer ATA "
                        "commands. That is expected of USB-to-NVMe adapters and of some flash "
                        "drives, which do not use ATA. A SATA drive in a USB adapter can be "
                        "checked by connecting it directly.")
        if dev.transport in ("sata", "ata", ""):
            return done("undetermined",
                        "Could not be determined: the drive did not answer ATA commands.")
        return done("not applicable", "HPA and DCO are ATA features; this is not an ATA drive.")

    ata_bytes = dev.ata["sectors"] * dev.ata["sector_size"]
    out["visible_sectors"] = dev.ata["sectors"]
    if dev.transport == "usb" and ata_bytes > dev.size:
        return done("detected", f"The USB adapter hides the last {n_bytes(ata_bytes - dev.size)} "
                    "of the drive. Connect the drive directly to reach them.")
    limits = parse_max_sectors(tools.text(["hdparm", "-N", dev.path]))
    dco = parse_dco(tools.text(["hdparm", "--dco-identify", dev.path]))
    unit = dev.ata["sector_size"]
    if limits and limits[0] != dev.ata["sectors"]:
        limits = None            # contradicts the drive's identity data: do not trust it
    if limits:
        out["native_sectors"] = limits[1]
        out["hpa"] = limits[0] < limits[1]
    top = limits[1] if limits else dev.ata["sectors"]
    if dco and dco >= top:
        out["dco_sectors"] = dco
        out["dco"] = dco > top
    found = []
    if out["hpa"]:
        found.append(f"HPA hiding {n_bytes((limits[1] - limits[0]) * unit)}")
    if out["dco"]:
        found.append(f"DCO hiding {n_bytes((dco - top) * unit)}")
    if found:
        return done("detected", "Detected: " + " and ".join(found) + ".")
    if out["hpa"] is None:
        return done("undetermined", "Could not be determined: the drive or its adapter did not "
                    "give a usable answer for an HPA.")
    tail = "no DCO restriction found" if out["dco"] is False else (
        "the drive did not answer the DCO query, which many newer drives no longer support")
    return done("none found", f"No HPA found; {tail}.")


def remove_hidden(dev: Device, hidden: dict[str, Any], tools: Tools, record: Record) -> None:
    """Remove an HPA, then a DCO. Raises Problem when the drive needs a power cycle."""
    if not (hidden["hpa"] or hidden["dco"]):
        raise Problem(f"hidden area cannot be removed by this tool. {hidden['summary']}")
    sure = "--yes-i-know-what-i-am-doing"
    if hidden["hpa"]:
        record.event(f"Removing HPA: restoring {hidden['native_sectors']} sectors")
        code, _ = tools.run(["hdparm", sure, "-N", f"p{hidden['native_sectors']}", dev.path])
    else:
        record.event("Removing DCO: restoring factory configuration")
        code, _ = tools.run(["hdparm", sure, "--dco-restore", dev.path])
    if code:
        raise Problem("the drive refused to remove the hidden area; it may need a power cycle "
                      "or a direct SATA connection")
    with contextlib.suppress(OSError):
        (SYS / "block" / dev.name / "device/rescan").write_text("1")
    raise Problem("the hidden area was removed from the drive's settings. Power the drive off "
                  "and on, then run the same command again so the full capacity is sterilized")


# ---- NVMe -----------------------------------------------------------------------------
def nvme_identify(path: str, tools: Tools) -> dict[str, Any] | None:
    code, raw = tools.run(["nvme", "id-ctrl", path, "--raw-binary"])
    if code or len(raw) < 4096:
        return None
    return {"serial": raw[4:24].decode("ascii", "replace").strip(),
            "unallocated": int.from_bytes(raw[296:312], "little"),
            "sanicap": struct.unpack_from("<I", raw, 328)[0]}


def nvme_controllers(name: str) -> list[str]:
    """Controllers behind a namespace. With NVMe multipath the parent is a subsystem."""
    parent = Path(os.path.realpath(SYS / "block" / name / "device"))
    if re.fullmatch(r"nvme\d+", parent.name):
        return [parent.name]
    return sorted(p.name for p in parent.glob("nvme*") if re.fullmatch(r"nvme\d+", p.name))


def nvme_namespaces(name: str) -> list[str]:
    parent = os.path.realpath(SYS / "block" / name / "device")
    return sorted(p.name for p in (SYS / "block").glob("nvme*n*")
                  if os.path.realpath(p / "device") == parent)


def check_nvme_sanitize(dev: Device, tools: Tools) -> tuple[str, int]:
    """(controller path, action). Sanitize erases every namespace on the drive, so it is
    allowed only when the chosen disk is the only one there."""
    if not dev.name.startswith("nvme"):
        raise Refused("nvme-sanitize works only on NVMe drives")
    if nvme_namespaces(dev.name) != [dev.name]:
        raise Refused("sanitize erases every namespace on the drive, and this one has others")
    ctrls = nvme_controllers(dev.name)
    if len(ctrls) != 1:
        raise Refused("cannot tell which NVMe controller belongs to this disk")
    path = str(DEV / ctrls[0])
    info = nvme_identify(path, tools)
    if info is None:
        raise Refused("cannot read the NVMe controller (is nvme-cli installed?)")
    if clean(info["serial"]) != dev.serial:
        raise Refused("the NVMe controller's serial number does not match this disk")
    if info["sanicap"] & 0b010:
        return path, 2           # block erase
    if info["sanicap"] & 0b001:
        return path, 4           # crypto erase
    raise Refused("this drive supports neither block erase nor crypto erase sanitize")


def nvme_sanitize(path: str, action: int, tools: Tools) -> str:
    what = {2: "block erase", 4: "crypto erase"}[action]
    code, _ = tools.run(["nvme", "sanitize", path, f"--sanact={action}"],
                        status=f"Starting NVMe sanitize ({what})")
    if code:
        raise Problem("the drive refused the NVMe sanitize command", FAIL, EXIT_IO)
    began, misses = boot_clock(), 0
    while True:
        code, raw = tools.run(["nvme", "get-log", path, "--log-id=0x81", "--log-len=512",
                               "--raw-binary"])
        state = struct.unpack_from("<H", raw, 2)[0] & 0b111 if not code and len(raw) >= 4 else None
        if state in (1, 4):
            return what
        if state == 3:
            raise Problem("the drive reports that NVMe sanitize failed", FAIL, EXIT_IO)
        misses = 0 if state == 2 else misses + 1
        if misses > 10:
            raise Problem("the drive does not report the progress of the sanitize", FAIL, EXIT_IO)
        done = struct.unpack_from("<H", raw, 0)[0] / 65536 * 100 if state == 2 else 0
        zerocheck.STATUS.show(f"NVMe sanitize ({what})  {done:5.1f}%  "
                              f"{fmt_duration(boot_clock() - began)}", force=True)
        # Keep only the latest status query in the record, not one for each poll.
        tools.record.data["commands"].pop()
        time.sleep(2)


# ---- ATA secure erase --------------------------------------------------------------------
def check_ata_erase(dev: Device) -> None:
    if not dev.ata:
        raise Refused("ata-secure-erase needs a drive that answers ATA commands")
    if dev.transport == "usb":
        raise Refused("ata-secure-erase through a USB adapter can lock the drive for good; "
                      "connect it directly by SATA")
    sec = dev.ata["security"]
    if not sec["supported"]:
        raise Refused("this drive does not support ATA secure erase")
    if sec["enabled"] is not False or sec["locked"] is not False:
        raise Refused("this drive already has an ATA password set")
    if sec["frozen"] is not False:
        raise Refused("the drive's security is frozen by the BIOS; suspend and resume the "
                      "computer, or unplug and replug the drive, then try again")


def ata_erase(dev: Device, tools: Tools) -> None:
    user = ["--user-master", "u"]
    tools.run(["hdparm", *user, "--security-set-pass", ATA_PASSWORD, dev.path])
    minutes = dev.ata["erase_minutes"]
    expect = f" (drive's estimate: {minutes} min)" if minutes else ""
    code, _ = tools.run(["hdparm", *user, "--security-erase", ATA_PASSWORD, dev.path],
                        status=f"ATA secure erase{expect}, do not unplug")
    after = parse_hdparm_identity(tools.text(["hdparm", "-I", dev.path]))
    unlocked = bool(after) and after["security"]["enabled"] is False
    if not unlocked:
        tools.run(["hdparm", *user, "--security-disable", ATA_PASSWORD, dev.path])
        after = parse_hdparm_identity(tools.text(["hdparm", "-I", dev.path]))
        unlocked = bool(after) and after["security"]["enabled"] is False
    if not unlocked:
        raise Problem("ATA secure erase failed and the drive may still be locked. The user "
                      f"password is: {ATA_PASSWORD}", FAIL, EXIT_IO)
    if code:
        raise Problem("ATA secure erase failed; the drive is not locked", FAIL, EXIT_IO)


# ---- writing and verifying ----------------------------------------------------------------
def device_size(fd: int) -> int:
    return struct.unpack("Q", fcntl.ioctl(fd, BLKGETSIZE64, b"\0" * 8))[0]


def io_sectors(name: str) -> tuple[int, int] | None:
    """(read, written) 512-byte sectors the kernel has moved to and from the device."""
    cols = read_text(SYS / "block" / name / "stat").split()
    on = read_text(SYS / "block" / name / "queue/iostats") != "0"
    return (int(cols[2]), int(cols[6])) if on and len(cols) > 6 else None


def moved(name: str, before: tuple[int, int] | None, which: int) -> int | None:
    after = io_sectors(name)
    return (after[which] - before[which]) * 512 if before and after else None


def overwrite(fd: int, size: int, section: dict[str, Any]) -> None:
    """Write zeros to every byte, straight to the device (O_DIRECT), in order."""
    began = boot_clock()
    section["bytes_written"] = 0
    view = memoryview(mmap.mmap(-1, CHUNK))     # page-aligned and zero-filled by the kernel
    while (at := section["bytes_written"]) < size:
        n = os.pwrite(fd, view[:min(CHUNK, size - at)], at)
        if n <= 0:
            raise OSError(errno.EIO, "the device accepted no data")
        section["bytes_written"] = at = at + n
        rate = at / max(boot_clock() - began, 1e-6)
        zerocheck.STATUS.show(
            f"Sterilizing {at * 100 / size:5.1f}%  {human_bytes(at)} of {human_bytes(size)}"
            f"   {human_bytes(rate)}/s   ETA {fmt_duration((size - at) / rate)}")
    zerocheck.STATUS.show("Flushing the drive's write cache", force=True)
    os.fsync(fd)                 # an error here means data did not reach the media
    zerocheck.STATUS.clear()


def engine_self_test() -> list[dict[str, Any]]:
    """Known-answer test of zerocheck, run before every job: it must pass a file of zeros
    and must find a single non-zero byte wherever it is."""
    size = zerocheck.CHUNK * 2 + 4096 + 512
    cases = [("all zeros", None), ("first byte", 0), ("last byte of a read", zerocheck.CHUNK - 1),
             ("first byte of the next read", zerocheck.CHUNK), ("last byte", size - 1)]
    results = []
    with tempfile.TemporaryDirectory(prefix="sterilize-test-") as tmp:
        for label, at in cases:
            path = Path(tmp) / "sample"
            with open(path, "wb") as f:
                f.truncate(size)
                if at is not None:
                    f.seek(at)
                    f.write(b"\x01")
            scan = zerocheck.Scan(size, True, False)
            zerocheck.run_scan(str(path), scan, time.monotonic())
            ok = (scan.first == at and scan.checked == size
                  and scan.nonzero_bytes == (at is not None))
            results.append({"case": label, "passed": ok})
            if not ok:
                raise Problem(f"zerocheck failed its self-test ({label})", FAIL, EXIT_IO)
    zerocheck.STATUS.clear()
    return results


def verify(dev: Device, fd: int, want_all: bool, section: dict[str, Any]) -> None:
    """Read the whole disk with zerocheck and judge the result as zerocheck does."""
    size = device_size(fd)
    section.update(device_bytes=size, bytes_checked=0)
    fcntl.ioctl(fd, BLKFLSBUF, 0)    # drop cached data; zerocheck also does this its own way
    scan = zerocheck.Scan(size, want_all, False)
    before = io_sectors(dev.name)
    try:
        zerocheck.run_scan(dev.path, scan, time.monotonic())
    finally:
        zerocheck.STATUS.clear()
        section["bytes_checked"] = scan.checked
        section["direct_reads"] = scan.direct
        section["bytes_read_from_device"] = moved(dev.name, before, 0)
        section["first_nonzero_offset"] = scan.first
        if scan.first is not None and want_all:
            section["last_nonzero_offset"] = scan.last
            section["nonzero_bytes"] = scan.nonzero_bytes
            section["nonzero_regions"] = scan.regions
    if scan.first is not None:
        how = "" if want_all else " (stopped there)"
        section["result"] = f"NOT ZERO: first non-zero byte at {fmt_offset(scan.first)}{how}"
        raise Problem("the media is not sterile: non-zero data was found", FAIL, EXIT_NONZERO)
    if size == 0 or scan.checked != size:
        section["result"] = f"SHORT READ: {scan.checked:,} of {n_bytes(size)}"
        raise Problem("not every byte could be read", FAIL, EXIT_IO)
    got = section["bytes_read_from_device"]
    if got and got < size:
        section["result"] = f"NOT PROVEN: only {n_bytes(got)} came from the device"
        raise Problem("some data came from memory, not from the media; run it again")
    section["result"] = "ZERO: every byte read is zero"


@contextlib.contextmanager
def timed(section: dict[str, Any]):
    section["started"], began = stamp(), boot_clock()
    try:
        yield
    finally:
        section["finished"] = stamp()
        section["duration_seconds"] = round(boot_clock() - began, 3)


@contextlib.contextmanager
def stay_awake():
    """Keep the computer from sleeping; ends by itself if this process dies."""
    exe = shutil.which("systemd-inhibit", path=TOOL_PATH)
    proc = None
    if exe:
        with contextlib.suppress(OSError):
            proc = subprocess.Popen(
                [exe, "--what=sleep:shutdown:idle:handle-lid-switch", f"--who={SCRIPT_NAME}",
                 "--why=Media sterilization in progress", "cat"],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
    try:
        yield
    finally:
        if proc:
            proc.stdin.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(5)


def open_exclusive(dev: Device, write: bool) -> int:
    """Claim the whole disk. The kernel itself refuses this (EBUSY) if the disk or any
    partition is mounted, used as swap, or part of active LVM, RAID or LUKS. While it is
    held, nothing else can mount or claim the disk."""
    flags = os.O_EXCL | os.O_CLOEXEC | (os.O_RDWR | os.O_DIRECT if write else os.O_RDONLY)
    try:
        fd = os.open(dev.path, flags)
    except OSError as exc:
        if exc.errno == errno.EBUSY:
            raise Refused(f"the kernel reports that {dev.name} is in use") from exc
        if exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise Refused(f"{dev.name} is read-only (write blocker or lock switch?)") from exc
        raise
    st = os.fstat(fd)
    if f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" != dev.devno:
        os.close(fd)
        raise Refused(f"{dev.path} no longer points to the disk you chose")
    if write and struct.unpack("i", fcntl.ioctl(fd, BLKROGET, b"\0" * 4))[0]:
        os.close(fd)
        raise Refused(f"{dev.name} is read-only (write blocker or lock switch?)")
    return fd


# ---- the two jobs ---------------------------------------------------------------------------
def run_job(args: argparse.Namespace, record: Record, dev: Device, mark: tuple[str, ...]) -> None:
    """Sterilize (if asked) and verify. Returns only on a full pass; otherwise raises."""
    data, tools = record.data, Tools(record)
    wiping = args.command == "wipe"

    def same_disk(when: str) -> None:
        if fingerprint(dev.name) != mark or device_size(fd) != dev.size:
            raise Problem(f"the disk changed or was disconnected {when}", FAIL, EXIT_IO)

    fd = open_exclusive(dev, wiping)
    try:
        record.event("Disk opened for exclusive use" + ("" if wiping else ", read-only"))
        same_disk("before the start")
        if wiping:
            if reason := why_refused(dev.name, find_protected()):
                raise Refused(reason)
            record.event("OS disk protection checked again: not an OS disk")
            hidden = data["hidden_areas"]
            if hidden["status"] == "detected":
                remove_hidden(dev, hidden, tools, record)
            part = data["sterilization"] = {
                "method": args.method, "description": METHODS[args.method], "pattern": "0x00",
                "passes": 1, "firmware_erase": None, "device_bytes": dev.size,
                "bytes_written": 0, "result": "NOT COMPLETED"}
            with timed(part):
                record.save()
                if args.method == "ata-secure-erase":
                    record.event("ATA secure erase started")
                    ata_erase(dev, tools)
                    part["firmware_erase"] = "ATA SECURITY ERASE UNIT: completed"
                elif args.method == "nvme-sanitize":
                    record.event("NVMe sanitize started")
                    what = nvme_sanitize(*args.sanitize_plan, tools)
                    part["firmware_erase"] = f"NVMe Sanitize, {what}: completed"
                same_disk("before the overwrite")
                record.event("Zero overwrite started")
                before = io_sectors(dev.name)
                try:
                    overwrite(fd, dev.size, part)
                except OSError as exc:
                    where = fmt_offset(part["bytes_written"])
                    part["result"] = f"WRITE ERROR near byte {where}: {exc.strerror}"
                    raise Problem(f"write error near byte {where}: {exc.strerror}",
                                  FAIL, EXIT_IO) from exc
                finally:
                    zerocheck.STATUS.clear()
                    part["bytes_written_to_device"] = moved(dev.name, before, 1)
                part["result"] = "COMPLETED: every addressable byte overwritten"
            record.event("Sterilization finished")
        part = data["verification"] = {
            "method": "Full read of every addressable byte, each compared with 0x00",
            "engine": f"zerocheck {zerocheck.VERSION}", "result": "NOT COMPLETED",
            "self_test": data.pop("self_test")}
        with timed(part):
            record.save()
            record.event("Verification started")
            try:
                verify(dev, fd, args.all, part)
            except OSError as exc:
                where = getattr(exc, "offset", None)
                at = f" at byte {fmt_offset(where)}" if isinstance(where, int) else ""
                part["result"] = f"READ ERROR{at}: {exc.strerror}"
                raise Problem(f"read error{at}: {exc.strerror}", FAIL, EXIT_IO) from exc
            same_disk("during verification")
        record.event("Verification finished")
        if data["hidden_areas"]["status"] == "detected":
            raise Problem("every visible byte is zero, but the drive has a hidden area that was "
                          f"not checked. {data['hidden_areas']['summary']}")
    finally:
        os.close(fd)
        if data["sterilization"]:    # let the kernel forget the old partitions
            with contextlib.suppress(OSError):
                fd2 = os.open(dev.path, os.O_RDONLY)
                try:
                    fcntl.ioctl(fd2, BLKRRPART, 0)
                finally:
                    os.close(fd2)


def finish(record: Record, outcome: str, text: str, signer: Any = None) -> list[Path]:
    """Write the final record, the certificate (signed), and the checksums of both."""
    record.data.pop("self_test", None)
    record.data["result"] = {"outcome": outcome, "text": text, "finished": stamp()}
    record.data["state"] = "final"
    record.event(f"Result: {outcome}")
    record.save()
    made = [record.path(".json")]
    digest = sha256_file(made[0])
    pdf = certificate.render(record.data, digest)
    if signer is not None:
        title = f"{certificate.title_of(record.data)} {record.data['certificate_id']}"
        signed, why = None, ""
        if tsa := record.data["signature"]["timestamp_authority"]:
            signed, why = try_timestamped(pdf, signer, title, tsa)
        if signed is None:
            if why:              # say so in the record and on the PDF, which must not claim it
                record.data["signature"] |= {"timestamp_authority": None,
                                             "timestamp_error": why}
                record.event(f"No timestamp from {tsa}: {why}")
                record.save()
                digest = sha256_file(made[0])
                pdf = certificate.render(record.data, digest)
            signed = sign_pdf(pdf, signer, title)
        pdf = signed
    write_file(record.path(".pdf"), pdf)
    made.append(record.path(".pdf"))
    sums = "".join(f"{sha256_file(p)}  {p.name}\n" for p in made)
    write_file(record.path(".sha256"), sums.encode())
    return [made[1], made[0], record.path(".sha256")]


# ---- terminal output ---------------------------------------------------------------------------
def row(label: str, value: str, color: str = "") -> None:
    text = f"{label + ':':<20}{value}"
    print(f"{color}{text}{C.rst}" if color else text)


def show_device(dev: Device, hidden: dict[str, Any]) -> None:
    print(f"\n{C.bld}Selected disk{C.rst}\n" + "-" * 40)
    row("Device", f"{dev.path} ({dev.media_type})")
    row("Make", f"{dev.make} ({dev.make_basis})" if dev.make else "not reported")
    row("Model", dev.model or "not reported")
    row("Serial number", dev.serial or "not reported", C.bld)
    if dev.bridge:
        row("USB adapter", dev.bridge)
    row("Size", f"{human_bytes(dev.size)} ({n_bytes(dev.size)})")
    row("Hidden areas", hidden["summary"], C.yel if hidden["status"] in
        ("detected", "undetermined") else "")
    row("Contents now", dev.existing_content[0] if dev.existing_content else "nothing recognized")
    for line in dev.existing_content[1:]:
        print(" " * 20 + line)


def show_summary(record: Record, outcome: str, text: str, files: list[Path]) -> None:
    d = record.data
    print(f"\n{C.bld}Summary [{SCRIPT_NAME} v{VERSION}]{C.rst}\n" + "-" * 40)
    row("Certificate", record.id)
    row("Serial number", d["device"]["serial"] or "not reported")
    for name, key in (("Sterilization", "sterilization"), ("Verification", "verification")):
        part = d[key]
        if part:
            row(name, part["result"])
            if "started" in part:
                row("  started", part["started"]["local"])
                row("  finished", part["finished"]["local"])
                row("  duration", fmt_duration(part["duration_seconds"]))
        elif not (key == "sterilization" and d["kind"] == "verify"):
            row(name, "not performed")
    row("Result", f"{outcome}: {text}",
        {PASS: C.grn, FAIL: C.red}.get(outcome, C.yel))
    for path in files:
        row("Saved", str(path))


def disk_rows(full: bool = False) -> tuple[list[tuple[Device, str | None]], str]:
    """Every whole disk with the reason it is protected (None if it can be selected), and
    the reason every disk is refused, if the OS disk cannot be identified."""
    try:
        prot, problem = find_protected(), ""
    except Refused as exc:
        prot, problem = Protection(), str(exc)
    rows = []
    for base in sorted((SYS / "block").iterdir()):
        if is_candidate(base.name) and kernel_size(base.name):
            reason = problem or why_refused(base.name, prot, full)
            rows.append((identify(base.name, None), reason))
    return rows, problem


def print_disks(rows: list[tuple[Device, str | None]], numbered: bool = False,
                full: bool = False) -> list[Device]:
    """The disk table. With numbered, selectable disks get a number to choose by;
    returns them in that order."""
    choices = [dev for dev, reason in rows if not reason]
    table = [(f"{choices.index(dev) + 1:>3}" if numbered and not reason else
              "  -" if numbered else "", dev.path, human_bytes(dev.size), dev.model or "-",
              dev.serial or "-", reason) for dev, reason in rows]
    head = ("  #" if numbered else "", "Disk", "Size", "Model", "Serial")
    widths = [max(len(r[i]) for r in [head, *table]) for i in range(5)]
    term = shutil.get_terminal_size((0, 0)).columns if sys.stdout.isatty() else 0

    def line(cells: tuple[str, ...]) -> str:
        num, *rest = (c.rjust(w) if i in (0, 2) else c.ljust(w)
                      for i, (c, w) in enumerate(zip(cells, widths, strict=False)))
        return (f"{num}  " if numbered else "") + "  ".join(rest) + "  "

    print(f"\n{C.bld}{line(head)}Status{C.rst}")
    for *cells, reason in table:
        lead = line(tuple(cells))
        if not reason:
            print(f"{lead}{C.grn}can be selected{C.rst}")
            continue
        words = reason.split(": ", 1)
        if full and len(words) == 2:     # one reason per line
            print(f"{lead}{C.red}PROTECTED{C.rst} {C.dim}{words[0]}{C.rst}")
            for item in words[1].split("; "):
                print(f"{' ' * len(lead)}  {C.dim}{item}{C.rst}")
            continue
        room = term - len(lead) - len("PROTECTED ") if term else 0
        if room > 0 and len(reason) > room:
            reason = reason[:max(room - 3, 0)] + "..."
        print(f"{lead}{C.red}PROTECTED{C.rst} {C.dim}{reason}{C.rst}")
    return choices


def list_disks(full: bool) -> int:
    rows, problem = disk_rows(full)
    print_disks(rows, full=full)
    if problem:
        zerocheck.warn(f"every disk is refused: {problem}")
    return EXIT_OK


def pick_disk(command: str) -> str | None:
    """Choose a disk by number from those that can be selected. None if the user quits.
    The choice only names the disk: every check and the confirmation still follow."""
    what = "sterilize" if command == "wipe" else "verify"
    while True:
        rows, problem = disk_rows()
        if problem:
            raise Refused(problem)
        choices = print_disks(rows, numbered=True)
        if not choices:
            print(f"\n{C.yel}No disk can be selected. Plug in the media, then press Enter.{C.rst}")
        while True:
            answer = ask(f"\nDisk to {what} (number, Enter to rescan, q to quit): ").lower()
            if answer in ("q", "quit"):
                return None
            if not answer:
                break                    # rescan
            if answer.isdigit() and 1 <= int(answer) <= len(choices):
                return choices[int(answer) - 1].path
            zerocheck.warn(f"type a number from 1 to {len(choices)}, Enter or q"
                           if choices else "press Enter to rescan, or q to quit")


def usage() -> str:
    h, r, d, y = f"{C.bld}{C.cyn}", C.rst, C.dim, C.yel
    s = SCRIPT_NAME
    return f"""
{C.bld}{C.blu}{s}{r} {d}{VERSION}{r}
Sterilize destination media for forensic use: overwrite it with zeros,
verify every addressable byte, and write a certificate of sterilization.

{h}Usage:{r}
  {s} list   [--full]
  {s} wipe   [options] [<device>]
  {s} verify [options] [<device>]
  {s} stamp  FILE...

{h}Commands:{r}
  list                  Show the disks, and which are protected
  wipe                  Sterilize the disk, verify it, write the certificate
                        {y}(destroys everything on the disk){r}
  verify                Verify the disk without writing to it, then write the
                        certificate whatever the result
  stamp                 Timestamp each FILE in the Bitcoin blockchain through
                        OpenTimestamps, or complete the proof (FILE.ots) it
                        already has. A complete proof is checked against the
                        blockchain and explained in FILE.receipt.txt. Needs no
                        root.

{h}Arguments:{r}
  <device>              One whole disk, e.g. /dev/sdb {d}(optional: without it,
                        choose from a numbered menu, then go on to more disks in
                        a batch){r}
  FILE                  For stamp: a file to timestamp, or its .ots proof to
                        complete {d}(required for stamp: one or more){r}

{h}Options:{r}
      --color WHEN      auto, always, or never {d}(optional; default: auto){r}
  -h, --help            Show this help and exit {d}(optional){r}
  -v, --version         Show version and exit {d}(optional){r}

{h}Options for wipe and verify:{r}
  -e, --examiner NAME   Who is doing this {d}(required: asked for if not given; the
                        last answer is offered){r}
  -c, --case TEXT       Case number {d}(required: asked for if not given; the last
                        answer is offered, "none" for no case number){r}
  -n, --notes TEXT      Notes for the certificate {d}(optional; default: none){r}
  -o, --output DIR      Where to save {d}(optional; default: the last one given,
                        else ./sterilization-records){r}
  -a, --all             If non-zero data is found, read on and count it all
                        {d}(optional; default: off, stop at the first non-zero
                        byte){r}
      --ots             Anchor a timestamp of the results (the .sha256 file) to
                        the Bitcoin blockchain through OpenTimestamps; needs
                        the internet
                        {d}(optional; default: off){r}
      --no-sign         Leave the digital signature off the PDF {d}(optional;
                        default: off, the PDF is signed with the examiner's key){r}
      --tsa URL         Timestamp authority (RFC 3161) that certifies the time
                        of the signature, or "none" {d}(optional; default:
                        {DEFAULT_TSA}){r}

{h}Options for list only:{r}
      --full            Show every reason a disk is protected, one per line
                        {d}(optional; default: off, a short reason on one line){r}

{h}Options for wipe only:{r}
  -m, --method NAME     How to sterilize {d}(optional; default: zero){r}
                        zero              one pass of zeros
                        ata-secure-erase  drive's own erase, then zeros (SATA)
                        nvme-sanitize     drive's own erase, then zeros (NVMe)
      --remove-hidden   Permanently remove an HPA or DCO if one is found
                        {d}(optional; default: off, stop and say so on the
                        certificate){r}

{h}Options for stamp only:{r}
      --recheck MIN     While a proof is pending, check again every MIN minutes,
                        the status updated in place, until it is complete; then
                        write the receipt {d}(optional; default: off, check once){r}

{h}Order of operations:{r}
  1. {s} list    optional: see which disks can be selected
  2. {s} wipe    asks sudo, shows a numbered menu; pick a disk and type
                       its serial number, then answer "Do another disk?"
     The first run makes the examiner's signing key and asks for a new
     passphrase; later runs ask for that passphrase. The PDF is signed and
     dated when the tool finishes.
  3. {s} stamp FILE.sha256.ots
                       only with --ots, a few hours later: completes the
                       timestamp once Bitcoin has confirmed it, and writes
                       the receipt (FILE.sha256.receipt.txt). Or right away
                       with --recheck 10, to wait for it
  Check the files any time with {d}sha256sum -c FILE.sha256{r}
  Run it as a normal user: wipe and verify ask sudo for root themselves.

{h}Files:{r}
  ~/.config/{s}/config.toml
                        The examiner, case number and output folder last used,
                        offered at the next run. Edit or delete it freely.
  ~/.config/{s}/signing.p12
                        The examiner's private key and certificate (PKCS#12,
                        passphrase protected). A certificate from a CA can
                        replace it under the same name.
  ~/.config/{s}/signing-certificate.pem
                        The certificate alone, to give to anyone who checks a
                        signature.

{h}Environment:{r}
  NO_COLOR              Disable color when set
  FORCE_COLOR           Force color when set (and not 0)

{h}Protection:{r}
  The disks this system runs from are always refused, as is any disk that is
  mounted, used as swap, listed in /etc/fstab or /etc/crypttab, or part of
  active LVM, RAID or LUKS. If the OS disk cannot be identified, every disk is
  refused. No option turns this off. To wipe, you type the serial number.

{h}Output:{r}
  Three files for each run: the signed certificate (.pdf), the full record
  (.json), and the SHA-256 of both (.sha256). With --ots, a fourth: the
  timestamp proof of the .sha256 file (.sha256.ots).

{h}Exit status:{r}
  {EXIT_OK}    pass: every addressable byte is zero (in a batch: every disk passed;
       otherwise the code of the first disk that did not)
  {EXIT_NONZERO}    fail: non-zero data found
  {EXIT_USAGE}    bad usage
  {EXIT_NOT_FOUND}    device not found
  {EXIT_PERMISSION}    root not available (sudo missing or refused)
  {EXIT_IO}    read, write or drive error
  {EXIT_REFUSED}    refused: protected, in use, read-only or unsuitable device
  {EXIT_INCOMPLETE}    incomplete: for example, a hidden area was found (for stamp:
       a proof is still pending)
  {EXIT_RECORD}    the certificate or record could not be written
  {EXIT_DECLINED}    not confirmed or no disk chosen; nothing was written
  {EXIT_TIMESTAMP}   stamp: a timestamp could not be made, completed or confirmed
  {EXIT_INTERRUPTED}  interrupted (Ctrl-C)
  {EXIT_TERMINATED}  terminated (SIGTERM or SIGHUP)
"""


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        die(f"{shown(message)} (see --help)", EXIT_USAGE)


def minutes_arg(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 1440:
        raise argparse.ArgumentTypeError(f"whole minutes, 1 to 1440, not {text!r}")
    return int(text)


def build_parser() -> Parser:
    p = Parser(prog=SCRIPT_NAME, add_help=False, allow_abbrev=False)
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-v", "--version", action="store_true")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("-e", "--examiner", default="")
    p.add_argument("-c", "--case")
    p.add_argument("-n", "--notes", default="")
    p.add_argument("-o", "--output", type=Path)
    p.add_argument("-a", "--all", action="store_true")
    p.add_argument("-m", "--method", choices=tuple(METHODS))
    p.add_argument("--remove-hidden", action="store_true")
    p.add_argument("--full", action="store_true")
    p.add_argument("--ots", action="store_true")
    p.add_argument("--no-sign", action="store_true")
    p.add_argument("--tsa", default=DEFAULT_TSA)
    p.add_argument("--recheck", type=minutes_arg, metavar="MIN")
    p.add_argument("command", nargs="?", choices=("list", "wipe", "verify", "stamp"))
    p.add_argument("targets", nargs="*")
    return p


def ask(prompt: str) -> str:
    """Ask at the terminal. Answers are never read from a pipe or file."""
    if not sys.stdin or not sys.stdin.isatty():
        raise Refused("this step needs a person at a terminal")
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def prepare(args: argparse.Namespace, record: Record) -> tuple[Device, tuple[str, ...]]:
    """Choose and identify the disk, and get everything ready before any writing."""
    data, tools = record.data, Tools(record)
    wiping = args.command == "wipe"
    name = resolve_target(args.device)
    prot = find_protected()
    if reason := why_refused(name, prot):
        raise Refused(reason)
    mark = fingerprint(name)
    dev = identify(name, tools)
    if not dev.size:
        raise Refused(f"{name} reports no capacity (no card in the reader?)")
    dev.existing_content = contents(name)
    args.sanitize_plan = None
    if args.method == "ata-secure-erase":
        check_ata_erase(dev)
    elif args.method == "nvme-sanitize":
        args.sanitize_plan = check_nvme_sanitize(dev, tools)
    hidden = hidden_areas(dev, tools)
    show_device(dev, hidden)

    saved = args.saved
    examiner = clean(args.examiner) or prompt_saved("\nExaminer name", saved.get("examiner"))
    if not examiner:
        die("an examiner name is required", EXIT_USAGE)
    case = clean(args.case) if args.case is not None else prompt_saved(
        "Case number", saved.get("case"), blank="none")
    # Kept for the next disk of a batch, which then asks for none of them.
    args.examiner, args.case = examiner, case
    output = args.output or (Path(saved["output"]) if saved.get("output") else default_output())
    data.update(device=asdict(dev), hidden_areas=hidden, examiner=examiner,
                case_number=case,
                notes=clean(args.notes),
                os_protection={"target_is_protected": False, "checks": PROTECTION_CHECKS})
    data["self_test"] = engine_self_test()
    record.event("zerocheck self-test passed")
    if not args.no_sign and args.signer is None:    # once for a whole batch
        args.signer = load_signer(examiner)
    data["signature"] = signature_info(args.signer, args.tsa) if args.signer else None

    try:                         # prove the certificate can be made before doing the work
        test = {**data, "result": {"outcome": INCOMPLETE, "text": "test", "finished": stamp()}}
        pdf = certificate.render(test, "0" * 64)
        if args.signer:
            sign_pdf(pdf, args.signer, "test")
            if args.tsa and (why := try_timestamped(pdf, args.signer, "test", args.tsa)[1]):
                zerocheck.warn(f"the timestamp authority {shown(args.tsa)} did not answer "
                               f"({shown(why)}). It is asked again at the end; without it, "
                               f"the PDF is signed with no timestamp.")
        record.open_in(output.expanduser().resolve(), dev.serial)
    except OSError as exc:
        die(f"cannot write the record: {exc}", EXIT_RECORD)

    if wiping and not (hidden["status"] == "detected" and not args.remove_hidden):
        try:
            confirm(args, dev, hidden)
        except BaseException:    # nothing was done, so leave no record behind
            record.path(".json").unlink(missing_ok=True)
            raise
        record.event("Operator confirmed the disk by typing its serial number" if dev.serial
                     else "Operator confirmed the disk by typing its device name and size")
    remembered = {"examiner": examiner, "case": case,
                  "output": str(args.output) if args.output else saved.get("output", "")}
    if remembered != {k: saved.get(k, "") for k in CONFIG_KEYS}:
        save_config(remembered)
        args.saved = remembered
    return dev, mark


def prompt_saved(label: str, saved: str | None, blank: str = "") -> str:
    """Ask, offering the saved answer: Enter keeps it, and the word in blank clears it."""
    hint = f" [{saved}]" if saved else ""
    if saved and blank:
        hint += f" (Enter keeps it, {blank} for no {label.strip().lower()})"
    answer = clean(ask(f"{label}{hint}: "))
    if blank and answer.lower() == blank:
        return ""
    return answer or saved or ""


def confirm(args: argparse.Namespace, dev: Device, hidden: dict[str, Any]) -> None:
    expected = dev.serial or f"{dev.name} {dev.size}"
    what = "its serial number" if dev.serial else f"this: {expected}"
    print(f"\n{C.bld}{C.red}Everything on {dev.path} will be destroyed.{C.rst}")
    print(f"Method: {METHODS[args.method]}")
    if hidden["status"] == "detected":
        print(f"{C.yel}The drive's settings will also be changed for good to remove the "
              f"hidden area.{C.rst}")
    if ask(f"To go ahead, type {what}\n> ") != expected:
        die("that does not match; nothing was written", EXIT_DECLINED)


def execute(args: argparse.Namespace) -> tuple[int, Record]:
    record = Record(args.command)
    dev, mark = prepare(args, record)
    stuck = args.command == "wipe" and not args.remove_hidden and \
        record.data["hidden_areas"]["status"] == "detected"
    try:
        if stuck:
            raise Problem("not sterilized: the drive has a hidden area. "
                          f"{record.data['hidden_areas']['summary']} "
                          "Use --remove-hidden to remove an HPA or DCO")
        with stay_awake():
            run_job(args, record, dev, mark)
        outcome, code = PASS, EXIT_OK
        text = "every addressable byte of the media is zero"
    except Problem as exc:
        outcome, text, code = exc.outcome, str(exc), exc.code
    except Refused as exc:
        outcome, text, code = INCOMPLETE, f"refused: {exc}", EXIT_REFUSED
    except Stopped as exc:
        outcome, text = INCOMPLETE, "stopped before it finished"
        code = EXIT_INTERRUPTED if exc.signum == signal.SIGINT else EXIT_TERMINATED
    except OSError as exc:
        outcome, text, code = FAIL, f"device error: {exc.strerror or exc}", EXIT_IO
    with hold_signals():
        zerocheck.STATUS.clear()
        try:
            files = finish(record, outcome, text, args.signer)
        except Exception as exc:  # any failure here must be reported, never hidden
            show_summary(record, outcome, text, [])
            die(f"the certificate could not be written: {type(exc).__name__}: {exc}", EXIT_RECORD)
    late = ""
    if args.ots:                 # after the files are final: the proof covers what they hold
        try:
            files.append(ots_stamp(record.path(".sha256")))
        except (OSError, Stopped) as exc:
            late = (f"no timestamp was made ({exc if isinstance(exc, OSError) else 'stopped'})"
                    f". Try again with: {SCRIPT_NAME} stamp {shown(str(files[-1]))}")
    with contextlib.suppress(OSError):   # the terminal may be gone (SIGHUP)
        show_summary(record, outcome, text, files)
        if why := (record.data.get("signature") or {}).get("timestamp_error"):
            zerocheck.warn(f"the PDF is signed without a timestamp: the timestamp authority "
                           f"did not answer ({shown(why)})")
        if late:
            zerocheck.warn(late)
        elif args.ots:
            print(f"\n{C.dim}The timestamp is pending until Bitcoin confirms it, in a few "
                  f"hours. Then run:{C.rst}\n  {SCRIPT_NAME} stamp {shown(str(files[-1]))}")
    return code, record


def sudo_argv(sudo: str, argv: list[str], environ: dict[str, str]) -> list[str]:
    """The command that runs this program again as root, on the same Python. sudo clears
    the environment, so a color choice made through it is passed on as --color."""
    color: list[str] = []
    if not any(a == "--color" or a.startswith("--color=") for a in argv):
        if environ.get("NO_COLOR"):
            color = ["--color", "never"]
        elif environ.get("FORCE_COLOR", "") not in ("", "0"):
            color = ["--color", "always"]
    return [sudo, "--", sys.executable, os.path.realpath(__file__), *argv, *color]


def become_root(argv: list[str]) -> NoReturn:
    sudo = shutil.which("sudo", path=TOOL_PATH)
    if sudo is None:
        cmd = shlex.join([os.path.abspath(sys.argv[0]), *argv])
        die(f"this needs root, and sudo was not found. As root, run:\n\n    "
            f"{E.bld}{cmd}{E.rst}\n", EXIT_PERMISSION)
    zerocheck.to_stderr(f"{E.dim}Reading and writing disks needs root; asking sudo.{E.rst}\n")
    sys.stdout.flush()
    os.execv(sudo, sudo_argv(sudo, argv, dict(os.environ)))


@dataclass
class Done:
    """One disk of a batch, for the batch summary."""
    device: str
    serial: str = ""
    outcome: str = ""
    detail: str = ""
    code: int = EXIT_OK


def run_one(args: argparse.Namespace) -> Done:
    """One disk, from preparation to certificate. Ends that stop only this disk (refused,
    not confirmed) are caught here so a batch can go on to the next one."""
    done = Done(args.device)
    try:
        code, record = execute(args)
    except Refused as exc:
        zerocheck.err(f"refused: {exc}")
        done.outcome, done.detail, done.code = "REFUSED", str(exc), EXIT_REFUSED
        return done
    except Problem as exc:
        zerocheck.err(str(exc))
        done.outcome, done.detail, done.code = INCOMPLETE, str(exc), exc.code
        return done
    except SystemExit as exc:            # from die(): already reported
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE
        word = "NOT CONFIRMED" if code == EXIT_DECLINED else "STOPPED"
        done.outcome, done.detail, done.code = word, "nothing was written", code
        return done
    d = record.data
    done.serial = (d["device"] or {}).get("serial", "")
    done.outcome, done.detail, done.code = d["result"]["outcome"], record.id, code
    return done


def show_batch(done: list[Done], began: dict[str, str], clock: float) -> None:
    print(f"\n{C.bld}Batch summary [{SCRIPT_NAME} v{VERSION}]{C.rst}\n" + "-" * 40)
    for item in done:
        color = {PASS: C.grn, FAIL: C.red}.get(item.outcome, C.yel)
        print(f"{item.device:<14}{item.serial or '-':<24}{color}{item.outcome:<14}{C.rst}"
              f"{item.detail}")
    passed = sum(item.outcome == PASS for item in done)
    row("Disks", f"{len(done)}, {passed} passed")
    row("Started", began["local"][:19])
    row("Finished", stamp()["local"][:19])
    row("Duration", fmt_duration(boot_clock() - clock))


def main(argv: list[str]) -> int:
    zerocheck.prescan_color(argv)
    args = build_parser().parse_args(argv)
    if args.help:
        print(usage())
        return EXIT_OK
    if args.version:
        print(f"\n{C.bld}{C.blu}{SCRIPT_NAME}{C.rst} {C.dim}{VERSION}{C.rst}")
        return EXIT_OK
    if not args.command:
        die("missing command: list, wipe, verify or stamp (see --help)", EXIT_USAGE)
    if args.command == "stamp":
        if (args.full or args.ots or args.no_sign or args.method or args.remove_hidden
                or args.tsa != DEFAULT_TSA
                or args.examiner or args.case is not None or args.notes or args.output
                or args.all):
            die("stamp takes only files (see --help)", EXIT_USAGE)
        return stamp_files(args.targets, args.recheck)
    if args.recheck is not None:
        die("--recheck is only for stamp (see --help)", EXIT_USAGE)
    if len(args.targets) > 1:
        die(f"{args.command} takes at most one device (see --help)", EXIT_USAGE)
    args.device = args.targets[0] if args.targets else None
    if args.command == "list":
        if args.device:
            die("list takes no device (see --help)", EXIT_USAGE)
        if args.ots or args.no_sign or args.tsa != DEFAULT_TSA:
            die("--ots, --no-sign and --tsa are only for wipe and verify (see --help)",
                EXIT_USAGE)
        return list_disks(args.full)
    if args.full:
        die("--full is only for list (see --help)", EXIT_USAGE)
    if args.command == "verify" and (args.method or args.remove_hidden):
        die("--method and --remove-hidden are only for wipe (see --help)", EXIT_USAGE)
    args.method = args.method or ("zero" if args.command == "wipe" else None)
    if os.geteuid() != 0:
        become_root(argv)
    args.saved = load_config()
    args.signer = None
    args.tsa = None if args.tsa.lower() == "none" else args.tsa
    # A disk named on the command line is one run. A disk chosen from the menu starts a
    # batch: after each disk, the menu comes back for the next one.
    batch = not args.device
    done: list[Done] = []
    began, clock = stamp(), boot_clock()
    try:
        while True:
            if batch:
                try:
                    args.device = pick_disk(args.command)
                except Refused as exc:
                    zerocheck.err(f"refused: {exc}")
                    if not done:
                        return EXIT_REFUSED
                    break
                if not args.device:
                    break
            done.append(run_one(args))
            if not batch or ask("\nDo another disk? [y/N] ").lower() not in ("y", "yes"):
                break
            # These belong to one disk; the examiner, case and output carry over.
            args.device, args.notes = None, ""
    except Stopped:
        if len(done) > 1:
            show_batch(done, began, clock)
        raise
    if len(done) > 1:
        show_batch(done, began, clock)
    if not done:
        zerocheck.err("no disk chosen; nothing was written")
        return EXIT_DECLINED
    return next((item.code for item in done if item.code != EXIT_OK), EXIT_OK)


def on_signal(signum: int, _frame: object) -> NoReturn:
    raise Stopped(signum)


def entry() -> NoReturn:
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, on_signal)
    try:
        code = main(sys.argv[1:])
        sys.stdout.flush()
    except Stopped as exc:
        zerocheck.err("stopped; nothing was written to the disk")
        code = EXIT_INTERRUPTED if exc.signum == signal.SIGINT else EXIT_TERMINATED
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        code = zerocheck.EXIT_BROKEN_PIPE
    sys.exit(code)


if __name__ == "__main__":
    entry()
