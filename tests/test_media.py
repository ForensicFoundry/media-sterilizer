# SPDX-License-Identifier: GPL-3.0-or-later
"""Whole runs of the program on scratch loop devices. Needs root; skipped otherwise."""

import hashlib
import json
import os
import pty
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).parent
MIB = 1024 * 1024
SIZE = 40 * MIB + 512 * 3        # not a multiple of the 8 MiB write size
SERIAL = "TEST-SERIAL 01"


def have_loops():
    return os.geteuid() == 0 and subprocess.run(
        ["losetup", "-f"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not have_loops(), reason="needs root and loop devices")


class Disk:
    def __init__(self, image, out):
        self.image, self.out = image, out
        self.dev = subprocess.run(["losetup", "-f", "--show", image], check=True, text=True,
                                  capture_output=True).stdout.strip()

    def run(self, *args, answers="", patches="", serial=SERIAL, tty=True, during=None, real=False,
            device=True, examiner=True, sign=False):
        head = [sys.executable, "-m", "sterilize"] if real else [
            sys.executable, str(HERE / "harness.py"), Path(self.dev).name, serial, patches, "--"]
        # A case number is given first so no test meets the case prompt by accident; a later
        # -c in args wins.
        cmd = [*head, args[0], *([self.dev] if device else []), "-c", "T-0", *args[1:],
               *(["-e", "Test Examiner"] if examiner else []), "-o", str(self.out),
               *([] if sign else ["--no-sign"])]
        env = os.environ | {"PYTHONPATH": str(HERE.parent),
                            "STERILIZE_TEST_CONFIG": str(self.out.parent / "config.toml"),
                            "STERILIZE_TEST_PASSPHRASE": "test passphrase"}
        master, slave = pty.openpty()
        p = subprocess.Popen(cmd, stdin=slave if tty else subprocess.DEVNULL, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        os.write(master, answers.encode())
        if during:
            during(p)
        text = p.communicate(timeout=120)[0]
        os.close(master)
        os.close(slave)
        return p.returncode, text

    def digest(self):
        subprocess.run(["sync", self.image], check=True)
        return hashlib.sha256(self.image.read_bytes()).hexdigest()

    def record(self):
        (path,) = self.out.glob("*.json")
        return json.loads(path.read_text())


@pytest.fixture
def disk(tmp_path):
    image = tmp_path / "disk.img"
    image.write_bytes(os.urandom(SIZE))
    d = Disk(image, tmp_path / "out")
    yield d
    subprocess.run(["umount", d.dev], capture_output=True)
    subprocess.run(["blockdev", "--setrw", d.dev], check=True)   # the flag outlives the disk
    subprocess.run(["losetup", "-d", d.dev], check=True)


def zero(disk, *nonzero):
    with open(disk.dev, "r+b") as f:
        f.write(bytes(SIZE))
        for at in nonzero:
            f.seek(at)
            f.write(b"\x01")
        f.flush()
        os.fsync(f.fileno())


def test_wipe(disk):
    code, text = disk.run("wipe", "-c", "24-001", answers=SERIAL + "\n")
    assert code == 0, text
    assert disk.image.read_bytes() == bytes(SIZE)
    r = disk.record()
    assert r["result"]["outcome"] == "PASS" and r["state"] == "final"
    st, ve = r["sterilization"], r["verification"]
    assert st["bytes_written"] == ve["bytes_checked"] == SIZE
    assert st["bytes_written_to_device"] >= SIZE and ve["bytes_read_from_device"] >= SIZE
    for part in (st, ve):
        assert part["started"]["utc"] <= part["finished"]["utc"]
    assert r["device"]["serial"] == SERIAL and r["case_number"] == "24-001"
    # only the chosen disk is described: no other disks, mount points or home folders
    assert set(r["os_protection"]) == {"target_is_protected", "checks"}
    text = json.dumps(r)
    assert "mounted at" not in text and str(Path(__file__).resolve().parent.parent) not in text
    assert r["command_line"].startswith("sterilize ")
    (sums,) = disk.out.glob("*.sha256")
    subprocess.run(["sha256sum", "-c", sums.name], cwd=disk.out, check=True)
    assert len(list(disk.out.iterdir())) == 3


def test_signed_certificate(disk):
    """The first run makes the examiner's key and signs the PDF with it; the second run
    uses the same key. (A changed PDF failing the check is tested in test_logic.py.)"""
    import io

    from asn1crypto import x509 as asn1
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    for job, answers in (("wipe", SERIAL + "\n"), ("verify", "")):
        for old in disk.out.glob("*"):
            old.unlink()
        # Nothing listens on port 9: the authority never answers, so the PDF is signed
        # without its timestamp and both the record and the PDF say so.
        code, text = disk.run(job, "--tsa", "http://127.0.0.1:9", answers=answers, sign=True)
        assert code == 0, text
        assert "signed without a timestamp" in text
        r = disk.record()
        assert r["signature"]["timestamp_authority"] is None
        assert "timestamp_error" in r["signature"]
        pem = (disk.out.parent / "signing-certificate.pem").read_bytes()
        der = x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)
        assert r["signature"]["certificate_sha256"] == hashlib.sha256(der).hexdigest()
        assert r["signature"]["signer"] == "Test Examiner"
        assert r["result"]["finished"]["utc"]
        (pdf,) = disk.out.glob("*.pdf")
        (sig,) = PdfFileReader(io.BytesIO(pdf.read_bytes())).embedded_signatures
        status = validate_pdf_signature(
            sig, ValidationContext(trust_roots=[asn1.Certificate.load(der)]))
        assert status.summary() == "INTACT:TRUSTED,UNTOUCHED"
    assert oct((disk.out.parent / "signing.p12").stat().st_mode & 0o777) == "0o600"


def test_verify_sterile_does_not_write(disk):
    zero(disk)
    before = disk.digest()
    code, text = disk.run("verify")
    assert code == 0, text
    r = disk.record()
    assert r["sterilization"] is None and r["result"]["outcome"] == "PASS"
    assert disk.digest() == before


@pytest.mark.parametrize("at", [0, 8 * MIB - 1, SIZE - 1])
def test_verify_finds_one_byte(disk, at):
    zero(disk, at)
    before = disk.digest()
    code, text = disk.run("verify")
    assert code == 1, text
    r = disk.record()
    assert r["result"]["outcome"] == "FAIL" and r["verification"]["first_nonzero_offset"] == at
    assert len(list(disk.out.glob("*.pdf"))) == 1 and disk.digest() == before


def test_verify_all_counts(disk):
    zero(disk, 5, 9 * MIB, SIZE - 1)
    assert disk.run("verify", "--all")[0] == 1
    v = disk.record()["verification"]
    assert (v["nonzero_bytes"], v["last_nonzero_offset"], v["bytes_checked"]) == (3, SIZE - 1, SIZE)


@pytest.mark.parametrize("answer", ["yes\n", "\n", SERIAL.lower() + "\n", "\x04"])
def test_wrong_confirmation_writes_nothing(disk, answer):
    before = disk.digest()
    assert disk.run("wipe", answers=answer)[0] == 9
    assert disk.digest() == before and not list(disk.out.iterdir())


def test_confirmation_must_be_typed(disk):
    before = disk.digest()
    assert disk.run("wipe", tty=False)[0] == 6
    assert disk.digest() == before


@pytest.mark.parametrize("patches", ["", "kernel-only"])
def test_mounted_disk_is_refused(disk, tmp_path, patches):
    """Refused by our checks and, with those disabled, by the kernel on its own."""
    subprocess.run(["mkfs.ext4", "-q", "-F", disk.dev], check=True)
    (tmp_path / "mnt").mkdir()
    subprocess.run(["mount", disk.dev, tmp_path / "mnt"], check=True)
    (tmp_path / "mnt/keep").write_text("evidence")
    code, text = disk.run("wipe", answers=SERIAL + "\n", patches=patches)
    assert code == 6 and ("in use" in text), text
    subprocess.run(["umount", tmp_path / "mnt"], check=True)
    subprocess.run(["e2fsck", "-fn", disk.dev], check=True, capture_output=True)


def test_released_tool_refuses_loop_devices(disk):
    before = disk.digest()
    code, text = disk.run("wipe", real=True)
    assert code == 6 and "not a physical disk" in text and disk.digest() == before


def test_read_only_disk(disk):
    subprocess.run(["blockdev", "--setro", disk.dev], check=True)
    before = disk.digest()
    assert disk.run("wipe", answers=SERIAL + "\n")[0] == 6
    assert disk.digest() == before
    assert disk.run("verify")[0] == 1        # works behind a write blocker


def test_hidden_area(disk):
    before = disk.digest()
    code, text = disk.run("wipe", patches="hidden")
    r = disk.record()
    assert code == 7 and r["result"]["outcome"] == "INCOMPLETE" and r["sterilization"] is None
    assert disk.digest() == before


def test_hidden_area_stops_a_verify_pass(disk):
    zero(disk)
    assert disk.run("verify", patches="hidden")[0] == 7
    r = disk.record()
    assert r["verification"]["result"].startswith("ZERO")
    assert r["result"]["outcome"] == "INCOMPLETE"


@pytest.mark.parametrize("sig,code", [(signal.SIGINT, 130), (signal.SIGTERM, 143),
                                      (signal.SIGHUP, 143)])
def test_interrupted_wipe_is_recorded(disk, sig, code):
    def stop(p):
        end = time.time() + 30
        while time.time() < end:
            found = list(disk.out.glob("*.json"))
            if found and "Zero overwrite started" in found[0].read_text():
                break
            if found and '"sterilization": {' in found[0].read_text():
                time.sleep(0.5)
                break
            time.sleep(0.05)
        p.send_signal(sig)
    got, text = disk.run("wipe", answers=SERIAL + "\n", patches="slow", during=stop)
    assert got == code, text
    r = disk.record()
    assert r["result"]["outcome"] == "INCOMPLETE" and r["verification"] is None
    assert 0 < r["sterilization"]["bytes_written"] < SIZE
    assert len(list(disk.out.glob("*.pdf"))) == 1


@pytest.mark.parametrize("patch,word", [("readerror", "read error"), ("swapped", "changed"),
                                        ("shortwrite", "not sterile")])
def test_faults_never_pass(disk, patch, word):
    code, text = disk.run("wipe", answers=SERIAL + "\n", patches=patch)
    r = disk.record()
    assert code in (1, 5) and r["result"]["outcome"] == "FAIL" and word in r["result"]["text"], text


def test_write_error(tmp_path):
    """A disk that runs out of real space part way: the kernel returns a write error."""
    small = tmp_path / "small"
    small.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=20m", "tmpfs", small], check=True)
    try:
        with open(small / "disk.img", "wb") as f:
            f.truncate(SIZE)
        d = Disk(small / "disk.img", tmp_path / "out")
        try:
            code, text = d.run("wipe", answers=SERIAL + "\n")
        finally:
            subprocess.run(["losetup", "-d", d.dev], check=True)
        r = d.record()
        assert code == 5 and r["result"]["outcome"] == "FAIL", text
        assert "WRITE ERROR" in r["sterilization"]["result"] and r["verification"] is None
    finally:
        subprocess.run(["umount", small], check=True)


def test_device_without_serial(disk):
    zero(disk)
    assert disk.run("verify", serial="")[0] == 0
    assert disk.record()["device"]["serial"] == ""


def test_unwritable_output_stops_before_wiping(disk):
    before = disk.digest()
    disk.out = Path("/proc/nowhere")
    assert disk.run("wipe", answers=SERIAL + "\n")[0] == 8
    assert disk.digest() == before


def test_menu_wipe(disk):
    code, text = disk.run("wipe", device=False, answers=f"1\n{SERIAL}\nn\n")
    assert code == 0, text
    assert disk.image.read_bytes() == bytes(SIZE)
    assert "Do another disk?" in text and "Batch summary" not in text
    assert "Test Examiner" in (disk.out.parent / "config.toml").read_text()


def test_menu_batch_goes_on_after_a_disk_is_not_confirmed(disk):
    answers = f"1\n{SERIAL}\ny\n1\nWRONG\nn\n"
    code, text = disk.run("wipe", device=False, answers=answers)
    assert code == 9, text
    assert "Batch summary" in text and "PASS" in text and "NOT CONFIRMED" in text
    assert text.count("Examiner name") == 0 and len(list(disk.out.glob("*.pdf"))) == 1


def test_menu_quit_writes_nothing(disk):
    before = disk.digest()
    assert disk.run("wipe", device=False, answers="q\n")[0] == 9
    assert disk.digest() == before and not disk.out.exists()


def test_examiner_is_offered_next_time(disk):
    zero(disk)
    (disk.out.parent / "config.toml").write_text('examiner = "Saved Examiner"\n')
    cmd_answers = "\n"                    # Enter keeps the saved name
    code, text = disk.run("verify", answers=cmd_answers, examiner=False)
    assert code == 0, text
    assert "[Saved Examiner]" in text and disk.record()["examiner"] == "Saved Examiner"
