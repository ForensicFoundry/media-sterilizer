# SPDX-License-Identifier: GPL-3.0-or-later
"""Decisions and parsing, tested without any disk: simulated /sys, /proc and tool output."""

import ctypes
import errno
import hashlib
import os
import re
import struct

import pytest

import sterilize as s


class Box:
    """A simulated computer: enough of /sys and /proc to trace disks."""

    def __init__(self, tmp, monkeypatch):
        self.tmp, self.nodes, self.n = tmp, {}, 0
        for part in ("sys/block", "sys/class/block", "sys/dev/block", "proc/self", "proc/1", "etc"):
            (tmp / part).mkdir(parents=True)
        for attr in ("SYS", "PROC", "ETC"):
            monkeypatch.setattr(s, attr, tmp / attr.lower())
        monkeypatch.setattr(s, "name_of_path", self.nodes.get)
        self.mounts, self.swaps = [], ["Filename Type Size Used Priority"]
        self.write()

    def disk(self, name, *parts, slaves=(), wwid=""):
        real = self.tmp / "sys/devices" / name
        (real / "slaves").mkdir(parents=True)
        (real / "holders").mkdir()
        (self.tmp / "sys/block" / name).symlink_to(real)
        if wwid:
            (real / "wwid").write_text(wwid)
        for x in slaves:
            (real / "slaves" / x).symlink_to(self.tmp)
            (self.tmp / "sys/class/block" / x).resolve().joinpath("holders", name).mkdir()
        self._add(name, real)
        for p in parts:
            (real / p / "holders").mkdir(parents=True)
            (real / p / "partition").write_text("1")
            self._add(p, real / p)

    def _add(self, name, real):
        self.n += 1
        (self.tmp / "sys/class/block" / name).symlink_to(real)
        (self.tmp / "sys/dev/block" / f"8:{self.n}").symlink_to(real)
        self.nodes[f"/dev/{name}"] = name
        self.nodes[name] = f"8:{self.n}"

    def mount(self, name, where, fstype="ext4", dev=None):
        dev = dev or self.nodes[name]
        self.mounts.append(f"1 1 {dev} / {where} rw - {fstype} /dev/{name} rw")
        self.write()

    def write(self):
        for who in ("self", "1"):
            (self.tmp / f"proc/{who}/mountinfo").write_text("\n".join(self.mounts))
        (self.tmp / "proc/swaps").write_text("\n".join(self.swaps))


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def refused(name):
    return s.why_refused(name, s.find_protected())


def test_plain_install(box):
    box.disk("sda", "sda1", "sda2")
    box.disk("sdb", "sdb1")
    box.mount("sda2", "/")
    box.mount("sda1", "/boot/efi", "vfat")
    assert "operating system" in refused("sda")
    assert refused("sdb") is None


def test_encrypted_lvm_install(box):
    box.disk("nvme0n1", "nvme0n1p1", "nvme0n1p3")
    box.disk("dm-0", slaves=["nvme0n1p3"])
    box.disk("dm-1", slaves=["dm-0"])
    box.disk("sdb")
    box.mount("dm-1", "/")
    prot = s.find_protected()
    assert "nvme0n1" in prot.root
    assert s.why_refused("nvme0n1", prot) and s.why_refused("sdb", prot) is None


def test_raid_root_protects_every_member(box):
    box.disk("sda", "sda1")
    box.disk("sdb", "sdb1")
    box.disk("sdc")
    box.disk("md0", slaves=["sda1", "sdb1"])
    box.mount("md0", "/")
    assert refused("sda") and refused("sdb") and refused("sdc") is None


def test_btrfs_root_protects_every_member(box):
    box.disk("sda", "sda2")
    box.disk("sdb")
    box.disk("sdc")
    for name in ("sda2", "sdb"):
        (box.tmp / "sys/fs/btrfs/uuid/devices" / name).mkdir(parents=True)
    box.mount("sda2", "/", "btrfs", dev="0:30")
    assert refused("sda") and refused("sdb") and refused("sdc") is None


def test_zfs_root(box, monkeypatch):
    box.disk("sda", "sda4")
    box.disk("sdb")
    box.mounts.append("1 1 0:40 / / rw - zfs rpool/ROOT/ubuntu rw")
    box.write()
    monkeypatch.setattr(s, "capture", lambda argv: "config:\n\t  /dev/sda4  ONLINE  0 0 0\n")
    assert refused("sda") and refused("sdb") is None
    monkeypatch.setattr(s, "capture", lambda argv: "")
    with pytest.raises(s.Refused, match="cannot positively identify"):
        s.find_protected()


@pytest.mark.parametrize("line", ["1 1 0:22 / / rw - overlay /cow rw", ""])
def test_unknown_root_refuses_everything(box, line):
    box.disk("sda")
    box.mounts = [line] if line else []
    box.write()
    with pytest.raises(s.Refused):
        s.find_protected()


def test_swap_fstab_crypttab_are_protected(box):
    for d in ("sda", "sdb", "sdc", "sdd", "sde"):
        box.disk(d, d + "1")
    box.mount("sda1", "/")
    box.swaps.append("/dev/sdb1 partition 1 0 -2")
    box.write()
    box.nodes[str(s.DEV / "disk/by-uuid/AAAA")] = "sdc1"
    (box.tmp / "etc/fstab").write_text("# UUID=x / ext4\nUUID=AAAA /data ext4 noauto 0 0\n")
    (box.tmp / "etc/crypttab").write_text("vault /dev/sdd1 none luks\n")
    assert "swap" in refused("sdb")
    assert "fstab" in refused("sdc")
    assert "crypttab" in refused("sdd")
    assert refused("sde") is None


def test_second_path_to_os_disk_and_active_holders(box):
    box.disk("sda", "sda1", wwid="naa.5000")
    box.disk("sdb", wwid="naa.5000")
    box.disk("sdc", "sdc1", wwid="naa.6000")
    box.disk("dm-5", slaves=["sdc1"])
    box.mount("sda1", "/")
    assert "same hardware ID" in refused("sdb")
    assert "dm-5" in refused("sdc")


def test_real_computer_identifies_its_own_root():
    prot = s.find_protected()
    assert prot.root
    for name in prot.root:
        assert "operating system" in s.why_refused(name, prot)


@pytest.mark.parametrize("name,ok", [
    ("sda", True), ("sdaa", True), ("nvme0n1", True), ("mmcblk0", True), ("sda1", False),
    ("nvme0n1p1", False), ("mmcblk0boot0", False), ("loop0", False), ("dm-0", False),
    ("md0", False), ("sr0", False), ("zram0", False), ("nbd0", False), ("sda\n", False)])
def test_only_whole_physical_disks(name, ok):
    assert s.is_candidate(name) is ok


IDENTITY = """
ATA device, with non-removable media
\tModel Number:       WDC WD10EZEX-08WN4A0
\tSerial Number:      WD-WCC6Y0AAAAAA
\tFirmware Revision:  01.01A01
Configuration:
\tLBA    user addressable sectors:   268435455
\tLBA48  user addressable sectors:  1953525168
\tLogical  Sector size:                   512 bytes
\tPhysical Sector size:                  4096 bytes
\tNominal Media Rotation Rate: 7200
Security:
\tMaster password revision code = 65534
\t\tsupported
\tnot\tenabled
\tnot\tlocked
\t{frozen}
\tnot\texpired: security count
\t\tsupported: enhanced erase
\t104min for SECURITY ERASE UNIT. 104min for ENHANCED SECURITY ERASE UNIT.
"""


def test_parse_identity():
    a = s.parse_hdparm_identity(IDENTITY.format(frozen="\tfrozen"))
    assert (a["model"], a["serial"]) == ("WDC WD10EZEX-08WN4A0", "WD-WCC6Y0AAAAAA")
    assert a["sectors"] == 1953525168 and a["erase_minutes"] == "104" and a["rotation"] == "7200"
    assert a["security"] == {"supported": True, "enabled": False, "locked": False, "frozen": True}
    a = s.parse_hdparm_identity(IDENTITY.format(frozen="not\tfrozen"))
    assert a["security"]["frozen"] is False
    assert s.parse_hdparm_identity("SG_IO: bad/missing sense data") == {}


@pytest.mark.parametrize("text,want", [
    (" max sectors   = 1953525168/1953525168, HPA is disabled", (1953525168, 1953525168)),
    (" max sectors   = 1000000/1953525168, HPA is enabled", (1000000, 1953525168)),
    (" max sectors   = 7814037168/7814037168, ACCESSIBLE MAX ADDRESS disabled",
     (7814037168, 7814037168)),
    (" max sectors   = 1953525168/1, HPA setting seems invalid", None),
    ("SG_IO: bad/missing sense data", None)])
def test_parse_max_sectors(text, want):
    assert s.parse_max_sectors(text) == want


class FakeTools:
    """Stands in for hdparm and nvme with prepared answers; logs what was asked."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []
        self.record = type("R", (), {"data": {"commands": [None] * 99}})()

    def have(self, name):
        return True

    def run(self, argv, status="", timeout=0):
        self.calls.append(" ".join(argv))
        for key, value in self.answers.items():
            if key in self.calls[-1]:
                if isinstance(value, list):
                    value = value.pop(0) if len(value) > 1 else value[0]
                code, out = value if isinstance(value, tuple) else (0, value)
                return code, out.encode() if isinstance(out, str) else out
        return 1, b""

    def text(self, argv):
        return self.run(argv)[1].decode()


def ata_disk(transport="sata", size=1953525168 * 512, frozen="not\tfrozen"):
    return s.Device("sdx", "/dev/sdx", size=size, transport=transport,
                    ata=s.parse_hdparm_identity(IDENTITY.format(frozen=frozen)))


def hidden(limits, dco, dev=None):
    return s.hidden_areas(dev or ata_disk(), FakeTools({"-N": limits, "--dco-identify": dco}))


def test_hidden_areas():
    full = "max sectors = 1953525168/1953525168, HPA is disabled"
    assert hidden(full, "Real max sectors: 1953525168")["status"] == "none found"
    assert hidden(full, "bad/missing sense data")["status"] == "none found"
    h = hidden("max sectors = 1953525168/1953535168, HPA is enabled",
               "Real max sectors: 1953535168")
    assert h["status"] == "detected" and h["hpa"] and not h["dco"] and "5,120,000" in h["summary"]
    h = hidden(full, "Real max sectors: 1953525268")
    assert h["status"] == "detected" and h["dco"] and not h["hpa"]
    assert hidden("bad", "bad")["status"] == "undetermined"
    # an answer that contradicts the drive's identity is not trusted
    assert hidden("max sectors = 5/10, HPA is enabled", "")["status"] == "undetermined"
    short = ata_disk("usb", 1953525168 * 512 - 4096)
    h = hidden(full, "", short)
    assert h["status"] == "detected" and "adapter hides the last 4,096 bytes" in h["summary"]
    adapter = s.Device("sdx", "/dev/sdx", size=1, transport="usb")
    h = hidden("", "", adapter)
    assert h["status"] == "undetermined" and "connecting it directly" in h["summary"]
    stick = s.Device("sdx", "/dev/sdx", size=1, transport="usb", removable=True)
    h = hidden("", "", stick)
    assert h["status"] == "not applicable" and "flash drives" in h["summary"]


def test_stamp_format():
    when = s.stamp()
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(UTC\)", when["utc"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+ \(UTC[+-]\d\d:\d\d\)",
                        when["local"])


def test_record_leaves_out_hostname_and_label_fields():
    data = s.Record("verify").data
    assert "hostname" not in data["host"]
    assert not {"asset_tag", "label_serial"} & data.keys()
    assert "wwn" not in s.Device("sdx", "/dev/sdx").__dict__


@pytest.mark.parametrize("dev,why", [
    (s.Device("sdx", "/dev/sdx"), "answers ATA"), (ata_disk("usb"), "USB"),
    (ata_disk(frozen="\tfrozen"), "frozen")])
def test_ata_erase_refusals(dev, why):
    with pytest.raises(s.Refused, match=why):
        s.check_ata_erase(dev)


def test_ata_erase():
    ok = IDENTITY.format(frozen="not\tfrozen")
    s.check_ata_erase(ata_disk())
    t = FakeTools({"set-pass": "", "--security-erase": "", "-I": ok})
    s.ata_erase(ata_disk(), t)
    assert [c.split()[3] for c in t.calls[:2]] == ["--security-set-pass", "--security-erase"]
    locked = ok.replace("not\tenabled", "\tenabled")
    t = FakeTools({"set-pass": "", "--security-erase": (5, ""), "disable": "", "-I": [locked, ok]})
    with pytest.raises(s.Problem, match="not locked"):
        s.ata_erase(ata_disk(), t)
    with pytest.raises(s.Problem, match="password is: sterilize"):
        s.ata_erase(ata_disk(), FakeTools({"-I": locked}))


def controller(sanicap, serial=b"S1"):
    raw = bytearray(4096)
    raw[4:24] = serial.ljust(20)
    struct.pack_into("<I", raw, 328, sanicap)
    return bytes(raw)


def nvme_box(box, *spaces):
    ctrl = box.tmp / "sys/devices/pci/nvme3"
    ctrl.mkdir(parents=True)
    for n in spaces:
        box.disk(n)
        (box.tmp / "sys/devices" / n / "device").symlink_to(ctrl)
    return s.Device(spaces[0], f"/dev/{spaces[0]}", serial="S1")


def test_nvme_sanitize_checks(box):
    dev = nvme_box(box, "nvme3n1")
    assert s.check_nvme_sanitize(dev, FakeTools({"id-ctrl": controller(0b011)})) == \
        ("/dev/nvme3", 2)
    assert s.check_nvme_sanitize(dev, FakeTools({"id-ctrl": controller(0b001)}))[1] == 4
    with pytest.raises(s.Refused, match="neither"):
        s.check_nvme_sanitize(dev, FakeTools({"id-ctrl": controller(0)}))
    with pytest.raises(s.Refused, match="does not match"):
        s.check_nvme_sanitize(dev, FakeTools({"id-ctrl": controller(3, b"OTHER")}))


def test_nvme_sanitize_refuses_shared_drive(box):
    dev = nvme_box(box, "nvme3n1", "nvme3n2")
    with pytest.raises(s.Refused, match="others"):
        s.check_nvme_sanitize(dev, FakeTools({"id-ctrl": controller(3)}))


def test_nvme_sanitize_waits_for_result(monkeypatch):
    monkeypatch.setattr(s.time, "sleep", lambda _: None)

    def log(state):
        return struct.pack("<HH", 100, state) + bytes(508)
    t = FakeTools({"sanitize /dev": "", "get-log": [log(2), log(2), log(1)]})
    assert s.nvme_sanitize("/dev/nvme3", 2, t) == "block erase"
    assert sum("get-log" in c for c in t.calls) == 3
    for bad in ({"sanitize /dev": (1, "")}, {"sanitize /dev": "", "get-log": log(3)},
                {"sanitize /dev": "", "get-log": log(0)}):
        with pytest.raises(s.Problem):
            s.nvme_sanitize("/dev/nvme3", 2, FakeTools(bad))


@pytest.mark.parametrize("model,make", [
    ("ST1000DM010-2EP102", "Seagate"), ("STORAGE DEVICE", ""), ("CT500MX500SSD1", "Crucial"),
    ("WD_BLACK SN850X", "Western Digital"), ("Samsung SSD 990 PRO", "Samsung"), ("Foo", "")])
def test_guess_make(model, make):
    assert s.guess_make(model) == make


def test_self_test_catches_a_broken_engine(monkeypatch):
    assert all(r["passed"] for r in s.engine_self_test())
    monkeypatch.setattr(s.zerocheck, "examine_chunk", lambda *a: None)
    with pytest.raises(s.Problem, match="self-test"):
        s.engine_self_test()


# What a Samsung USB flash drive (MUF-256DA) answered to `hdparm -I`: exit code 0, no identity.
FLASH_DRIVE_IDENTITY = (
    '\n'
    '/dev/sdc:\n'
    '\n'
    'ATA device, with non-removable media\n'
    'Standards:\n'
    '\tLikely used: 1\n'
    'Configuration:\n'
    '\tLogical\t\tmax\tcurrent\n'
    '\tcylinders\t0\t0\n'
    '\theads\t\t0\t0\n'
    '\tsectors/track\t0\t0\n'
    '\t--\n'
    '\tLogical/Physical Sector size:           512 bytes\n'
    '\tdevice size with M = 1024*1024:           0 MBytes\n'
    '\tdevice size with M = 1000*1000:           0 MBytes \n'
    '\tcache/buffer size  = unknown\n'
    'Capabilities:\n'
    '\tIORDY not likely\n'
    '\tCannot perform double-word IO\n'
    '\tR/W multiple sector transfer: not supported\n'
    '\tDMA: not supported\n'
    '\tPIO: pio0 \n'
)


def test_ata_identity_is_judged_and_explained():
    size = 1953525168 * 512
    good = s.parse_hdparm_identity(IDENTITY.format(frozen="not\tfrozen"))
    assert s.judge_ata_identity(good, 0, size).startswith("Used")
    assert s.judge_ata_identity(good, 0, size // 2).startswith("Not used: it reports")
    empty = s.parse_hdparm_identity(FLASH_DRIVE_IDENTITY)
    assert empty == {}
    assert "not an ATA identity" in s.judge_ata_identity(empty, 0, 256641603584)
    assert s.judge_ata_identity({}, 127, 1).startswith("Not checked")


def test_direct_read_window_is_aligned_and_padded_with_zeros():
    z = s.zerocheck
    raw, window = z.aligned_window(z.CHUNK)
    assert ctypes.addressof(ctypes.c_char.from_buffer(window)) % z.ALIGN == 0
    assert len(window) == z.CHUNK
    window[:] = b"\x01" * z.CHUNK
    assert raw.count(1) == z.CHUNK and raw.count(0) == z.ALIGN


def scan_file(tmp_path, at=None):
    z = s.zerocheck
    path = tmp_path / "sample"
    size = z.CHUNK + 4096 + 512
    with open(path, "wb") as f:
        f.truncate(size)
        if at is not None:
            f.seek(at)
            f.write(b"\x01")
    scan = z.Scan(size, False, False)
    z.run_scan(str(path), scan, 0.0)
    return scan


def test_zerocheck_reads_directly_where_allowed(tmp_path):
    scan = scan_file(tmp_path, at=s.zerocheck.CHUNK + 4096 + 511)
    assert scan.first == s.zerocheck.CHUNK + 4096 + 511
    fd = os.open(tmp_path / "sample", os.O_RDONLY)
    try:
        allowed = s.zerocheck.set_direct(fd, True)
    finally:
        os.close(fd)
    assert scan.direct is allowed


def failing_reads(monkeypatch, fail):
    """Make zerocheck's reads raise fail(read_number) where it returns an error."""
    real_open, count = open, []

    class Failing:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

        def fileno(self):
            return self.f.fileno()

        def readinto(self, buf):
            count.append(1)
            if exc := fail(len(count)):
                raise exc
            return self.f.readinto(buf)

    monkeypatch.setattr(s.zerocheck, "open", lambda *a, **k: Failing(real_open(*a, **k)),
                        raising=False)
    return count


def test_zerocheck_falls_back_when_direct_reads_are_refused(tmp_path, monkeypatch):
    failing_reads(monkeypatch, lambda n: OSError(errno.EINVAL, "Invalid argument") if n == 1
                  else None)
    monkeypatch.setattr(s.zerocheck, "set_direct", lambda fd, on: on)
    scan = scan_file(tmp_path, at=0)
    assert scan.direct is False and scan.first == 0


def test_zerocheck_read_error_reaches_the_caller_with_its_offset(tmp_path, monkeypatch):
    """A read error on the background reader stops the scan, at the right offset."""
    failing_reads(monkeypatch, lambda n: OSError(errno.EIO, "Input/output error") if n == 2
                  else None)
    with pytest.raises(OSError) as caught:
        scan_file(tmp_path)
    assert caught.value.errno == errno.EIO and caught.value.offset == s.zerocheck.CHUNK


def test_zerocheck_is_the_supplied_version():
    assert s.sha256_file(s.Path(s.zerocheck.__file__)) == \
        "e39c9d0f2a7aeae5a2914474dff83c17706b79369c00d7e1de603744974a3405"


def test_remove_hidden_always_stops_for_a_power_cycle(tmp_path, monkeypatch):
    monkeypatch.setattr(s, "SYS", tmp_path)
    record = type("R", (), {"event": lambda self, text: None})()
    sure = "hdparm --yes-i-know-what-i-am-doing"
    hpa = {"hpa": True, "dco": True, "native_sectors": 1953525168, "summary": ""}
    for found, command in ((hpa, f"{sure} -N p1953525168 /dev/sdx"),
                           (hpa | {"hpa": False}, f"{sure} --dco-restore /dev/sdx")):
        t = FakeTools({"hdparm": ""})
        with pytest.raises(s.Problem, match="Power the drive off"):
            s.remove_hidden(ata_disk(), found, t, record)
        assert t.calls == [command]
        with pytest.raises(s.Problem, match="refused to remove"):
            s.remove_hidden(ata_disk(), found, FakeTools({}), record)
    with pytest.raises(s.Problem, match="cannot be removed"):
        nothing = {"hpa": None, "dco": None, "summary": ""}
        s.remove_hidden(ata_disk(), nothing, FakeTools({}), record)


def test_short_reason_counts_snaps_and_lists_the_rest():
    reasons = {"mounted at /", "mounted at /boot/efi", "swap", "listed in /etc/fstab",
               *(f"mounted at /snap/app/{n}" for n in range(41))}
    assert s.summarize(reasons) == "mounted at /, /boot/efi, swap, 41 snap mounts"
    assert s.summarize({"mounted at /data"}) == "mounted at /data"
    many = {f"mounted at /m{n}" for n in range(5)}
    assert s.summarize(many) == "mounted at /m0, /m1, /m2, 2 more mounts"
    assert s.summarize({"listed in /etc/crypttab"}) == "listed in /etc/crypttab"


def test_refusal_is_short_unless_full(box):
    box.disk("sda", "sda1")
    box.mount("sda1", "/")
    for n in range(3):
        box.mount("sda1", f"/snap/app/{n}")
    prot = s.find_protected()
    assert s.why_refused("sda", prot).endswith(": mounted at /, 3 snap mounts")
    assert "mounted at /snap/app/2" in s.why_refused("sda", prot, full=True)


def test_config_round_trip(tmp_path, monkeypatch):
    path = tmp_path / "home/.config/sterilize/config.toml"
    monkeypatch.setattr(s, "config_path", lambda: path)
    (tmp_path / "home").mkdir()
    assert s.load_config() == {}
    saved = {"examiner": 'Jo "JJ" Müller', "case": "26-001", "output": "/tmp/out dir"}
    s.save_config(saved)
    assert s.load_config() == saved
    assert oct(path.stat().st_mode & 0o777) == "0o644"
    s.save_config({"examiner": "Jo", "case": "", "output": ""})
    assert s.load_config() == {"examiner": "Jo"}
    path.chmod(0o644)
    path.write_text("examiner = [broken")
    assert s.load_config() == {}


def test_prompt_offers_the_saved_answer(monkeypatch):
    answers = iter(["", "  New Name ", "none", ""])
    monkeypatch.setattr(s, "ask", lambda prompt: next(answers))
    assert s.prompt_saved("Examiner name", "Old Name") == "Old Name"
    assert s.prompt_saved("Examiner name", "Old Name") == "New Name"
    assert s.prompt_saved("Case number", "26-001", blank="none") == ""
    assert s.prompt_saved("Case number", None, blank="none") == ""


def disk_dev(name):
    return s.Device(name=name, path=f"/dev/{name}", size=1 << 30, model="M", serial=name.upper())


def test_pick_disk_numbers_only_selectable_disks(monkeypatch, capsys):
    later = [(disk_dev("sda"), "sda holds the running operating system: mounted at /"),
             (disk_dev("sdb"), None), (disk_dev("sdc"), None)]
    scans = iter([[]])                                  # first scan: nothing plugged in
    monkeypatch.setattr(s, "disk_rows", lambda full=False: (next(scans, later), ""))
    answers = iter(["", "0", "3", "x", "2"])
    monkeypatch.setattr(s, "ask", lambda prompt: next(answers))
    assert s.pick_disk("wipe") == "/dev/sdc"
    out = capsys.readouterr()
    assert "No disk can be selected" in out.out and "  1  /dev/sdb" in out.out
    assert "  -  /dev/sda" in out.out


def test_pick_disk_quit_and_unknown_os_disk(monkeypatch):
    monkeypatch.setattr(s, "disk_rows", lambda full=False: ([(disk_dev("sdb"), None)], ""))
    monkeypatch.setattr(s, "ask", lambda prompt: "q")
    assert s.pick_disk("verify") is None
    monkeypatch.setattr(s, "disk_rows", lambda full=False: ([], "live session"))
    with pytest.raises(s.Refused, match="live session"):
        s.pick_disk("wipe")


def test_sudo_command_keeps_python_and_color():
    argv = ["wipe", "-c", "26-001"]
    cmd = s.sudo_argv("/usr/bin/sudo", argv, {})
    assert cmd[:4] == ["/usr/bin/sudo", "--", s.sys.executable, s.os.path.realpath(s.__file__)]
    assert cmd[4:] == argv
    assert s.sudo_argv("sudo", argv, {"NO_COLOR": "1"})[-2:] == ["--color", "never"]
    assert s.sudo_argv("sudo", argv, {"FORCE_COLOR": "1"})[-2:] == ["--color", "always"]
    assert s.sudo_argv("sudo", argv, {"FORCE_COLOR": "0"})[4:] == argv
    given = [*argv, "--color=never"]
    assert s.sudo_argv("sudo", given, {"FORCE_COLOR": "1"})[4:] == given


def test_list_never_asks_for_root(monkeypatch):
    monkeypatch.setattr(s.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(s, "become_root", lambda argv: pytest.fail("asked for root"))
    monkeypatch.setattr(s, "disk_rows", lambda full=False: ([], ""))
    assert s.main(["list"]) == 0
    with pytest.raises(SystemExit):
        s.main(["list", "--bogus"])
    called = []
    monkeypatch.setattr(s, "become_root", lambda argv: called.append(argv) or s.sys.exit(0))
    with pytest.raises(SystemExit):
        s.main(["wipe"])
    assert called == [["wipe"]]


def test_batch_loop(monkeypatch, capsys):
    """The menu starts a batch; per-disk fields are cleared, the examiner carries over."""
    monkeypatch.setattr(s.os, "geteuid", lambda: 0)
    monkeypatch.setattr(s, "load_config", dict)
    picks = iter(["/dev/sdb", "/dev/sdc", None])
    monkeypatch.setattr(s, "pick_disk", lambda command: next(picks))
    seen = []

    def run_one(args):
        seen.append((args.device, args.notes, args.examiner))
        args.examiner = "Jo"                     # as prepare() leaves it
        return s.Done(args.device, "SER", s.PASS if len(seen) == 1 else s.FAIL, "id",
                      0 if len(seen) == 1 else 1)

    monkeypatch.setattr(s, "run_one", run_one)
    monkeypatch.setattr(s, "ask", lambda prompt: "y")
    assert s.main(["wipe", "-n", "NOTE-1"]) == 1
    assert seen == [("/dev/sdb", "NOTE-1", ""), ("/dev/sdc", "", "Jo")]
    out = capsys.readouterr().out
    assert "Batch summary" in out and "2, 1 passed" in out

    # A device named on the command line is a single run: no menu, no "another?" prompt.
    seen.clear()
    monkeypatch.setattr(s, "ask", lambda prompt: pytest.fail("asked " + prompt))
    assert s.main(["verify", "/dev/sdd"]) == 0
    assert seen == [("/dev/sdd", "", "")]


# ---- signing and timestamps ------------------------------------------------------------------
def small_pdf():
    import io

    from reportlab.pdfgen import canvas
    out = io.BytesIO()
    page = canvas.Canvas(out, pageCompression=0)
    page.drawString(100, 700, "every addressable byte is zero")
    page.save()
    return out.getvalue()


def check_signature(pdf, cert=None):
    """pyHanko's verdict on the PDF's one signature, trusting cert if given."""
    import io

    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    (sig,) = PdfFileReader(io.BytesIO(pdf)).embedded_signatures
    return validate_pdf_signature(sig, ValidationContext(trust_roots=[cert] if cert else []))


@pytest.fixture
def keyring(tmp_path, monkeypatch):
    """Saved answers and the signing key in a scratch folder; passphrases from a list."""
    (tmp_path / "home").mkdir()
    monkeypatch.setattr(s, "config_path",
                        lambda: tmp_path / "home/.config/sterilize/config.toml")
    typed = []
    monkeypatch.setattr(s, "read_passphrase", lambda prompt: typed.pop(0).encode())
    return typed


def test_first_run_makes_a_key_that_later_runs_open(keyring, capsys):
    keyring += ["correct horse", "correct horse"]
    made = s.load_signer("Jo Examiner")
    key, cert = s.key_paths()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert b"BEGIN CERTIFICATE" in cert.read_bytes()
    assert "no signing key yet" in capsys.readouterr().out.lower()
    keyring += ["wrong", "correct horse"]
    again = s.load_signer("Jo Examiner")
    assert again.signing_cert.dump() == made.signing_cert.dump()
    info = s.signature_info(again, s.DEFAULT_TSA)
    assert info["signer"] == "Jo Examiner" and info["certificate_issuer"] == "self-signed"
    assert info["timestamp_authority"] == s.DEFAULT_TSA
    assert re.fullmatch(r"[0-9a-f]{64}", info["certificate_sha256"])

    keyring += ["correct horse"]                 # another examiner's key is never used
    with pytest.raises(SystemExit):
        s.load_signer("Someone Else")
    keyring += ["no", "no", "no"]                # three wrong passphrases end the run
    with pytest.raises(SystemExit):
        s.load_signer("Jo Examiner")


def test_new_passphrase_must_be_long_and_typed_twice(keyring):
    keyring += ["short"]
    with pytest.raises(SystemExit):
        s.load_signer("Jo")
    keyring += ["long enough", "long enougH"]
    with pytest.raises(SystemExit):
        s.load_signer("Jo")
    assert not s.key_paths()[0].exists()


def test_signed_pdf_breaks_when_changed(keyring):
    keyring += ["correct horse", "correct horse"]
    signer = s.load_signer("Jo")
    pdf = s.sign_pdf(small_pdf(), signer, "Certificate of Media Sterilization")
    assert check_signature(pdf).summary() == "INTACT:UNTRUSTED,UNTOUCHED"
    assert check_signature(pdf, signer.signing_cert).summary() == "INTACT:TRUSTED,UNTOUCHED"
    changed = pdf.replace(b"every addressable", b"every addressablf")
    assert changed != pdf
    assert not check_signature(changed).intact


def local_tsa():
    """A timestamp authority that answers without the network, for pyHanko's test client."""
    import datetime as dt

    from asn1crypto import keys
    from asn1crypto import x509 as asn1
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                           critical=True)
            .sign(key, hashes.SHA256()))
    der = serialization.Encoding.DER
    return DummyTimeStamper(
        tsa_cert=asn1.Certificate.load(cert.public_bytes(der)),
        tsa_key=keys.PrivateKeyInfo.load(key.private_bytes(
            der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())))


def test_signature_carries_the_authority_timestamp_or_goes_without(keyring, monkeypatch):
    keyring += ["correct horse", "correct horse"]
    signer = s.load_signer("Jo")
    monkeypatch.setattr(s, "timestamper", lambda url: local_tsa())
    pdf, why = s.try_timestamped(small_pdf(), signer, "title", "http://tsa.test")
    assert why == ""
    status = check_signature(pdf, signer.signing_cert)
    assert status.intact and status.timestamp_validity is not None

    def unreachable(url):
        raise OSError("Connection refused")
    monkeypatch.setattr(s, "timestamper", unreachable)
    pdf, why = s.try_timestamped(small_pdf(), signer, "title", "http://tsa.test")
    assert pdf is None and "Connection refused" in why
    assert check_signature(s.sign_pdf(small_pdf(), signer, "title"), signer.signing_cert
                           ).timestamp_validity is None


def test_stamp_submits_new_files_and_completes_old_proofs(tmp_path, monkeypatch, capsys):
    target = tmp_path / "a.sha256"
    target.write_text("x")
    calls = []

    def fake_ots(argv):
        calls.append(argv[0])
        if argv[0] == "stamp":
            (tmp_path / "a.sha256.ots").write_bytes(b"proof")
        return 0, ""

    monkeypatch.setattr(s, "ots_run", fake_ots)
    assert s.stamp_files([str(target)]) == s.EXIT_OK
    assert "submitted" in capsys.readouterr().out
    monkeypatch.setattr(s, "ots_heights", lambda proof: [])
    waiting = ("Calendar https://alice.example: Pending confirmation in Bitcoin blockchain\n"
               "Calendar https://bob.example: Pending confirmation in Bitcoin blockchain\n"
               "Failed! Timestamp not complete")
    monkeypatch.setattr(s, "ots_run", lambda argv: (1, waiting))
    assert s.stamp_files([str(target) + ".ots"]) == s.EXIT_INCOMPLETE
    out = capsys.readouterr().out
    assert "pending:" in out and "min ago" in out
    assert "alice.example  waiting to put it in a Bitcoin transaction" in out
    assert f"sterilize stamp {target}.ots" in out
    assert "1 to 3 hours" in out and "Nothing is lost by waiting" in out

    # One calendar has its transaction in a block with 2 of 6 confirmations.
    tx = "ab" * 32
    mined = waiting.replace(
        "bob.example: Pending confirmation in Bitcoin blockchain",
        f"bob.example: Timestamped by transaction {tx}; waiting for 6 confirmations")
    monkeypatch.setattr(s, "ots_run", lambda argv: (1, mined))
    answers = {f"/tx/{tx}/status": '{"confirmed": true, "block_height": 980988, '
                                   '"block_time": 1800000000}',
               "/blocks/tip/height": "980989"}
    monkeypatch.setattr(s, "http_text", lambda url: answers[url.split("/api")[1]])
    assert s.stamp_files([str(target) + ".ots"]) == s.EXIT_INCOMPLETE
    out = capsys.readouterr().out
    assert "bob.example    in Bitcoin block 980988" in out and "2 of 6 confirmations" in out
    assert "about 40 min more" in out and "4 more Bitcoin blocks" in out

    def offline(url):
        raise OSError("offline")
    monkeypatch.setattr(s, "http_text", offline)
    s.stamp_files([str(target) + ".ots"])
    assert "could not look up how many it has" in capsys.readouterr().out
    monkeypatch.setattr(s, "ots_run", fake_ots)
    assert oct((tmp_path / "a.sha256.ots").stat().st_mode & 0o777) == "0o644"   # pending
    monkeypatch.setattr(s, "ots_heights", lambda proof: [930001])
    monkeypatch.setattr(s, "write_receipt", lambda target, proof: (tmp_path / "r.txt", True))
    assert s.stamp_files([str(target)]) == s.EXIT_OK     # the file finds its own proof
    assert oct((tmp_path / "a.sha256.ots").stat().st_mode & 0o777) == "0o444"   # complete
    out = capsys.readouterr().out
    assert "complete, in Bitcoin block 930001" in out and "checked against" in out
    assert calls == ["stamp", "upgrade"]          # the pending upgrade went to its own fake

    monkeypatch.setattr(s, "ots_run", lambda argv: (1, "calendar unreachable"))
    assert s.stamp_files([str(tmp_path / "missing")]) == s.EXIT_TIMESTAMP
    (tmp_path / "b").write_text("y")
    assert s.stamp_files([str(tmp_path / "b")]) == s.EXIT_TIMESTAMP
    assert "calendar unreachable" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["stamp"], ["stamp", "f", "--ots"], ["stamp", "f", "-e", "Jo"],
                                  ["wipe", "/dev/sdb", "/dev/sdc"], ["list", "--no-sign"],
                                  ["list", "--tsa", "none"], ["stamp", "f", "--tsa", "none"]])
def test_command_line_mistakes(argv):
    with pytest.raises(SystemExit) as stop:
        s.main(argv)
    assert stop.value.code == s.EXIT_USAGE


def anchored_proof(tmp_path, height):
    """A file, and a complete proof of it anchored straight in a Bitcoin block (no calendar
    steps), so the block's merkle root is the file's own digest."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.serialize import StreamSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
    target = tmp_path / "run.sha256"
    target.write_text("abc  run.pdf\n")
    with open(target, "rb") as f:
        proof = DetachedTimestampFile.from_fd(OpSHA256(), f)
    proof.timestamp.attestations.add(BitcoinBlockHeaderAttestation(height))
    path = tmp_path / "run.sha256.ots"
    with open(path, "wb") as f:
        proof.serialize(StreamSerializationContext(f))
    return target, path, hashlib.sha256(target.read_bytes()).digest()


def mined_header(root, when=1_800_000_000):
    """An 80-byte block header with this merkle root and real (if easy) proof of work."""
    bits = 0x207FFFFF                                   # the easiest target Bitcoin allows
    target = (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))
    for nonce in range(1 << 16):
        header = (struct.pack("<I", 0x20000000) + bytes(32) + root
                  + struct.pack("<III", when, bits, nonce))
        if int.from_bytes(s.sha256d(header), "little") <= target:
            return header
    raise AssertionError("no nonce found")


def test_receipt_checks_the_proof_against_the_block(tmp_path, monkeypatch):
    target, proof, digest = anchored_proof(tmp_path, 930001)
    header = mined_header(digest)
    monkeypatch.setattr(s, "fetch_headers", lambda h: [("one.test", header), ("two.test", header)])
    receipt, confirmed = s.write_receipt(target, proof)
    text = receipt.read_text()
    assert confirmed and receipt.name == "run.sha256.receipt.txt"
    assert "Result: CONFIRMED" in text and "Bitcoin block 930001" in text
    assert f"File SHA-256:   {digest.hex()}" in text and "(match)" in text
    assert "Proof of work:" in text and "valid (the block" in text and "(both agree)" in text
    block = text.split("Bitcoin block 930001\n")[1].split("\n\n")[0].splitlines()
    starts = {len(line) - len(line.split(":", 1)[1].lstrip()) for line in block}
    assert len(block) == 7 and len(starts) == 1               # the values line up in one column
    assert "meets the target set by its difficulty bits 0x207fffff)" in text
    assert "2027-01-15 08:00:00 (UTC)" in text            # the header's time, 1,800,000,000
    assert text.isascii() and "\n      ots verify run.sha256.ots\n" in text
    assert all(len(line) <= 80 for line in text.split("Notes:")[1].splitlines())

    wrong = mined_header(bytes(32))                       # a block without this file in it
    monkeypatch.setattr(s, "fetch_headers", lambda h: [("one.test", wrong)])
    receipt, confirmed = s.write_receipt(target, proof)
    text = receipt.read_text()
    assert not confirmed and "NOT CONFIRMED" in text and "NO MATCH" in text
    assert "(the other did not answer)" in text

    monkeypatch.setattr(s, "fetch_headers", lambda h: [("one.test", header), ("two.test", wrong)])
    receipt, confirmed = s.write_receipt(target, proof)
    assert not confirmed and "disagree" in receipt.read_text()

    target.write_text("changed")                          # the file no longer matches its proof
    monkeypatch.setattr(s, "fetch_headers", lambda h: [("one.test", header)])
    assert "WARNING: the file next to the proof" in s.write_receipt(target, proof)[0].read_text()

    monkeypatch.setattr(s, "fetch_headers", lambda h: [])
    with pytest.raises(OSError, match="no block explorer answered"):
        s.write_receipt(target, proof)


def test_damaged_proof_is_reported_not_crashed(tmp_path):
    bad = tmp_path / "x.ots"
    bad.write_bytes(b"not a proof")
    with pytest.raises(OSError, match="not a valid OpenTimestamps proof"):
        s.ots_heights(bad)


def test_recheck_waits_in_place_until_complete(tmp_path, monkeypatch, capsys):
    proof = tmp_path / "a.sha256.ots"
    proof.write_bytes(b"proof")
    waiting = {"https://alice.example": "Pending confirmation in Bitcoin blockchain"}
    answers = iter([([], waiting), ([], {}), ([980988], waiting)])   # pending, offline, done
    monkeypatch.setattr(s, "ots_upgrade", lambda p: next(answers))
    monkeypatch.setattr(s, "ots_heights", lambda p: [980988])
    monkeypatch.setattr(s, "write_receipt", lambda t, p: (tmp_path / "r.txt", True))
    slept, now = [], [1_800_000_000.0]

    def sleep(seconds):                       # the clock moves only while asleep
        slept.append(seconds)
        now[0] += seconds
    monkeypatch.setattr(s.time, "sleep", sleep)
    monkeypatch.setattr(s.time, "time", lambda: now[0])
    assert s.stamp_files([str(proof)], minutes=5) == s.EXIT_OK
    out = capsys.readouterr().out
    assert out.count("Next check at") == 2 and "Ctrl-C stops" in out     # not a terminal
    assert "No calendar answered" in out                                # the offline round
    assert "complete, in Bitcoin block 980988" in out and "checked against" in out
    assert "\033[" not in out and slept == [300, 300]


def test_recheck_stops_cleanly_on_ctrl_c(tmp_path, monkeypatch, capsys):
    proof = tmp_path / "a.sha256.ots"
    proof.write_bytes(b"proof")
    monkeypatch.setattr(s, "ots_upgrade", lambda p: ([], {}))

    def interrupted(seconds):
        raise s.Stopped(2)
    monkeypatch.setattr(s.time, "sleep", interrupted)
    assert s.stamp_files([str(proof)], minutes=10) == s.EXIT_INCOMPLETE
    assert "stopped; still pending, and unchanged" in capsys.readouterr().err


def test_board_draws_over_its_last_lines_on_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(s.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(s.shutil, "get_terminal_size", lambda: os.terminal_size((20, 24)))
    board = s.Board()
    board.draw(["short", "x" * 25])           # the long line wraps onto a second row
    assert board.rows == 3
    board.draw([f"{s.C.red}one{s.C.rst}"])    # color codes take no room
    assert board.rows == 1
    board.clear()
    out = capsys.readouterr().out
    assert out.startswith("\033[Jshort\n") and "\033[3F\033[J" in out
    assert out.endswith("\033[1F\033[J")


def test_recheck_needs_whole_minutes_and_only_for_stamp():
    for argv in (["stamp", "f", "--recheck", "0"], ["stamp", "f", "--recheck", "2.5"],
                 ["verify", "--recheck", "5"]):
        with pytest.raises(SystemExit) as stop:
            s.main(argv)
        assert stop.value.code == s.EXIT_USAGE
