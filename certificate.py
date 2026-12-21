# SPDX-License-Identifier: GPL-3.0-or-later
# Purpose: Draw the certificate of sterilization (PDF) from a finished record.
"""The certificate only restates the record: it makes no decisions of its own."""

from __future__ import annotations

import io
from typing import Any
from urllib.parse import urlparse
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

INK, GRAY, RULE = colors.HexColor("#1a1a1a"), colors.HexColor("#555555"), colors.HexColor("#bbbbbb")
RESULT_COLORS = {"PASS": "#1b6e3c", "FAIL": "#a61b1b", "INCOMPLETE": "#8a5a00"}

TEXT = ParagraphStyle("text", fontName="Helvetica", fontSize=9.5, leading=12, textColor=INK)
LABEL = ParagraphStyle("label", parent=TEXT, textColor=GRAY)
SMALL = ParagraphStyle("small", parent=TEXT, fontSize=8.5, leading=11)
MONO = ParagraphStyle("mono", parent=TEXT, fontName="Courier", fontSize=8, leading=10)
HEAD = ParagraphStyle("head", parent=TEXT, fontName="Helvetica-Bold", fontSize=11, leading=14,
                      spaceBefore=10, spaceAfter=3)
TITLE = ParagraphStyle("title", parent=TEXT, fontName="Helvetica-Bold", fontSize=18, leading=22)


def latin(text: Any) -> str:
    """The built-in PDF fonts cover Latin-1 only; show anything else as \\uNNNN."""
    return escape(str(text).encode("latin-1", "backslashreplace").decode("latin-1"))


def para(text: Any, style: ParagraphStyle = TEXT) -> Paragraph:
    return Paragraph(latin(text), style)


def rows(items: list[tuple[str, Any]], style: ParagraphStyle = TEXT,
         valign: str = "TOP") -> Table:
    body = [[para(k, LABEL), para("-" if v in (None, "") else v, style)] for k, v in items]
    table = Table(body, colWidths=[1.6 * inch, 5.4 * inch])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), valign), ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return table


def section(title: str, table: Table) -> KeepTogether:
    return KeepTogether([para(title, HEAD), table])


def count(n: int | None) -> str:
    return "not available" if n is None else f"{n:,} bytes"


def duration(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def moment(when: dict[str, str] | None) -> str:
    return f"{when['local']}  /  {when['utc']}" if when else "-"


def times(part: dict[str, Any]) -> list[tuple[str, Any]]:
    return [("Started", moment(part.get("started"))), ("Finished", moment(part.get("finished"))),
            ("Duration", duration(part.get("duration_seconds", 0)))]


# How each bus is written, for the transports lsblk reports.
BUS_NAMES = {"usb": "USB", "sata": "SATA", "ata": "ATA", "nvme": "NVMe", "sas": "SAS",
             "scsi": "SCSI", "iscsi": "iSCSI", "fc": "Fibre Channel", "mmc": "SD/MMC",
             "virtio": "virtio"}


def bus_name(transport: str) -> str:
    return BUS_NAMES.get(transport, transport.upper()) if transport else "unknown"


def device_rows(d: dict[str, Any]) -> list[tuple[str, Any]]:
    dev = d["device"]
    make = f"{dev['make']} ({dev['make_basis']})" if dev["make"] else "not reported by the device"
    out = [("Media type", dev["media_type"]), ("Make", make),
           ("Model", dev["model"] or "not reported by the device"),
           ("Serial number", dev["serial"] or "not reported by the device"),
           ("Firmware", dev["firmware"]),
           ("Capacity", f"{count(dev['size'])} ({dev['size'] / 1e9:,.2f} GB), "
                        f"{dev['logical_sector']}-byte logical sectors"),
           ("Connection", f"{bus_name(dev['transport'])}, as {dev['path']}")]
    if dev["bridge"]:
        out.append(("USB adapter", dev["bridge"]))
    out += [("Identity source", dev["identity_source"]),
            ("Hidden areas", d["hidden_areas"]["summary"])]
    return out


def sterilization_rows(d: dict[str, Any]) -> list[tuple[str, Any]]:
    part = d["sterilization"]
    if d["kind"] == "verify":
        return [("Performed", "No. This run only verified the media and did not write to it.")]
    if not part:
        return [("Performed", "No. See the result above.")]
    out = [("Method", part["description"])]
    if part["firmware_erase"]:
        out.append(("Drive's own erase", part["firmware_erase"]))
    out += [*times(part),
            ("Bytes written", f"{count(part['bytes_written'])} of {count(part['device_bytes'])}"),
            ("Kernel write count", count(part.get("bytes_written_to_device"))),
            ("Outcome", part["result"])]
    return out


def verification_rows(d: dict[str, Any]) -> list[tuple[str, Any]]:
    part = d["verification"]
    if not part:
        return [("Performed", "No. See the result above.")]
    tests = part["self_test"]
    out = [("Method", part["method"]), ("Engine", part["engine"]),
           ("Engine self-test", f"{sum(t['passed'] for t in tests)} of {len(tests)} "
                                "known-answer tests passed immediately before this job"),
           *times(part),
           ("Bytes checked", f"{count(part.get('bytes_checked'))} of "
                             f"{count(part.get('device_bytes'))}"),
           ("Kernel read count", count(part.get("bytes_read_from_device")))]
    if "direct_reads" in part:
        out.append(("Reads", "direct from the media, bypassing the operating system's cache"
                    if part["direct_reads"] else "through the operating system's cache, which "
                    "was dropped as it went (direct reads were refused)"))
    if part.get("first_nonzero_offset") is not None:
        out.append(("First non-zero", f"byte offset {part['first_nonzero_offset']:,}"))
    if part.get("nonzero_bytes") is not None:
        out += [("Last non-zero", f"byte offset {part['last_nonzero_offset']:,}"),
                ("Non-zero data", f"{count(part['nonzero_bytes'])} in "
                                  f"{part['nonzero_regions']:,} region(s)")]
    out.append(("Outcome", part["result"]))
    return out


FLASH_MEDIA = ("USB flash drive", "Memory card in a USB card reader", "SD card or eMMC")


def scope(d: dict[str, Any]) -> list[str]:
    """What this document does and does not show, worded for the kind of media at hand."""
    dev = d["device"]
    kind = dev["media_type"]
    covered = "This document covers every sector the operating system can address."
    if kind.startswith("Hard disk drive"):
        out = [f"{covered} Sectors the drive has remapped after a defect cannot be read this "
               "way, so they are not covered."]
    elif kind in FLASH_MEDIA or "SSD" in kind or kind.startswith("Solid state drive"):
        out = [f"{covered} Flash storage also keeps spare and retired blocks that the "
               "operating system cannot address, so they are not covered."]
    else:
        out = [f"{covered} Remapped sectors, and any spare area if the device uses flash "
               "storage, cannot be addressed by the operating system, so they are not covered."]
    if kind == "Memory card in a USB card reader":
        out.append("The make, model and serial number came from the card reader, not from the "
                   "card in it. Identify the card by the markings on it.")
    elif dev["transport"] == "usb" and not dev["ata"] and kind != "USB flash drive":
        out.append("The make, model and serial number came through the USB interface and may "
                   "belong to an adapter rather than the drive inside it. Compare them with the "
                   "label on the drive.")
    if kind in FLASH_MEDIA:
        out.append("Checking for zeros does not detect counterfeit flash media that reports a "
                   "false capacity.")
    out.append("The kernel counts are the bytes Linux itself recorded moving to or from the "
               "device, kept separately from this tool's own counts. They can be slightly "
               "higher when data passes through the operating system's cache.")
    return out


class NumberedCanvas(Canvas):
    """Adds the certificate ID and 'Page x of y' to every page."""

    certificate_id = ""

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._pages: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        for state in self._pages:
            self.__dict__.update(state)
            self.setFont("Helvetica", 8)
            self.setFillColor(GRAY)
            self.drawString(0.75 * inch, 0.45 * inch, f"Certificate {self.certificate_id}")
            self.drawRightString(letter[0] - 0.75 * inch, 0.45 * inch,
                                 f"Page {self._pageNumber} of {len(self._pages)}")
            super().showPage()
        super().save()


def title_of(d: dict[str, Any]) -> str:
    """Only a pass is called a certificate; anything else is a record of what happened."""
    job = "Sterilization" if d["kind"] == "wipe" else "Verification"
    return f"{'Certificate' if d['result']['outcome'] == 'PASS' else 'Record'} of Media {job}"


def signature_block(d: dict[str, Any]) -> list[Any]:
    """The examiner's typed signature, dated when the tool finished, and the digital one."""
    finished = (d["result"].get("finished") or {}).get("local", "")
    signed = d.get("signature")
    sign = Table([[para("Signature", LABEL), Paragraph(f"<i>/s/ {latin(d['examiner'])}</i>", TEXT),
                   para("Date", LABEL), para(finished.split(" (")[0])],
                  [para("Name", LABEL), para(d["examiner"]), "", ""]],
                 colWidths=[0.9 * inch, 3.4 * inch, 0.6 * inch, 2.1 * inch],
                 rowHeights=[30, 18])
    sign.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
                              ("LEFTPADDING", (0, 0), (-1, -1), 2),
                              ("LINEBELOW", (1, 0), (1, 0), 0.6, GRAY),
                              ("LINEBELOW", (3, 0), (3, 0), 0.6, GRAY)]))
    if not signed:
        return [Spacer(1, 8), sign]
    issuer = signed["certificate_issuer"]
    tsa = signed.get("timestamp_authority")
    when = ("when the tool finished, with the time certified by the timestamp authority "
            f"{latin(urlparse(tsa).hostname or tsa)} (shown in the signature's details)"
            if tsa else "when the tool finished")
    who = ("a self-signed certificate, so a PDF reader shows the signer as not yet trusted "
           "until the certificate is matched to the examiner's certificate on file"
           if issuer == "self-signed" else f"a certificate issued by {latin(issuer)}")
    note = (f"Digitally signed by {latin(signed['signer'])} {when}. Any change to this PDF "
            f"after signing shows as a broken signature in a PDF reader's signature panel. "
            f"The signature uses {who}. That certificate's SHA-256 fingerprint is listed "
            f"under Integrity as Signing certificate. A PDF reader shows it in the "
            f"signature's certificate details (case and spacing may differ). For the "
            f"examiner's signing-certificate.pem file, it is the output of: "
            f"<font face='Courier'>openssl x509 -in signing-certificate.pem -outform der "
            f"| sha256sum</font>")
    return [Spacer(1, 8), sign, Spacer(1, 4), Paragraph(note, SMALL)]


def render(d: dict[str, Any], record_sha256: str) -> bytes:
    """The certificate as PDF bytes. record_sha256 ties it to the JSON record."""
    result, tool, host = d["result"], d["tool"], d["host"]
    shade = colors.HexColor(RESULT_COLORS[result["outcome"]])
    white = ParagraphStyle("white", parent=TEXT, textColor=colors.white, fontSize=11, leading=14)
    title = title_of(d)
    banner = Table([[Paragraph(f"<b>{result['outcome']}</b>: {latin(result['text'])}", white)]],
                   colWidths=[7 * inch])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), shade),
                                ("TOPPADDING", (0, 0), (-1, -1), 7),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                                ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    engine = tool["verification_engine"]
    system = [("Tool", f"{tool['name']} {tool['version']}"),
              ("Verification engine", f"{engine['name']} {engine['version']}"),
              ("Computer", f"{host['os']}, Linux {host['kernel']}, "
                           f"{host['machine']}, Python {tool['python']}"),
              ("Clock", {"yes": "synchronized to a network time source",
                         "no": "not synchronized to a network time source"}.get(
                             host["clock_synchronized"], "synchronization status unknown")),
              ("Safety check", d["os_protection"]["checks"])]
    hashes = [*tool["sha256"].items(), ("JSON record", record_sha256)]
    if d.get("signature"):
        hashes.append(("Signing certificate", d["signature"]["certificate_sha256"]))
    story = [
        para(title, TITLE), Spacer(1, 6), banner, Spacer(1, 6),
        rows([("Certificate ID", d["certificate_id"]), ("Examiner", d["examiner"]),
              ("Case number", d["case_number"] or "not recorded"),
              *([("Notes", d["notes"])] if d["notes"] else [])]),
        section("Media", rows(device_rows(d))),
        section("Sterilization", rows(sterilization_rows(d))),
        section("Verification", rows(verification_rows(d))),
        section("Tool and computer", rows(system)),
        section("Integrity (SHA-256)", rows(hashes, MONO, "MIDDLE")),
        KeepTogether([para("Scope", HEAD), *(para(t, SMALL) for t in scope(d))]),
        KeepTogether(signature_block(d))]
    out = io.BytesIO()
    side = 0.75 * inch - 6       # the frame adds 6 points of padding of its own
    doc = SimpleDocTemplate(out, pagesize=letter, leftMargin=side, rightMargin=side,
                            topMargin=0.65 * inch, bottomMargin=0.8 * inch,
                            title=f"{title} {d['certificate_id']}", author=d["examiner"],
                            creator=f"{tool['name']} {tool['version']}")
    canvas = type("CertCanvas", (NumberedCanvas,), {"certificate_id": d["certificate_id"]})
    doc.build(story, canvasmaker=canvas)
    return out.getvalue()
