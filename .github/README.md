# sterilize

A command-line tool for Ubuntu that sterilizes forensic destination media: it overwrites the
media with zeros, verifies every addressable byte with zerocheck (the bundled `zerocheck.py`),
and generates a signed certificate of sterilization. It can also verify media without writing
to it.

**`wipe` permanently erases everything on the selected disk.** Disks the operating system uses
are refused, and each disk must be confirmed by typing its serial number (see
[How the operating system disk is protected](#how-the-operating-system-disk-is-protected)).
Still, check that the selected disk is the right one before you confirm.

## Install

Needs [uv](https://docs.astral.sh/uv/) and Ubuntu 24.04:

    sudo apt install hdparm nvme-cli
    git clone https://github.com/ForensicFoundry/media-sterilizer.git
    cd media-sterilizer
    uv tool install --editable .

This puts a `sterilize` command in `~/.local/bin` (run `uv tool update-shell` once if that
folder is not on your PATH). It is editable: it runs the code in this folder, so changes take
effect without installing again. Records are saved in the folder you run it from, so `cd` to
where you want them first. To remove it: `uv tool uninstall media-sterilizer`.

For the tests, also run `uv sync` to create the project's `.venv`.

uv fetches Python 3.15 if it is missing. `hdparm` finds hidden areas (HPA and DCO) and reads a
drive's own identity. `nvme-cli` is needed only for `--method nvme-sanitize` and to report
unallocated NVMe capacity.

## Use

Run it as yourself. `wipe` and `verify` ask sudo for root on their own; `list` needs no root.

    sterilize list                       # which disks can be selected, and why the rest cannot
    sterilize wipe                       # choose from a numbered menu, then more disks in a batch
    sterilize wipe /dev/sdX -c 26-001    # one named disk, no menu
    sterilize verify                     # check without writing
    sterilize wipe --ots                 # also anchor an OpenTimestamps proof in Bitcoin
    sterilize stamp FILE.sha256.ots      # hours later: complete that timestamp
    sterilize --help

From the menu you pick a disk by number (Enter rescans after you plug one in), then type
the disk's serial number to confirm. After each disk it asks "Do another disk?", and at the
end of a batch it prints one line per disk. The PDF is signed when the run finishes (see
[Signing](#signing)). The examiner name, case number and output folder are offered from the
last run (saved in `~/.config/sterilize/config.toml`); press Enter to keep them. Records go
to `./sterilization-records` (in the folder you run it from) unless you choose another
folder:

| File | Contents |
| --- | --- |
| `.pdf` | The certificate, signed. Titled "Record" instead if the result is not a pass |
| `.json` | Everything: each step, each disk command and its output, all times |
| `.sha256` | Checksums of both. Check with `sha256sum -c` |
| `.sha256.ots` | With `--ots` only: the OpenTimestamps proof of the `.sha256` file |
| `.sha256.receipt.txt` | Made by `sterilize stamp` once the proof is complete: what it proves, checked against Bitcoin |

The certificate also contains the SHA-256 of the JSON record and of the tool's source files.
`sterilize list --full` shows every reason a disk is protected.

## Signing

The certificate is signed twice when the tool finishes, with no printing:

- Typed: "/s/ Examiner Name", dated with the time the run finished.
- Digital: a PDF signature (PAdES, SHA-256) made with the examiner's key. Any change to the
  PDF after signing shows as a broken signature in a PDF reader's signature panel. The
  Integrity section lists the signing certificate's SHA-256 fingerprint, and the JSON record
  keeps it too.
- Timestamp: the signature carries an RFC 3161 timestamp from a timestamp authority
  (default: DigiCert's free one, `http://timestamp.digicert.com`; choose another with
  `--tsa URL`, or none with `--tsa none`). PDF readers show its time in the signature's
  details, and it keeps the signature valid after the certificate expires. Only a hash of the
  signature is sent. If the authority does not answer, the PDF is signed without the
  timestamp, and the PDF, the record and the summary all say so. It is also tried before the
  run starts, so you hear about a problem early.

The first run makes the key: it asks for a new passphrase (8 characters or more) and saves a
3072-bit RSA key with a self-signed certificate in the examiner's name, valid for 10 years:

| File | Contents |
| --- | --- |
| `~/.config/sterilize/signing.p12` | Private key and certificate, passphrase protected. Back it up; keep it private |
| `~/.config/sterilize/signing-certificate.pem` | The certificate alone, to give to anyone who checks a signature |

Later runs ask for the passphrase once (once per batch), before any writing. A key in someone
else's name is refused. Because the certificate is self-signed, a PDF reader reports the
signature as intact but the signer as not trusted, until the reader is told to trust
`signing-certificate.pem`. Keep that file on record (for example with the lab's records, or
timestamped with `sterilize stamp`) so a signature can be matched to it later. The
fingerprint on the certificate is the SHA-256 of the certificate itself, not of the `.pem`
text file, so `sha256sum signing-certificate.pem` gives a different value. Use
`openssl x509 -in signing-certificate.pem -outform der | sha256sum`; a PDF reader shows the
same value in the signature's certificate details. A certificate from a certificate
authority can replace the pair: save it as `signing.p12` (PKCS#12, with a passphrase).
`--no-sign` leaves the digital signature off.

## Timestamps (--ots)

`--ots` timestamps the `.sha256` file through the public
[OpenTimestamps](https://opentimestamps.org) calendars, which anchor it in the Bitcoin
blockchain. The `.sha256` file holds the hashes of the PDF and the JSON record, and those hold
the hashes of `sterilize.py`, `certificate.py` and `zerocheck.py`, so one proof fixes all of
them: none of them can later be changed, or made up, and still match a proof dated earlier.
Only a hash, salted by the client, is sent; no file or name leaves the computer.

The proof (`.sha256.ots`) is pending until Bitcoin confirms it, usually within a few hours.
Then run `sterilize stamp FILE.sha256.ots` to fetch the Bitcoin part, so the proof stands on
its own without the calendars. It also writes a readable receipt, `FILE.sha256.receipt.txt`:
the file and its SHA-256, the Bitcoin block number, hash and time, the merkle root the proof
needs and the one in the block, and the result. The block header comes from two public block
explorers (mempool.space and blockstream.info), which must agree; `sterilize` then checks the
header's hash and proof of work itself, and that its merkle root is the one the proof needs.
Only the block number is sent to them.

While the proof is pending, `stamp` says how old it is, where each calendar is with it (with
the Bitcoin block and confirmations once it is in a transaction), and how long is left, and
exits with status 7 so a script can try again later. `--recheck MIN` waits instead: it checks
again every MIN minutes, the status updated in place with a countdown, until the proof is
complete, then writes the receipt. Ctrl-C stops it and leaves the proof as it is. Running
`stamp` again on a complete proof checks it and writes the receipt again. The receipt is for
readers; the `.ots` file is the evidence.

`sterilize stamp FILE` also timestamps any file afterward (for example, when the internet was
down during the run). Anyone can check a proof with the `ots` client
(`ots verify FILE.sha256.ots`, which needs a Bitcoin node) or at opentimestamps.org.

A timestamp proves the files existed, unchanged, by that time. It does not prove what they
say is true: that rests on the tool's source (whose hashes the certificate lists, and which
can be compared with a published release) and on the examiner.

## How the operating system disk is protected

1. Every mounted filesystem, swap area, and entry in `/etc/fstab` and `/etc/crypttab` is traced
   through LUKS, LVM, RAID, btrfs and ZFS to its physical disks. Those disks are refused.
2. If the disk holding `/` cannot be identified, every disk is refused.
3. The disk is opened for exclusive use. The Linux kernel refuses this on its own if any part
   of the disk is in use, and it blocks anything from mounting the disk until the run ends.
4. The checks run again after you confirm, just before the first write.

No option turns any of this off. An internal disk that Ubuntu does not use, such as a separate
Windows disk, is not an OS disk by these rules. Check the contents shown before you confirm.

## What a pass means

- Every byte the operating system can address was read back and is zero.
- zerocheck passed a known-answer test just before the run.
- The disk was the same one, at the same size, from start to finish.
- No hidden area was found. If that could not be determined, the certificate says so. HPA and
  DCO are ATA features, so for NVMe drives, SD cards, USB flash drives and memory cards the
  certificate says they do not apply. A USB device counts as a flash drive or card reader when
  it reports removable media.

It does not cover remapped sectors, or the spare and retired blocks of flash storage (SSDs,
flash drives, memory cards). The certificate's Scope section words this for the media at hand.
It does not detect counterfeit flash media with a false capacity. For a card in a USB reader,
the serial number may be the reader's: record the number printed on the card with `--notes`.

## Firmware erase methods

`ata-secure-erase` and `nvme-sanitize` run the drive's own erase, then the normal zero pass and
verification. Do not cut power during either. If an ATA erase is interrupted the drive can stay
locked; the password is `sterilize`.

## Tests

    uv run pytest                                  # logic only
    sudo .venv/bin/python -m pytest                # plus whole runs on scratch loop devices

To try the program by hand without a USB drive, `tests/loopdisk.sh` makes a 10 GB ext4 test
image and runs the real `sterilize` on it through the test harness. The installed `sterilize`
refuses loop devices; only the test harness accepts one, and only the one it is given.

    sudo tests/loopdisk.sh reset         # make ~/sterilize-test/disk.img
    sudo tests/loopdisk.sh verify        # should fail: the disk holds data
    sudo tests/loopdisk.sh wipe --ots    # type TEST-LOOP-01 to confirm
    sudo tests/loopdisk.sh detach

Test runs keep their own saved answers, signing key and records in `~/sterilize-test/`, so
test certificates are never signed with the real key. `tests/loopdisk.sh --help` lists the
fault patches (slow, readerror and others) it can inject.

**Not tested on real hardware:** `ata-secure-erase`, `nvme-sanitize` and `--remove-hidden` have
been tested only against simulated drive responses. Validate them, and the normal method, on
your own spare drives before casework, and keep the results.

## Changing the code

Set `VERSION` near the top of `sterilize.py`. One test pins the SHA-256 of `zerocheck.py`;
update it when you replace that file.

## License

GPL-3.0-or-later. See [LICENSE](../LICENSE).
