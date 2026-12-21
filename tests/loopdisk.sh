#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Purpose: Try sterilize on a file-backed test disk (a loop device) through tests/harness.py.
#
# The released sterilize refuses loop devices on purpose. The harness runs the real program
# but accepts the one loop device it is given, so this script attaches the test image and
# hands that loop device to the harness. Nothing here changes the released program.

set -uo pipefail

VERSION="26.12.1"
SCRIPT_NAME="loopdisk.sh"
DEFAULT_SIZE="10G"
DEFAULT_SERIAL="TEST-LOOP-01"
LABEL="STZTEST"

REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
PYTHON="$REPO/.venv/bin/python"
HARNESS="$REPO/tests/harness.py"

# ---- color -----------------------------------------------------------------------------------
color_mode="auto"
for arg in "$@"; do                      # read early, so errors in parsing are colored right
    case "$arg" in
        --color=*) color_mode="${arg#--color=}" ;;
    esac
done
prev=""
for arg in "$@"; do
    [ "$prev" = "--color" ] && color_mode="$arg"
    prev="$arg"
done

use_color() {                            # $1: file descriptor
    case "$color_mode" in
        always) return 0 ;;
        never) return 1 ;;
    esac
    [ -n "${NO_COLOR:-}" ] && return 1
    [ -n "${FORCE_COLOR:-}" ] && [ "${FORCE_COLOR}" != "0" ] && return 0
    [ -t "$1" ]
}

if use_color 1; then
    BLD=$'\033[1m' DIM=$'\033[2m' GRN=$'\033[32m' BLU=$'\033[34m' CYN=$'\033[36m'
    RST=$'\033[0m'
else
    BLD="" DIM="" GRN="" BLU="" CYN="" RST=""
fi
if use_color 2; then
    ERED=$'\033[31m' EYEL=$'\033[33m' ERST=$'\033[0m'
else
    ERED="" EYEL="" ERST=""
fi

err() { printf '  %serror:%s %s\n' "$ERED" "$ERST" "$*" >&2; }
warn() { printf '  %swarning:%s %s\n' "$EYEL" "$ERST" "$*" >&2; }
ok() { printf '  %sok:%s %s\n' "$GRN" "$RST" "$*"; }
die() { err "$1"; exit "${2:-1}"; }

# ---- the person who ran sudo, whose home holds the test disk ----------------------------------
user_home() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        getent passwd "$SUDO_USER" | cut -d: -f6
    else
        printf '%s\n' "$HOME"
    fi
}
HOME_DIR="$(user_home)"
DEFAULT_IMAGE="$HOME_DIR/sterilize-test/disk.img"

usage() {
    local h="$BLD$CYN" r="$RST" d="$DIM"
    cat <<EOF

${BLD}${BLU}${SCRIPT_NAME}${r} ${d}${VERSION}${r}
Try sterilize on a file-backed test disk. Attaches the test image as a loop
device and runs the real sterilize on it through tests/harness.py, which accepts
that one loop device. The released sterilize still refuses loop devices.

${h}Usage:${r}
  sudo tests/${SCRIPT_NAME} [options] wipe   [sterilize options]
  sudo tests/${SCRIPT_NAME} [options] verify [sterilize options]
  sudo tests/${SCRIPT_NAME} [options] reset
  sudo tests/${SCRIPT_NAME} [options] detach
       tests/${SCRIPT_NAME} [options] status

${h}Commands:${r}
  wipe                  sterilize wipe on the test disk; anything after it goes
                        to sterilize (e.g. --ots, -n "note", -a)
  verify                sterilize verify on the test disk, likewise
  reset                 Make a new test image: ext4, labeled ${LABEL}, holding
                        a small text file and 50 MB of random data (so verify
                        fails until it is wiped). Detaches the old one first.
  detach                Detach the loop device of the test image
  status                Show the test image and its loop device

${h}Options:${r}
  -i, --image FILE      The test image ${d}(optional; default:
                        ~/sterilize-test/disk.img of the person who ran sudo)${r}
  -s, --size SIZE       Size for reset, as for truncate ${d}(optional; default:
                        ${DEFAULT_SIZE})${r}
      --serial TEXT     Serial number the test disk reports; type it to confirm
                        a wipe ${d}(optional; default: ${DEFAULT_SERIAL})${r}
  -p, --patch LIST      Faults for the harness to inject, comma separated: slow,
                        hidden, readerror, swapped, shortwrite, kernel-only
                        ${d}(optional; default: none)${r}
      --color WHEN      auto, always, or never ${d}(optional; default: auto)${r}
  -h, --help            Show this help and exit ${d}(optional)${r}
  -v, --version         Show version and exit ${d}(optional)${r}

${h}Order of operations:${r}
  1. sudo tests/${SCRIPT_NAME} reset        make the test image (once, or to
                                         start over)
  2. sudo tests/${SCRIPT_NAME} verify       optional: should FAIL, the disk
                                         holds data
  3. sudo tests/${SCRIPT_NAME} wipe --ots   type ${DEFAULT_SERIAL} to confirm
  4. sudo tests/${SCRIPT_NAME} detach       when finished
  Run "uv sync" in the repo first, so .venv exists.

${h}Files:${r}
  Next to the image (default ~/sterilize-test/):
  config.toml, signing.p12, signing-certificate.pem
                        sterilize's saved answers and a separate test signing
                        key, so test certificates are never signed with the
                        real key
  records/              The certificates and records of the test runs

${h}Environment:${r}
  NO_COLOR              Disable color when set
  FORCE_COLOR           Force color when set (and not 0)

${h}Exit status:${r}
  0    success (for wipe and verify: sterilize's own exit status, 0 for a pass)
  1    an error in this script
  2    bad usage
  else sterilize's exit status (see sterilize --help)
EOF
}

# ---- arguments --------------------------------------------------------------------------------
image="$DEFAULT_IMAGE"
size="$DEFAULT_SIZE"
serial="$DEFAULT_SERIAL"
patches=""
command=""
while [ $# -gt 0 ] && [ -z "$command" ]; do
    case "$1" in
        -h|--help) usage; echo; exit 0 ;;
        -v|--version) printf '\n%s%s%s %s%s%s\n' "$BLD$BLU" "$SCRIPT_NAME" "$RST" "$DIM" "$VERSION" "$RST"; exit 0 ;;
        -i|--image) [ $# -ge 2 ] || die "$1 needs a file (see --help)" 2; image="$2"; shift ;;
        --image=*) image="${1#*=}" ;;
        -s|--size) [ $# -ge 2 ] || die "$1 needs a size (see --help)" 2; size="$2"; shift ;;
        --size=*) size="${1#*=}" ;;
        --serial) [ $# -ge 2 ] || die "$1 needs text (see --help)" 2; serial="$2"; shift ;;
        --serial=*) serial="${1#*=}" ;;
        -p|--patch) [ $# -ge 2 ] || die "$1 needs a list (see --help)" 2; patches="$2"; shift ;;
        --patch=*) patches="${1#*=}" ;;
        --color) [ $# -ge 2 ] || die "--color needs auto, always or never" 2; shift ;;
        --color=*) ;;
        wipe|verify|reset|detach|status) command="$1" ;;
        *) die "unknown option or command: $1 (see --help)" 2 ;;
    esac
    shift
done
case "$color_mode" in auto|always|never) ;; *) die "--color must be auto, always or never" 2 ;; esac
[ -n "$command" ] || die "missing command: wipe, verify, reset, detach or status (see --help)" 2
if [ "$command" != "wipe" ] && [ "$command" != "verify" ] && [ $# -gt 0 ]; then
    die "$command takes no more arguments (see --help)" 2
fi

folder="$(dirname "$image")"

loop_of() {                              # the loop device (e.g. loop11) holding the image
    losetup -j "$image" -n -O NAME 2>/dev/null | head -1 | sed 's|^/dev/||'
}

need_root() {
    [ "$(id -u)" -eq 0 ] || die "$command needs root; run: sudo tests/$SCRIPT_NAME $command" 1
}

give_to_user() {                         # files made as root belong to the person who ran sudo
    if [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != "0" ]; then
        chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$@"
    fi
    return 0
}

# ---- commands ---------------------------------------------------------------------------------
case "$command" in
    status)
        if [ ! -f "$image" ]; then
            warn "no test image at $image; make one with: sudo tests/$SCRIPT_NAME reset"
            exit 0
        fi
        printf '%sImage:%s %s (%s, %s in use)\n' "$BLD" "$RST" "$image" \
            "$(du -h --apparent-size "$image" | cut -f1)" "$(du -h "$image" | cut -f1)"
        loop="$(loop_of)"
        if [ -n "$loop" ]; then
            printf '%sLoop:%s  /dev/%s\n' "$BLD" "$RST" "$loop"
        else
            printf '%sLoop:%s  not attached (wipe and verify attach it)\n' "$BLD" "$RST"
        fi
        ;;

    detach)
        need_root
        loop="$(loop_of)"
        if [ -z "$loop" ]; then
            ok "$image is not attached"
        else
            losetup -d "/dev/$loop" || die "could not detach /dev/$loop" 1
            ok "detached /dev/$loop"
        fi
        ;;

    reset)
        need_root
        loop="$(loop_of)"
        if [ -n "$loop" ]; then
            losetup -d "/dev/$loop" || die "could not detach /dev/$loop" 1
        fi
        mkdir -p "$folder" || die "cannot make $folder" 1
        give_to_user "$folder"
        seed="$(mktemp -d)" || die "cannot make a temporary folder" 1
        trap 'rm -rf -- "$seed"' EXIT
        printf 'Sample evidence file for sterilize testing.\n' > "$seed/sample.txt"
        head -c 50M /dev/urandom > "$seed/random.bin"
        rm -f -- "$image"
        truncate -s "$size" "$image" || die "cannot make $image of size $size" 1
        mkfs.ext4 -F -q -L "$LABEL" -d "$seed" "$image" || die "mkfs.ext4 failed" 1
        give_to_user "$image"
        ok "made $image: ext4 ($LABEL), $size, with sample.txt and random.bin"
        ;;

    wipe|verify)
        need_root
        [ -x "$PYTHON" ] || die "no environment at $REPO/.venv; run: uv sync --project $REPO" 1
        [ -f "$image" ] || die "no test image at $image; make one with: sudo tests/$SCRIPT_NAME reset" 1
        loop="$(loop_of)"
        if [ -z "$loop" ]; then
            loop="$(losetup -f --show "$image" | sed 's|^/dev/||')" ||
                die "could not attach $image" 1
            [ -n "$loop" ] || die "could not attach $image" 1
            printf '%sAttached %s as /dev/%s%s\n' "$DIM" "$image" "$loop" "$RST"
        fi
        printf '%sTest disk /dev/%s through the harness; type %s to confirm a wipe.%s\n' \
            "$DIM" "$loop" "$serial" "$RST"
        color_args=()
        [ "$color_mode" != "auto" ] && color_args=(--color "$color_mode")
        PYTHONPATH="$REPO" STERILIZE_TEST_CONFIG="$folder/config.toml" \
            "$PYTHON" "$HARNESS" "$loop" "$serial" "$patches" -- \
            "$command" "/dev/$loop" -o "$folder/records" "${color_args[@]}" "$@"
        exit $?
        ;;
esac
