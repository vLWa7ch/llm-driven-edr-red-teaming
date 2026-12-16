#!/usr/bin/env bash
# Install liburing development files without apt, verifying Kali's signed index.
set -euo pipefail

ARCH="$(dpkg --print-architecture)"
BASE_URL="https://http.kali.org/kali"
SUITE="kali-rolling"
KEYRING="/usr/share/keyrings/kali-archive-keyring.gpg"
INDEX_REL="main/binary-${ARCH}/Packages.gz"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BPF_HEADERS="${BPF_HEADERS:-$SCRIPT_DIR/../../x-edr/agent/internal/collect/bpf/headers}"
CHECK_ONLY=0
LOCAL_INSTALL=0
case "${1:-}" in
    "") ;;
    --check-only) CHECK_ONLY=1 ;;
    --local-install) LOCAL_INSTALL=1 ;;
    *) echo "Usage: $0 [--check-only|--local-install]" >&2; exit 2 ;;
esac
LIBURING_VERSION="${LIBURING_VERSION:-}"
TMP_DIR="$(mktemp -d /tmp/edr-probe-deps.XXXXXX)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0 [--check-only|--local-install]" >&2; exit 1; }
for tool in curl dpkg dpkg-deb gpgv sha256sum python3 gcc; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Required tool missing: $tool" >&2; exit 1; }
done
[[ -r "$KEYRING" ]] || { echo "Kali archive keyring missing: $KEYRING" >&2; exit 1; }

liburing_ready() {
    local multiarch
    multiarch="$(gcc -print-multiarch 2>/dev/null || true)"
    { [[ -r /usr/include/liburing.h ]] || [[ -r /usr/local/include/liburing.h ]]; } || return 1
    for dir in "/usr/lib/$multiarch" "/usr/local/lib/$multiarch" /usr/local/lib /usr/lib; do
        [[ -e "$dir/liburing.so" ]] && return 0
    done
    return 1
}

install_local_files() {
    local stage_dir="$TMP_DIR/unpacked"
    local multiarch lib
    mkdir -p "$stage_dir" /usr/local/include /usr/local/lib
    for deb in "${PACKAGE_PATHS[@]}"; do
        dpkg-deb --extract "$deb" "$stage_dir"
    done
    if [[ -d "$stage_dir/usr/include" ]]; then
        cp -a "$stage_dir/usr/include/." /usr/local/include/
    fi
    multiarch="$(gcc -print-multiarch)"
    for lib in "$stage_dir/usr/lib/$multiarch"/liburing.so*; do
        [[ -e "$lib" || -L "$lib" ]] || continue
        cp -a -f -- "$lib" /usr/local/lib/
    done
    ldconfig
}

if ! liburing_ready; then
    echo "[deps] Fetching Kali signed package index"
    curl --fail --location --silent --show-error \
        "$BASE_URL/dists/$SUITE/InRelease" -o "$TMP_DIR/InRelease"
    gpgv --keyring "$KEYRING" "$TMP_DIR/InRelease"
    curl --fail --location --silent --show-error \
        "$BASE_URL/dists/$SUITE/$INDEX_REL" -o "$TMP_DIR/Packages.gz"

    PACKAGE_INFO="$(python3 - "$TMP_DIR/InRelease" "$TMP_DIR/Packages.gz" "$INDEX_REL" "$ARCH" "$LIBURING_VERSION" <<'PY'
import hashlib
import gzip
import sys
from pathlib import Path

release_path, index_path, index_rel, arch, wanted_version = sys.argv[1:]
release = Path(release_path).read_text(errors="replace")
index = Path(index_path).read_bytes()
try:
    sha_section = release.split("SHA256:", 1)[1].split("-----BEGIN PGP SIGNATURE-----", 1)[0]
except IndexError:
    raise SystemExit("Signed InRelease has no SHA256 section")
expected = None
for line in sha_section.splitlines():
    fields = line.split()
    if len(fields) == 3 and fields[2] == index_rel:
        expected = fields[0].lower()
        break
if not expected or hashlib.sha256(index).hexdigest() != expected:
    raise SystemExit("Packages.gz hash does not match signed InRelease metadata")

records = {}
for paragraph in gzip.decompress(index).decode(errors="replace").split("\n\n"):
    fields = {}
    for line in paragraph.splitlines():
        if line and not line[0].isspace() and ": " in line:
            key, value = line.split(": ", 1)
            fields[key] = value
    package = fields.get("Package")
    if package not in {"liburing2", "liburing-dev"}:
        continue
    if fields.get("Architecture") != arch:
        continue
    if wanted_version and fields.get("Version") != wanted_version:
        continue
    records[package] = fields

if set(records) != {"liburing2", "liburing-dev"}:
    raise SystemExit(
        "Could not find matching liburing2/liburing-dev records for "
        f"architecture={arch}, version={wanted_version or 'current kali-rolling'}"
    )
if records["liburing2"].get("Version") != records["liburing-dev"].get("Version"):
    raise SystemExit("Runtime and development package versions do not match")
for package in ("liburing2", "liburing-dev"):
    record = records[package]
    print("\t".join((package, record["Version"], record["Filename"], record["SHA256"])))
PY
)"

    PACKAGE_PATHS=()
    while IFS=$'\t' read -r package version filename digest; do
        [[ -n "$package" && -n "$filename" && -n "$digest" ]] || continue
        deb="$TMP_DIR/${filename##*/}"
        echo "[deps] Downloading $package $version"
        curl --fail --location --silent --show-error "$BASE_URL/$filename" -o "$deb"
        printf '%s  %s\n' "$digest" "$deb" | sha256sum --check --status \
            || { echo "SHA-256 mismatch for $package" >&2; exit 1; }
        PACKAGE_PATHS+=("$deb")
    done <<< "$PACKAGE_INFO"
    [[ ${#PACKAGE_PATHS[@]} -eq 2 ]] || { echo "Expected two verified packages" >&2; exit 1; }

    if [[ $CHECK_ONLY -eq 1 ]]; then
        echo "[deps] Signed metadata and both package hashes verified; nothing installed"
        if [[ -r "$BPF_HEADERS/bpf/bpf_helpers.h" ]]; then
            echo "[deps] Vendored BPF headers are present"
        else
            echo "[deps] Vendored BPF headers not found at: $BPF_HEADERS" >&2
            exit 1
        fi
        exit 0
    elif [[ $LOCAL_INSTALL -eq 1 ]]; then
        echo "[deps] Installing verified package files under /usr/local without changing dpkg state"
        install_local_files
    else
        if dpkg -i "${PACKAGE_PATHS[@]}"; then
            ldconfig
        else
            echo "[warn] dpkg could not update its package database; using verified /usr/local files instead"
            install_local_files
        fi
    fi
fi

if ! liburing_ready; then
    echo "liburing headers or the unversioned linker library (liburing.so) are still missing" >&2
    exit 1
fi
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists liburing; then
    echo "[deps] liburing $(pkg-config --modversion liburing) is available"
else
    echo "[deps] liburing development headers and library are available (pkg-config optional)"
fi

if [[ -r "$BPF_HEADERS/bpf/bpf_helpers.h" ]]; then
    echo "[deps] BPF headers are already vendored at: $BPF_HEADERS"
    echo "[deps] Use -I'$BPF_HEADERS' when compiling the ADV-01 C source"
else
    echo "Vendored bpf_helpers.h not found at: $BPF_HEADERS" >&2
    echo "Place the existing x-edr checkout beside opt/ or install matching libbpf headers" >&2
    exit 1
fi
