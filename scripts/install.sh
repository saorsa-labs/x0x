#!/usr/bin/env sh
# x0x installer — installs the x0x agent network.
#
# Usage:
#   curl -sfL https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh | sh                    # install + start
#   curl -sfL https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh | sh -s -- --autostart   # install + start + autostart on boot
#   curl -sfL https://github.com/saorsa-labs/x0x/releases/download/vX.Y.Z/install.sh | sh                   # pinned release tag
#   bash install.sh --name alice                      # named instance
#   sh install.sh --verify-only                       # download + verify, install nothing
#   sh install.sh --no-start                          # install; do not start the daemon
#
# What it does:
#   1. Detects platform (Linux/macOS, x64/arm64; Linux x64 hosts older than
#      glibc 2.39 (Debian 12, Ubuntu 22.04, RHEL 9) and musl hosts (Alpine) get
#      the static musl build; Linux aarch64 requires glibc 2.18+)
#   2. Downloads latest release from GitHub
#   3. Verifies its SHA-256, the sidecar checksum, the signed ML-DSA-65
#      release manifest, whose version and channel must match the resolved
#      release tag (through an installed x0x when available, else the
#      release's own binary — the updater's verify path — before the
#      archive is unpacked), on macOS the Apple Developer ID code signature
#      of the unpacked binaries against the pinned Saorsa Labs team ID
#      (2CXD4KLQZG, before executing or installing them), and, when gpg is
#      present, its GPG signature against the pinned Saorsa Labs release
#      key (fails closed on any mismatch)
#   4. Stops any running x0xd instance
#   5. Installs x0xd (daemon) + x0x (CLI) to ~/.local/bin
#   6. Starts the daemon (skipped with --no-start)
#   7. Optionally configures autostart on boot (--autostart)
#
# Requirements: curl or wget, tar, gzip (GNU tar execs it for .tar.gz), sh,
# sha256sum or shasum, and codesign on macOS. On Linux, gpg is strongly
# recommended; without it the checksum and the signed ML-DSA manifest are
# verified but not an independent signature (with a warning). On macOS,
# Apple Developer ID codesign provides an independent anchor without gpg.
# No root/sudo required (except --autostart on Linux uses systemd).

set -e

REPO="saorsa-labs/x0x"
# Stamped to vX.Y.Z by .github/workflows/release.yml; unstamped checkouts resolve latest.
PINNED_TAG="@X0X_INSTALL_TAG@"
BIN="$HOME/.local/bin"
NAME=""
NAME_SET=false
AUTOSTART=false
VERIFY_ONLY=false
VERSION_ARG_SET=false
VERSION_ARG=""
NO_START=false
# Saorsa Labs release signing key (primary fingerprint of SAORSA_PUBLIC_KEY.asc).
# Rotate only with a reviewed installer change.
TRUSTED_FPR="CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29"
# Apple Developer ID Team ID for macOS codesign verification (Saorsa Labs Ltd).
# Rotate only with a reviewed installer change.
TRUSTED_APPLE_TEAM_ID="2CXD4KLQZG"

# ── Parse args ────────────────────────────────────────────────────────────────

usage() {
    cat <<'USAGE'
Usage: install.sh [OPTIONS]

Downloads the x0x release (its pinned tag when fetched from a release, or the
latest release), verifies it, installs x0xd and x0x to ~/.local/bin, and
starts the daemon.

Options:
  --name NAME     Install and start a named instance (1-64 letters, digits
                  or hyphens, starting with a letter or digit)
  --no-start      Install, but do not start the daemon
  --verify-only   Download and verify the release; install nothing
  --version TAG   Install this stable release (vX.Y.Z or X.Y.Z) instead of
                  the latest one; no latest-release lookup is made
  --autostart     Also start the daemon on boot
  -h, --help      Show this help and exit

Any other option is an error: nothing is downloaded or installed.
USAGE
}

# An unknown option stops the installer before it downloads, installs or
# starts anything.
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --version)
            shift
            VERSION_ARG="${1-}"
            VERSION_ARG_SET=true
            if [ $# -gt 0 ]; then
                shift
            fi
            ;;
        --version=*)
            VERSION_ARG="${1#--version=}"
            VERSION_ARG_SET=true
            shift
            ;;
        --autostart)
            AUTOSTART=true
            shift
            ;;
        --verify-only)
            VERIFY_ONLY=true
            shift
            ;;
        --no-start)
            NO_START=true
            shift
            ;;
        --name)
            shift
            NAME="${1-}"
            NAME_SET=true
            if [ $# -gt 0 ]; then
                shift
            fi
            ;;
        --name=*)
            NAME="${1#*=}"
            NAME_SET=true
            shift
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            echo >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$VERSION_ARG_SET" = true ]; then
    case "$VERSION_ARG" in
        v*) VERSION_TAG="$VERSION_ARG" ;;
        *) VERSION_TAG="v$VERSION_ARG" ;;
    esac
    if ! printf '%s' "$VERSION_TAG" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
        echo "Error: invalid --version '$VERSION_ARG': expected a stable release tag vX.Y.Z or X.Y.Z" >&2
        exit 2
    fi
fi

if [ "$NAME_SET" = true ]; then
    if [ -z "$NAME" ] || [ ${#NAME} -gt 64 ]; then
        echo "Error: instance name must be 1-64 characters" >&2
        exit 1
    fi
    case "$NAME" in
        [abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789]*)
            ;;
        *)
            echo "Error: instance name must start with alphanumeric and contain only alphanumeric or hyphens" >&2
            exit 1
            ;;
    esac
    case "$NAME" in
        *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-]*)
            echo "Error: instance name must start with alphanumeric and contain only alphanumeric or hyphens" >&2
            exit 1
            ;;
    esac
fi

# ── Detect platform ──────────────────────────────────────────────────────────

# Keep in step with .github/workflows/release.yml's linux-x64-gnu leg, which is
# pinned to ubuntu-24.04 (glibc 2.39) so a runner migration cannot raise it.
GNU_X64_GLIBC_FLOOR="2.39"

# Detect Linux libc before downloading.
# Sets LIBC_KIND to "glibc", "musl", or "unknown", and GLIBC_VER to "MAJOR.MINOR" when glibc.
detect_linux_libc() {
    LIBC_KIND="unknown"
    GLIBC_VER=""
    if command -v getconf >/dev/null 2>&1; then
        GC_OUT=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
        case "$GC_OUT" in
            glibc\ [0-9]*.[0-9]*)
                LIBC_KIND="glibc"
                GLIBC_VER=$(printf '%s\n' "$GC_OUT" | awk '{print $2}')
                return 0
                ;;
        esac
    fi
    if command -v ldd >/dev/null 2>&1; then
        # musl `ldd --version` writes to stderr and exits 1; keep `|| true` for `set -e`.
        LDD_OUT=$(ldd --version 2>&1 || true)
        case "$LDD_OUT" in
            *musl*)
                LIBC_KIND="musl"
                return 0
                ;;
            *GLIBC*|*"GNU libc"*|*glibc*)
                GLIBC_VER=$(printf '%s\n' "$LDD_OUT" | awk 'NR==1 {print $NF}')
                case "$GLIBC_VER" in
                    [0-9]*.[0-9]*)
                        LIBC_KIND="glibc"
                        return 0
                        ;;
                    *)
                        GLIBC_VER=""
                        ;;
                esac
                ;;
        esac
    fi
    for p in /lib/ld-musl-*.so.1 /usr/lib/ld-musl-*.so.1; do
        if [ -e "$p" ]; then
            LIBC_KIND="musl"
            return 0
        fi
    done
    return 0
}

# Return 0 iff version $1 >= $2 (compares MAJOR.MINOR).
version_ge() {
    case "$1:$2" in
        [0-9]*.[0-9]*:[0-9]*.[0-9]*) ;;
        *) return 1 ;;
    esac
    CUR_MAJ="${1%%.*}"
    CUR_REST="${1#*.}"
    CUR_MIN="${CUR_REST%%.*}"
    MIN_MAJ="${2%%.*}"
    MIN_REST="${2#*.}"
    MIN_MIN="${MIN_REST%%.*}"
    [ -n "$CUR_MAJ" ] && [ -n "$CUR_MIN" ] && [ -n "$MIN_MAJ" ] && [ -n "$MIN_MIN" ] || return 1
    case "$CUR_MAJ$CUR_MIN$MIN_MAJ$MIN_MIN" in
        *[!0-9]*) return 1 ;;
    esac
    [ "$CUR_MAJ" -gt "$MIN_MAJ" ] || { [ "$CUR_MAJ" -eq "$MIN_MAJ" ] && [ "$CUR_MIN" -ge "$MIN_MIN" ]; }
}

OS=$(uname -s)
ARCH=$(uname -m)
TARGET_TRIPLE=""
case "$OS" in
    Linux)
        detect_linux_libc
        case "$ARCH" in
            x86_64)
                if [ "$LIBC_KIND" = "glibc" ] && version_ge "$GLIBC_VER" "$GNU_X64_GLIBC_FLOOR"; then
                    PLATFORM="linux-x64-gnu"; TARGET_TRIPLE="x86_64-unknown-linux-gnu"
                else
                    PLATFORM="linux-x64-musl"; TARGET_TRIPLE="x86_64-unknown-linux-musl"
                    if [ "$LIBC_KIND" = "glibc" ]; then
                        echo "Note: detected glibc $GLIBC_VER (< $GNU_X64_GLIBC_FLOOR); using static linux-x64-musl build." >&2
                    elif [ "$LIBC_KIND" = "musl" ]; then
                        echo "Note: detected musl libc; using static linux-x64-musl build." >&2
                    else
                        echo "Note: could not confirm glibc >= $GNU_X64_GLIBC_FLOOR; using static linux-x64-musl build." >&2
                    fi
                fi
                ;;
            aarch64)
                if [ "$LIBC_KIND" != "glibc" ] || ! version_ge "$GLIBC_VER" "2.18"; then
                    if [ "$LIBC_KIND" = "glibc" ]; then
                        FOUND_LIBC="glibc $GLIBC_VER"
                    elif [ "$LIBC_KIND" = "musl" ]; then
                        FOUND_LIBC="musl"
                    else
                        FOUND_LIBC="unknown C library"
                    fi
                    echo "Error: x0x on aarch64 Linux requires glibc 2.18 or newer (found: $FOUND_LIBC). There is no aarch64 musl build. Nothing was installed." >&2
                    exit 1
                fi
                PLATFORM="linux-arm64-gnu"; TARGET_TRIPLE="aarch64-unknown-linux-gnu"
                ;;
            *) echo "Unsupported: $OS $ARCH"; exit 1 ;;
        esac ;;
    Darwin)
        case "$ARCH" in
            arm64)  PLATFORM="macos-arm64"; TARGET_TRIPLE="aarch64-apple-darwin" ;;
            x86_64) PLATFORM="macos-x64"; TARGET_TRIPLE="x86_64-apple-darwin" ;;
            *) echo "Unsupported: $OS $ARCH"; exit 1 ;;
        esac ;;
    *) echo "Unsupported: $OS"; exit 1 ;;
esac

# ── Data directory ───────────────────────────────────────────────────────────

case "$OS" in
    Darwin) DATABASE="$HOME/Library/Application Support" ;;
    *)      DATABASE="${XDG_DATA_HOME:-$HOME/.local/share}" ;;
esac
SHARED_DIR="$DATABASE/x0x"
if [ -n "$NAME" ]; then
    INSTANCE_DIR="$DATABASE/x0x-$NAME"
else
    INSTANCE_DIR="$SHARED_DIR"
fi

# ── Download and verify ─────────────────────────────────────────────────────

echo "x0x installer"
echo "  Platform: $PLATFORM"
echo "  Install:  $BIN"

ARCHIVE="x0x-${PLATFORM}.tar.gz"
TMP=$(mktemp -d)
NEW_XOXD=""
NEW_XOX=""
# $TMP also holds the throwaway GnuPG home, so this removes it too.
trap 'rm -rf "$TMP"; rm -f "$NEW_XOXD" "$NEW_XOX"' EXIT

if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
else
    echo "Error: need curl or wget"; exit 1
fi

fetch() {
    # GitHub API calls are authenticated when GITHUB_TOKEN is set: CI
    # runners share egress IPs and the anonymous rate limit refuses them.
    # The token is only ever sent to api.github.com, never to the asset
    # hosts a release download redirects to.
    AUTH=""
    case "$1" in
        https://api.github.com/*)
            if [ -n "${GITHUB_TOKEN:-${GH_TOKEN:-}}" ]; then
                AUTH="Authorization: Bearer ${GITHUB_TOKEN:-${GH_TOKEN:-}}"
            fi
            ;;
    esac
    # Bounded retry with backoff: GitHub's release downloads return
    # transient 504s under load, and one such answer should not fail an
    # install. Four attempts, 2/4/6 s apart; verification happens after
    # the download, so a retried fetch changes nothing security-wise.
    FETCH_ATTEMPT=1
    while :; do
        if [ "$DOWNLOADER" = "curl" ]; then
            if [ -n "${TEST_BASE_URL:-}" ]; then
                # Refuse redirects under the loopback override so a local
                # listener cannot bounce fetches to a remote origin.
                # Only --max-redirs 0: curl 8.18 rejects "--proto-redir -all".
                curl -sfL --max-redirs 0 "$1" -o "$2" && return 0
            elif [ -n "$AUTH" ]; then
                curl -sfL -H "$AUTH" "$1" -o "$2" && return 0
            else
                curl -sfL "$1" -o "$2" && return 0
            fi
        else
            if [ -n "${TEST_BASE_URL:-}" ]; then
                wget -qO "$2" --max-redirect=0 "$1" && return 0
            elif [ -n "$AUTH" ]; then
                wget -qO "$2" --header="$AUTH" "$1" && return 0
            else
                wget -qO "$2" "$1" && return 0
            fi
        fi
        if [ "$FETCH_ATTEMPT" -ge 4 ]; then
            echo "Error: download failed: $1" >&2
            exit 1
        fi
        echo "  download failed (attempt $FETCH_ATTEMPT of 4), retrying: $1" >&2
        sleep $((FETCH_ATTEMPT * 2))
        FETCH_ATTEMPT=$((FETCH_ATTEMPT + 1))
    done
}

# ── Latest-release lookup without the GitHub API ────────────────────────────
#
# api.github.com allows only 60 unauthenticated requests an hour per IP, and
# that limit broke real installs. github.com itself has no such limit:
# GET https://github.com/<repo>/releases/latest answers 302 with
# "Location: https://github.com/<repo>/releases/tag/<tag>". The API is kept
# only as a last resort when the redirect gives no usable tag.

# Print the release tag named by a releases/tag Location header on stdin.
# Accepts absolute or relative Locations, a trailing slash, a query or
# fragment, and any header-name case. Prints nothing when there is none.
release_tag_from_location() {
    tr -d '\r' | awk '
        {
            line = $0
            sub(/^[ \t]+/, "", line)
            if (tolower(substr(line, 1, 9)) == "location:") {
                loc = substr(line, 10)
                gsub(/^[ \t]+|[ \t]+$/, "", loc)
                sub(/[?#].*$/, "", loc)
                sub(/\/$/, "", loc)
                n = split(loc, part, "/")
                if (n >= 3 && part[n - 2] == "releases" && part[n - 1] == "tag" && part[n] != "") {
                    print part[n]
                    exit
                }
            }
        }
    '
}

# Fetch the releases/latest redirect headers into $1. curl does not follow the
# redirect. wget writes both response headers and its own progress and error
# messages to stderr, so its output counts only if wget succeeded and recorded
# an HTTP status or a Location header.
fetch_latest_redirect_headers() {
    LATEST_URL="https://github.com/$REPO/releases/latest"
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -sf --max-time 30 -D "$1" -o /dev/null "$LATEST_URL" >/dev/null 2>&1 || true
    else
        LC_ALL=C wget -S -T 30 -O /dev/null "$LATEST_URL" >/dev/null 2>"$1" || return 1
        tr -d '\r' < "$1" | awk '
            {
                line = $0
                sub(/^[ \t]+/, "", line)
                if (line ~ /^HTTP\/[0-9]/ || tolower(substr(line, 1, 9)) == "location:") {
                    found = 1
                }
            }
            END { exit !found }
        ' || return 1
    fi
    return 0
}

# Print the tag_name of a GitHub API releases/latest reply in $1.
api_tag_from_json() {
    tr -d '\n\r' < "$1" | awk '{
        if (match($0, /"tag_name": *"[^"]*"/)) {
            tag = substr($0, RSTART, RLENGTH)
            sub(/"tag_name": *"/, "", tag)
            sub(/"$/, "", tag)
            print tag
            exit
        }
    }'
}

latest_release_failed() {
    echo "Error: could not find the latest x0x release ($1). This is usually GitHub rate-limiting or a network problem. Nothing was installed. Try again in a few minutes, or pass an explicit version, for example: sh install.sh --version v0.73.0" >&2
    exit 1
}

verify_failed() {
    echo "" >&2
    echo "Error: VERIFICATION FAILED for $ARCHIVE: $1" >&2
    echo "The download may have been tampered with. Nothing was installed." >&2
    exit 1
}

unpack_failed() {
    echo "" >&2
    echo "Error: $1" >&2
    echo "The archive matched its published checksum; unpacking failed locally (see the error above). Nothing was installed." >&2
    exit 1
}

# On macOS, require a valid Apple Developer ID Application signature anchored
# to Apple's root CA and issued to the pinned Saorsa Labs team before any
# downloaded binary runs or installs. This gives fresh macOS installs an
# independent trust anchor that does not need gpg.
verify_macos_codesign() {
    [ "$OS" = "Darwin" ] || return 0
    if ! command -v codesign >/dev/null 2>&1; then
        verify_failed "codesign is required on macOS to verify Developer ID signatures (team $TRUSTED_APPLE_TEAM_ID)"
    fi
    CODESIGN_REQ="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"$TRUSTED_APPLE_TEAM_ID\""
    if ! CODESIGN_ERR=$(codesign --verify --deep --strict -R="$CODESIGN_REQ" "$1" 2>&1); then
        CODESIGN_INFO=$(codesign -dvv "$1" 2>&1 | awk -F= '/^(Authority|TeamIdentifier|Signature)=/ {printf "%s=%s; ", $1, $2}' || true)
        CODESIGN_ERR=$(printf '%s' "$CODESIGN_ERR" | tr '\n\r' '  ')
        verify_failed "${1##*/} failed macOS Developer ID verification for team $TRUSTED_APPLE_TEAM_ID (${CODESIGN_INFO}${CODESIGN_ERR})"
    fi
}

TEST_BASE_URL="${X0X_INSTALL_TEST_BASE_URL:-}"
TEST_ALLOW_PRERELEASE=false
if [ -n "$TEST_BASE_URL" ]; then
    NL='
'
    case "$TEST_BASE_URL" in
        *"$NL"*)
            echo "Error: X0X_INSTALL_TEST_BASE_URL must be a single-line loopback URL" >&2
            exit 1
            ;;
    esac
    # Restrict the test override to loopback HTTP(S) so a fresh Linux host
    # without gpg cannot be pointed at a remote self-attesting origin.
    if ! printf '%s\n' "$TEST_BASE_URL" \
        | grep -Eq '^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'; then
        echo "Error: X0X_INSTALL_TEST_BASE_URL must use http:// or https:// on a loopback host (127.0.0.1, localhost, or [::1]); got '$TEST_BASE_URL'" >&2
        exit 1
    fi
    case "$TEST_BASE_URL" in
        */../*|*/..)
            echo "Error: X0X_INSTALL_TEST_BASE_URL must not contain '..' path segments" >&2
            exit 1
            ;;
    esac
    while :; do
        case "$TEST_BASE_URL" in
            */) TEST_BASE_URL="${TEST_BASE_URL%/}" ;;
            *) break ;;
        esac
    done
    case "${X0X_INSTALL_TEST_ALLOW_PRERELEASE:-}" in
        ""|0)
            TEST_ALLOW_PRERELEASE=false
            ;;
        1)
            TEST_ALLOW_PRERELEASE=true
            ;;
        *)
            echo "Error: X0X_INSTALL_TEST_ALLOW_PRERELEASE must be 1, 0, or unset" >&2
            exit 1
            ;;
    esac
    echo "" >&2
    echo "################################################################" >&2
    echo "# WARNING: TEST-ONLY OVERRIDE ACTIVE (X0X_INSTALL_TEST_BASE_URL)#" >&2
    echo "# Fetching release assets from local URL:                      #" >&2
    echo "#   $TEST_BASE_URL" >&2
    echo "# Do NOT use this override for production installs.            #" >&2
    if [ "$TEST_ALLOW_PRERELEASE" = true ]; then
        echo "# WARNING: X0X_INSTALL_TEST_ALLOW_PRERELEASE=1 is also active. #" >&2
        echo "# Prerelease tags and non-stable channels are allowed for this #" >&2
        echo "# local test run. SHA-256 and signature checks remain enforced.#" >&2
    else
        echo "# SHA-256, manifest, and signature checks remain enforced.     #" >&2
    fi
    echo "################################################################" >&2
    echo "" >&2
elif [ -n "${X0X_INSTALL_TEST_ALLOW_PRERELEASE:-}" ]; then
    echo "Warning: ignoring X0X_INSTALL_TEST_ALLOW_PRERELEASE because X0X_INSTALL_TEST_BASE_URL is not set." >&2
fi

# Resolve the release tag first (stamped into release-attached copies, or
# resolved through the same github.com redirect the updater uses for unstamped checkouts), and
# download every file from that tag. This keeps the tag and the assets from
# disagreeing when a release is published mid-install, and the manifest's
# version and channel must match the tag below, so a manifest from one release
# cannot be served for another. The tag for unstamped runs comes from an
# unauthenticated github.com redirect (or the API fallback), so this is not downgrade protection: the updater's
# newer-version and manifest-age checks (src/upgrade/monitor.rs) are what
# refuse an older release, and this installer does not replicate them.
STABLE_TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
PRERELEASE_TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
TAG=""
if [ "$VERSION_ARG_SET" = true ]; then
    PINNED_TAG="$VERSION_TAG"
fi
case "$PINNED_TAG" in
    @*@|"")
        echo "Resolving the latest release..."
        if [ -n "$TEST_BASE_URL" ]; then
            fetch "$TEST_BASE_URL/latest.json" "$TMP/latest.json"
            TAG=$(api_tag_from_json "$TMP/latest.json")
        else
            TAG=""
            REDIRECT_NOTE="the releases/latest redirect could not be read"
            : > "$TMP/latest.headers"
            if fetch_latest_redirect_headers "$TMP/latest.headers" && [ -s "$TMP/latest.headers" ]; then
                TAG=$(release_tag_from_location < "$TMP/latest.headers")
                if [ -n "$TAG" ] && ! printf '%s' "$TAG" | grep -Eq "$STABLE_TAG_RE"; then
                    REDIRECT_NOTE="the releases/latest redirect named '$TAG', not a stable vX.Y.Z tag"
                    TAG=""
                elif [ -z "$TAG" ]; then
                    REDIRECT_NOTE="the releases/latest redirect had no release tag in its Location header"
                fi
            fi
            if [ -z "$TAG" ]; then
                # Last resort only: the GitHub API, authenticated when
                # GITHUB_TOKEN or GH_TOKEN is set. A failure here is reported
                # by latest_release_failed below, not by fetch.
                echo "  $REDIRECT_NOTE; trying the GitHub API..." >&2
                API_TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
                if [ "$DOWNLOADER" = "curl" ]; then
                    if [ -n "$API_TOKEN" ]; then
                        curl -sfL -H "Authorization: Bearer $API_TOKEN" "https://api.github.com/repos/$REPO/releases/latest" -o "$TMP/latest.json" >/dev/null 2>&1 || true
                    else
                        curl -sfL "https://api.github.com/repos/$REPO/releases/latest" -o "$TMP/latest.json" >/dev/null 2>&1 || true
                    fi
                else
                    if [ -n "$API_TOKEN" ]; then
                        wget -qO "$TMP/latest.json" --header="Authorization: Bearer $API_TOKEN" "https://api.github.com/repos/$REPO/releases/latest" >/dev/null 2>&1 || true
                    else
                        wget -qO "$TMP/latest.json" "https://api.github.com/repos/$REPO/releases/latest" >/dev/null 2>&1 || true
                    fi
                fi
                if [ -s "$TMP/latest.json" ]; then
                    TAG=$(api_tag_from_json "$TMP/latest.json")
                fi
                if [ -z "$TAG" ]; then
                    latest_release_failed "$REDIRECT_NOTE, and the GitHub API gave no release tag"
                fi
                echo "  Using $TAG from the GitHub API"
            fi
        fi
        ;;
    *)
        if [ "$TEST_ALLOW_PRERELEASE" = true ]; then
            if printf '%s' "$PINNED_TAG" | grep -Eq "$PRERELEASE_TAG_RE"; then
                TAG="$PINNED_TAG"
                echo "Using release-pinned tag $TAG..."
            else
                verify_failed "invalid pinned release tag '$PINNED_TAG'"
            fi
        elif printf '%s' "$PINNED_TAG" | grep -Eq "$STABLE_TAG_RE"; then
            TAG="$PINNED_TAG"
            echo "Using release-pinned tag $TAG..."
        else
            verify_failed "invalid pinned release tag '$PINNED_TAG'"
        fi
        ;;
esac
case "$TAG" in
    v?*) ;;
    *) verify_failed "could not resolve the latest release tag" ;;
esac
if [ "$TEST_ALLOW_PRERELEASE" = true ]; then
    if ! printf '%s' "$TAG" | grep -Eq "$PRERELEASE_TAG_RE"; then
        verify_failed "invalid release tag '$TAG'"
    fi
fi
if [ -n "$TEST_BASE_URL" ]; then
    URL="$TEST_BASE_URL"
else
    URL="https://github.com/$REPO/releases/download/$TAG"
fi

echo "Downloading $TAG..."
fetch "$URL/$ARCHIVE" "$TMP/$ARCHIVE"
fetch "$URL/$ARCHIVE.sha256" "$TMP/$ARCHIVE.sha256"
fetch "$URL/release-manifest.json" "$TMP/release-manifest.json"
fetch "$URL/release-manifest.json.sig" "$TMP/release-manifest.json.sig"

# SHA-256: always required.
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA=$(sha256sum "$TMP/$ARCHIVE" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA=$(shasum -a 256 "$TMP/$ARCHIVE" | awk '{print $1}')
else
    echo "Error: need sha256sum or shasum to verify the download" >&2
    exit 1
fi
EXPECTED_SHA=$(awk 'NR == 1 {print tolower($1)}' "$TMP/$ARCHIVE.sha256")
case "$EXPECTED_SHA" in
    *[!0-9a-f]*|"") verify_failed "malformed $ARCHIVE.sha256" ;;
esac
[ ${#EXPECTED_SHA} -eq 64 ] || verify_failed "malformed $ARCHIVE.sha256"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    verify_failed "SHA-256 mismatch (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
fi
echo "  SHA-256 verified ($ACTUAL_SHA)"

# GPG: required when gpg is present. Everything happens in a throwaway GnuPG
# home under $TMP, so the user's own keyring is never read or written.
if command -v gpg >/dev/null 2>&1; then
    fetch "$URL/$ARCHIVE.asc" "$TMP/$ARCHIVE.asc"
    fetch "$URL/SAORSA_PUBLIC_KEY.asc" "$TMP/SAORSA_PUBLIC_KEY.asc"
    GNUPG_TMP="$TMP/gnupg"
    mkdir -m 700 "$GNUPG_TMP"

    # The downloaded key must be the pinned one before we trust anything it signs.
    KEY_FPRS=$(gpg --homedir "$GNUPG_TMP" --batch --with-colons --show-keys \
        --fingerprint "$TMP/SAORSA_PUBLIC_KEY.asc" 2>/dev/null \
        | awk -F: '$1 == "fpr" {print toupper($10)}')
    if ! printf '%s\n' "$KEY_FPRS" | grep -qx "$TRUSTED_FPR"; then
        verify_failed "SAORSA_PUBLIC_KEY.asc is not the pinned release key ($TRUSTED_FPR)"
    fi
    gpg --homedir "$GNUPG_TMP" --batch --quiet --import "$TMP/SAORSA_PUBLIC_KEY.asc" \
        >/dev/null 2>&1 || verify_failed "gpg could not import the release key"

    # Accept only a VALIDSIG whose signing key or primary key is the pinned one.
    GPG_STATUS=$(gpg --homedir "$GNUPG_TMP" --batch --status-fd 1 \
        --verify "$TMP/$ARCHIVE.asc" "$TMP/$ARCHIVE" 2>/dev/null) \
        || verify_failed "GPG signature is not valid"
    SIGNERS=$(printf '%s\n' "$GPG_STATUS" \
        | awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print toupper($3); if (NF >= 12) print toupper($12)}')
    if ! printf '%s\n' "$SIGNERS" | grep -qx "$TRUSTED_FPR"; then
        verify_failed "GPG signature was not made by the pinned release key ($TRUSTED_FPR)"
    fi
    if command -v gpgconf >/dev/null 2>&1; then
        gpgconf --homedir "$GNUPG_TMP" --kill all >/dev/null 2>&1 || true
    fi
    echo "  GPG signature verified ($TRUSTED_FPR)"
else
    if [ "$OS" = "Darwin" ]; then
        echo "  Note: gpg not found; skipping GPG check (macOS Developer ID codesign will verify binaries)" >&2
    else
        echo "" >&2
        echo "################################################################" >&2
        echo "# WARNING: gpg NOT FOUND - the GPG signature was NOT verified. #" >&2
        echo "# The checksum and the ML-DSA manifest were checked. With      #" >&2
        echo "# no installed post-v0.46.5 x0x, the manifest is checked by    #" >&2
        echo "# the downloaded binary itself, not by an independent key.     #" >&2
        echo "# Install gpg and re-run for a check that does not depend      #" >&2
        echo "# on this download.                                            #" >&2
        echo "################################################################" >&2
        echo "" >&2
    fi
fi

# ── Signed release manifest (ML-DSA-65, as the updater checks it) ───────────
#
# The updater refuses a release whose manifest signature fails against the
# release key compiled into the binary (src/upgrade/signature.rs). This
# installer reuses that verify path instead of adding a second
# implementation. Four steps, in this order:
#
#   1. Bind: the manifest's version and channel must match the resolved
#      release tag (stable, non-prerelease, same version), before any of
#      the archive's bytes run. A genuinely-signed manifest for a
#      different release is refused. The stable, non-prerelease shape is
#      the updater's rule (src/upgrade/monitor.rs); matching the tag is
#      this installer's addition.
#   2. Bind: the manifest's archive_sha256 entry for this platform must
#      name the downloaded archive, still before extraction.
#   3. Sign: an already-installed x0x — its key was trusted by an earlier
#      install — runs the inert --verify-release-manifest probe
#      (src/upgrade/verification_probe.rs), which reads only the two
#      downloaded files, and this runs before the archive is unpacked at
#      all. The bound hash and the verified signature therefore always
#      apply to the same bytes.
#   4. Only then is the archive unpacked, into a fresh subfolder, so its
#      entries can never replace the manifest and signature that were
#      bound and checked. On a first install, or when the installed x0x
#      predates v0.46.5 (exit 2 on the probe argument), the release's own
#      x0x from that subfolder does the check instead — a stated
#      self-attest limit; the pinned GPG signature stays the independent
#      anchor there.
#
# A missing manifest or signature, a bad signature, a version or channel
# that differs from the release tag, or a hash that differs from the
# manifest entry stops the install before anything is installed.
# Releases before v0.46.5 predate the probe in the release binaries and no
# longer install.

# The version and channel come off the raw bytes with the same whitespace-
# tolerant match the hash binding below uses; the probe has not run yet.
MANIFEST_VERSION=$(tr -d '\n\r' < "$TMP/release-manifest.json" | awk '{
    if (match($0, /"version": *"[^"]*"/)) {
        field = substr($0, RSTART, RLENGTH)
        sub(/"version": *"/, "", field)
        sub(/"$/, "", field)
        print field
        exit
    }
}')
MANIFEST_CHANNEL=$(tr -d '\n\r' < "$TMP/release-manifest.json" | awk '{
    if (match($0, /"channel": *"[^"]*"/)) {
        field = substr($0, RSTART, RLENGTH)
        sub(/"channel": *"/, "", field)
        sub(/"$/, "", field)
        print field
        exit
    }
}')
# Signed manifests published before the channel field existed (#1558,
# post-v0.48.1) have NO "channel" key: there was only one channel, stable.
# A manifest whose signature verifies and that has no channel key at all is
# that legacy stable shape. A present-but-empty channel is still refused.
if [ -z "$MANIFEST_CHANNEL" ] \
    && ! tr -d '\n\r' < "$TMP/release-manifest.json" | grep -q '"channel"'; then
    MANIFEST_CHANNEL="stable"
    echo "  Manifest predates the channel field; treating it as stable"
fi
if [ -z "$MANIFEST_VERSION" ] || [ -z "$MANIFEST_CHANNEL" ]; then
    verify_failed "manifest is missing its version or channel field"
fi
if [ "$TEST_ALLOW_PRERELEASE" = true ]; then
    case "$MANIFEST_CHANNEL" in
        stable|prerelease|rc|beta|alpha) ;;
        *) verify_failed "manifest channel '$MANIFEST_CHANNEL' is not an allowed test channel" ;;
    esac
else
    case "$MANIFEST_VERSION" in
        *-*) verify_failed "manifest version $MANIFEST_VERSION is a prerelease; the updater refuses non-stable manifests" ;;
    esac
    if [ "$MANIFEST_CHANNEL" != "stable" ]; then
        verify_failed "manifest channel '$MANIFEST_CHANNEL' is not stable; the updater refuses non-stable manifests"
    fi
fi
if [ "$MANIFEST_VERSION" != "${TAG#v}" ]; then
    verify_failed "manifest version $MANIFEST_VERSION ($MANIFEST_CHANNEL) does not match the resolved release tag $TAG"
fi
echo "  Manifest version $MANIFEST_VERSION ($MANIFEST_CHANNEL) matches $TAG"

# The manifest's archive_sha256 must name this archive before extraction:
# this refuses a swapped archive without executing any of its content. The
# release pipeline emits pretty-printed JSON with a stable field order
# (target, archive_url, archive_sha256); newlines are stripped so the same
# match works on a compact manifest.
MANIFEST_SHA=$(tr -d '\n\r' < "$TMP/release-manifest.json" | awk -v t="$TARGET_TRIPLE" '{
    if (match($0, "\"target\": *\"" t "\"[^}]*\"archive_sha256\": *\"[0-9a-fA-F]+\"")) {
        asset = substr($0, RSTART, RLENGTH)
        if (match(asset, /"archive_sha256": *"[0-9a-fA-F]+"/)) {
            field = substr(asset, RSTART, RLENGTH)
            sub(/"archive_sha256": *"/, "", field)
            sub(/"$/, "", field)
            print tolower(field)
            exit
        }
    }
}')
case "$MANIFEST_SHA" in
    *[!0-9a-f]*|"")
        verify_failed "manifest has no archive_sha256 entry for $TARGET_TRIPLE"
        ;;
esac
[ ${#MANIFEST_SHA} -eq 64 ] || verify_failed "malformed archive_sha256 entry for $TARGET_TRIPLE"
if [ "$MANIFEST_SHA" != "$ACTUAL_SHA" ]; then
    verify_failed "archive SHA-256 does not match the manifest entry for $TARGET_TRIPLE (expected $MANIFEST_SHA, got $ACTUAL_SHA)"
fi
echo "  Archive hash matches the manifest entry ($TARGET_TRIPLE)"

# Unpack into a fresh subfolder, never $TMP itself: a crafted archive
# carrying its own release-manifest.json and .sig must not be able to
# overwrite the files the binding and the signature check read. mkdir
# without -p is the freshness guard; a symlinked top-level folder in the
# archive is refused before anything under it is used.
EXTRACT="$TMP/extract"
unpack_release() {
    # mkdir and tar failures happen after the archive matched its published
    # checksum (on first install, before codesign and the manifest signature
    # probe run), so report them as local extraction failures rather than
    # tampering or verified signatures.
    mkdir "$EXTRACT" || unpack_failed "could not create the unpack folder"
    tar -xzf "$TMP/$ARCHIVE" -C "$EXTRACT" || unpack_failed "could not unpack $ARCHIVE (see the tar error above)"
    if [ -L "$EXTRACT/x0x-${PLATFORM}" ] || [ ! -d "$EXTRACT/x0x-${PLATFORM}" ]; then
        echo "Error: release archive missing directory x0x-${PLATFORM}" >&2
        exit 1
    fi
}

verify_archive_binaries() {
    if [ ! -d "$EXTRACT" ]; then
        unpack_release
    fi
    for bin in x0xd x0x; do
        SRC="$EXTRACT/x0x-${PLATFORM}/$bin"
        if [ ! -f "$SRC" ] || [ -L "$SRC" ] || [ ! -x "$SRC" ]; then
            echo "Error: release archive missing executable $bin" >&2
            exit 1
        fi
        if [ "$OS" = "Darwin" ]; then
            if [ "$bin" = "x0x" ] && [ "$CODESIGN_X0X_VERIFIED" = true ]; then
                continue
            fi
            verify_macos_codesign "$SRC"
        fi
    done
    if [ "$OS" = "Darwin" ]; then
        echo "  macOS Developer ID signature verified ($TRUSTED_APPLE_TEAM_ID)"
    fi
}

# Prefer an already-installed x0x as the verifier: its key was trusted by an
# earlier install, so the check does not depend on this download. The probe
# runs before the archive is unpacked, and the manifest and signature it
# reads are the downloaded files, which no archive byte has touched.
# Installed binaries from v0.46.5 know --verify-release-manifest and exit 0
# (valid) or 1 (invalid); a pre-probe installed binary rejects the unknown
# argument with exit code 2, and first installs have no binary yet, so both
# fall back to the release's own x0x, unpacked into the fresh subfolder.
# Limit, stated plainly: on Linux without gpg, those fallback paths check
# the manifest with the downloaded binary itself, so an attacker controlling
# the whole origin could self-attest; the pinned GPG signature stays the
# independent check there, and on macOS codesign checks the Developer ID
# signature against TRUSTED_APPLE_TEAM_ID before the downloaded binary runs.
# This is the updater's verify path, so --verify-only also executes
# the release binary on a fallback.
MANIFEST="$TMP/release-manifest.json"
MANIFEST_SIG="$TMP/release-manifest.json.sig"
PROBE_ERR="$TMP/probe.err"
: > "$PROBE_ERR"
VERIFY_BIN=""
CODESIGN_X0X_VERIFIED=false
PROBE_RC=0
if [ -x "$BIN/x0x" ]; then
    "$BIN/x0x" --verify-release-manifest "$MANIFEST" "$MANIFEST_SIG" >/dev/null 2>"$PROBE_ERR" || PROBE_RC=$?
    if [ "$PROBE_RC" -ne 2 ]; then
        VERIFY_BIN="$BIN/x0x"
    fi
fi
if [ -z "$VERIFY_BIN" ]; then
    if [ -x "$BIN/x0x" ]; then
        echo "" >&2
        echo "Warning: the installed x0x predates v0.46.5 and cannot check the" >&2
        echo "manifest, so the downloaded binary verifies its own release. The" >&2
        echo "pinned GPG signature stays the independent check for this install." >&2
    fi
    unpack_release
    PROBE="$EXTRACT/x0x-${PLATFORM}/x0x"
    if [ ! -f "$PROBE" ] || [ -L "$PROBE" ] || [ ! -x "$PROBE" ]; then
        echo "Error: release archive missing executable x0x" >&2
        exit 1
    fi
    verify_macos_codesign "$PROBE"
    CODESIGN_X0X_VERIFIED=true
    VERIFY_BIN="$PROBE"
    PROBE_RC=0
    : > "$PROBE_ERR"
    "$VERIFY_BIN" --verify-release-manifest "$MANIFEST" "$MANIFEST_SIG" 2>"$PROBE_ERR" || PROBE_RC=$?
fi
# A dynamic loader that cannot start the binary (glibc too old, library missing)
# usually exits 127, sometimes 1. Either way it is a host problem, never a bad
# signature, so say so and name the binary that failed.
if [ "$PROBE_RC" -ne 0 ] && [ -s "$PROBE_ERR" ] && grep -Eq 'GLIBC_[0-9]|error while loading shared libraries|Error relocating|symbol not found' "$PROBE_ERR" 2>/dev/null; then
    cat "$PROBE_ERR" >&2
    echo "Error: $VERIFY_BIN cannot run on this system (C library too old or missing). This is not a signature failure. Nothing was installed." >&2
    if [ "$VERIFY_BIN" = "$BIN/x0x" ]; then
        echo "The installed x0x is unusable. Remove $BIN/x0x and re-run to repair the install." >&2
    fi
    exit 1
fi
if [ "$PROBE_RC" -eq 126 ] || [ "$PROBE_RC" -eq 127 ]; then
    [ -s "$PROBE_ERR" ] && cat "$PROBE_ERR" >&2
    echo "Error: cannot execute $VERIFY_BIN to verify the release (noexec mount or bad interpreter?); nothing installed." >&2
    if [ "$VERIFY_BIN" = "$BIN/x0x" ]; then
        echo "The installed x0x is unusable. Remove $BIN/x0x and re-run to repair the install." >&2
    fi
    exit 1
fi
if [ "$PROBE_RC" -ge 128 ]; then
    [ -s "$PROBE_ERR" ] && cat "$PROBE_ERR" >&2
    echo "Error: the verifier $VERIFY_BIN was killed by signal $((PROBE_RC - 128)); nothing installed." >&2
    if [ "$VERIFY_BIN" = "$BIN/x0x" ]; then
        echo "The installed x0x did not survive its own verification run (wrong architecture, bad code signature). Remove $BIN/x0x and re-run to repair the install." >&2
    fi
    exit 1
fi
if [ "$PROBE_RC" -ne 0 ]; then
    [ -s "$PROBE_ERR" ] && cat "$PROBE_ERR" >&2
    verify_failed "release-manifest.json failed ML-DSA signature verification"
fi
if [ "$VERIFY_BIN" = "$BIN/x0x" ]; then
    echo "  ML-DSA-65 manifest signature verified (by the installed x0x)"
else
    echo "  ML-DSA-65 manifest signature verified"
fi

if [ "$OS" = "Darwin" ]; then
    verify_archive_binaries
fi

if [ "$VERIFY_ONLY" = true ]; then
    echo "Verify-only: $ARCHIVE verified; nothing installed."
    exit 0
fi

# ── Stop any running instance ───────────────────────────────────────────────

http_get() {
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -sf "$1"
    else
        wget -qO- "$1"
    fi
}

# GET with the daemon's bearer token (every route except /health needs it).
http_get_auth() {
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -sf -H "Authorization: Bearer $2" "$1"
    else
        wget -qO- --header="Authorization: Bearer $2" "$1"
    fi
}

read_instance_lock_pid() {
    [ -f "$INSTANCE_DIR/instance.lock" ] || return 1
    LOCK_PID_CAND=$(awk 'NR == 1 {print $1}' "$INSTANCE_DIR/instance.lock" 2>/dev/null || true)
    case "$LOCK_PID_CAND" in
        ''|*[!0-9]*|0) return 1 ;;
    esac
    printf '%s\n' "$LOCK_PID_CAND"
}

instance_daemon_running() {
    RUNNING_PID=$(read_instance_lock_pid || true)
    if [ -n "$RUNNING_PID" ] && kill -0 "$RUNNING_PID" 2>/dev/null; then
        return 0
    fi
    if [ -f "$INSTANCE_DIR/api.port" ]; then
        RUNNING_API=$(cat "$INSTANCE_DIR/api.port" 2>/dev/null || true)
        if [ -n "$RUNNING_API" ] && http_get "http://$RUNNING_API/health" >/dev/null 2>&1; then
            return 0
        fi
    fi
    return 1
}

# Whether the systemd user unit x0xd runs the process that holds instance.lock.
user_unit_owns_lock() {
    OWN_PID=$(read_instance_lock_pid || true)
    [ -n "$OWN_PID" ] || return 1
    UNIT_MAIN_PID=$(systemctl --user show x0xd -p MainPID 2>/dev/null | awk -F= '$1 == "MainPID" {print $2; exit}')
    [ "$UNIT_MAIN_PID" = "$OWN_PID" ]
}

# `systemctl start` returns before a Type=simple unit takes instance.lock.
# Fails when another live process still holds the lock after the wait.
wait_for_user_unit_lock() {
    LOCK_TRIES=0
    while ! user_unit_owns_lock; do
        if [ "$LOCK_TRIES" -ge 15 ]; then
            [ -n "$OWN_PID" ] || return 0
            if kill -0 "$OWN_PID" 2>/dev/null || [ -d "/proc/$OWN_PID" ]; then
                return 1
            fi
            return 0
        fi
        sleep 1
        LOCK_TRIES=$((LOCK_TRIES + 1))
    done
}

instance_daemon_supervised() {
    SUP_PID=$(read_instance_lock_pid || true)
    if [ -n "$SUP_PID" ] && ! kill -0 "$SUP_PID" 2>/dev/null; then
        SUP_PID=""
    fi
    case "$OS" in
        Darwin)
            [ -n "$SUP_PID" ] || return 1
            command -v launchctl >/dev/null 2>&1 || return 1
            LCTL_LIST=$(launchctl list 2>/dev/null || true)
            [ -n "$LCTL_LIST" ] || return 1
            if printf '%s\n' "$LCTL_LIST" | awk -v p="$SUP_PID" '$1 == p {found=1; exit} END {exit !found}'; then
                return 0
            fi
            PS_CMD=""
            if command -v ps >/dev/null 2>&1; then
                PS_CMD="ps"
            elif [ -x /bin/ps ]; then
                PS_CMD="/bin/ps"
            fi
            if [ -n "$PS_CMD" ]; then
                SUP_PPID=$("$PS_CMD" -o ppid= -p "$SUP_PID" 2>/dev/null | tr -d ' \t\r\n' || true)
                case "$SUP_PPID" in
                    ''|*[!0-9]*|0|1) ;;
                    *)
                        if printf '%s\n' "$LCTL_LIST" | awk -v p="$SUP_PPID" '$1 == p {found=1; exit} END {exit !found}'; then
                            return 0
                        fi
                        ;;
                esac
            fi
            return 1
            ;;
        Linux)
            if command -v systemctl >/dev/null 2>&1; then
                SYS_SHOW=$(systemctl --user show x0xd -p ActiveState -p MainPID 2>/dev/null || true)
                SYS_ACTIVE=$(printf '%s\n' "$SYS_SHOW" | awk -F= '$1 == "ActiveState" {print $2; exit}')
                SYS_MAIN=$(printf '%s\n' "$SYS_SHOW" | awk -F= '$1 == "MainPID" {print $2; exit}')
                if [ "$SYS_ACTIVE" = "active" ] && [ -n "$SYS_MAIN" ] && [ "$SYS_MAIN" != "0" ]; then
                    if [ -n "$SUP_PID" ] && [ "$SYS_MAIN" = "$SUP_PID" ]; then
                        return 0
                    fi
                fi
            fi
            if [ -n "$SUP_PID" ] && [ -r "/proc/$SUP_PID/environ" ]; then
                PROC_ENV=$(tr '\0' '\n' < "/proc/$SUP_PID/environ" 2>/dev/null || true)
                if printf '%s\n' "$PROC_ENV" | grep -qx 'X0X_SUPERVISED=1'; then
                    return 0
                fi
                if printf '%s\n' "$PROC_ENV" | grep -Eq '^INVOCATION_ID=.+'; then
                    if [ ! -r "/proc/$SUP_PID/cgroup" ] || grep -Eq '\.service$' "/proc/$SUP_PID/cgroup" 2>/dev/null; then
                        return 0
                    fi
                fi
            fi
            return 1
            ;;
    esac
    return 1
}

find_ps_cmd() {
    if command -v ps >/dev/null 2>&1; then
        printf '%s\n' "ps"
    elif [ -x /bin/ps ]; then
        printf '%s\n' "/bin/ps"
    elif [ -x /usr/bin/ps ]; then
        printf '%s\n' "/usr/bin/ps"
    else
        printf '%s\n' ""
    fi
}

pid_is_live_x0xd() {
    CHECK_PID="${1-}"
    case "$CHECK_PID" in
        ''|*[!0-9]*|0) return 1 ;;
    esac
    kill -0 "$CHECK_PID" 2>/dev/null || return 1
    if [ "$OS" = "Linux" ] && [ -r "/proc/$CHECK_PID/stat" ]; then
        if awk '{
            idx = index($0, ")")
            if (idx > 0) {
                rest = substr($0, idx + 1)
                sub(/^[ \t]+/, "", rest)
                if (substr(rest, 1, 1) == "Z") exit 0
            }
            exit 1
        }' "/proc/$CHECK_PID/stat" 2>/dev/null; then
            return 1
        fi
    fi
    if [ "$OS" = "Linux" ] && [ -r "/proc/$CHECK_PID/comm" ]; then
        PROC_COMM=$(tr -d '\r\n' < "/proc/$CHECK_PID/comm" 2>/dev/null || true)
        if [ "$PROC_COMM" = "x0xd" ]; then
            return 0
        fi
    fi
    if [ "$OS" = "Linux" ] && [ -r "/proc/$CHECK_PID/cmdline" ]; then
        if tr '\0' '\n' < "/proc/$CHECK_PID/cmdline" 2>/dev/null | awk '
            NR == 1 {
                cmd1 = $0
                sub(/^.*\//, "", cmd1)
                if (cmd1 == "x0xd") { ok = 1; exit }
                is_shell = (cmd1 == "sh" || cmd1 == "dash" || cmd1 == "bash")
            }
            NR > 1 && is_shell && !done_args {
                if ($0 == "-c") { done_args = 1 }
                else if (substr($0, 1, 1) != "-") {
                    cmd2 = $0
                    sub(/^.*\//, "", cmd2)
                    if (cmd2 == "x0xd") { ok = 1 }
                    done_args = 1
                }
            }
            END { exit !ok }
        '; then
            return 0
        fi
    fi
    PS_BIN=$(find_ps_cmd)
    if [ -n "$PS_BIN" ]; then
        PS_STAT=$("$PS_BIN" -o state= -p "$CHECK_PID" 2>/dev/null | tr -d ' \t\r\n' || true)
        case "$PS_STAT" in
            Z*) return 1 ;;
        esac
        PS_COMM=$("$PS_BIN" -o comm= -p "$CHECK_PID" 2>/dev/null | tr -d '\r\n' || true)
        if [ "${PS_COMM##*/}" = "x0xd" ]; then
            return 0
        fi
        PS_ARGS=$("$PS_BIN" -o command= -p "$CHECK_PID" 2>/dev/null || "$PS_BIN" -o args= -p "$CHECK_PID" 2>/dev/null || true)
        if [ -n "$PS_ARGS" ] && printf '%s\n' "$PS_ARGS" | awk '
            {
                t1 = $1
                sub(/^.*\//, "", t1)
                if (t1 == "x0xd") { ok = 1; exit }
                if (t1 == "sh" || t1 == "dash" || t1 == "bash") {
                    for (i = 2; i <= NF; i++) {
                        if ($i == "-c") break
                        if (substr($i, 1, 1) == "-") continue
                        ti = $i
                        sub(/^.*\//, "", ti)
                        if (ti == "x0xd") { ok = 1 }
                        break
                    }
                }
            }
            END { exit !ok }
        '; then
            return 0
        fi
    fi
    return 1
}

has_installed_supervisor_file() {
    case "$OS" in
        Darwin)
            LAUNCH_AGENTS_DIR="$HOME/Library/LaunchAgents"
            [ -d "$LAUNCH_AGENTS_DIR" ] || return 1
            for PLIST_PATH in "$LAUNCH_AGENTS_DIR"/*.plist; do
                [ -f "$PLIST_PATH" ] || continue
                PLIST_BASE="${PLIST_PATH##*/}"
                PLIST_STEM="${PLIST_BASE%.plist}"
                if awk -v stem="$PLIST_STEM" -v want="$NAME" '
                    BEGIN { full = "" }
                    { full = full "\n" $0 }
                    END {
                        label = stem
                        if (match(full, /<key>[ \t]*Label[ \t]*<\/key>[ \t\r\n]*<string>[^<]+<\/string>/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^.*<string>/, "", s)
                            sub(/<\/string>.*$/, "", s)
                            gsub(/^[ \t]+|[ \t]+$/, "", s)
                            if (s != "") label = s
                        } else if (match(full, /"Label"[ \t]*:[ \t]*"[^"]+"/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^"Label"[ \t]*:[ \t]*"/, "", s)
                            sub(/"$/, "", s)
                            if (s != "") label = s
                        }

                        runs_x0xd = (full ~ /(\/|">|")x0xd(<|")/)
                        has_name = 0
                        plist_name = ""
                        if (match(full, /<string>--name<\/string>[ \t\r\n]*<string>[^<]*<\/string>/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^<string>--name<\/string>[ \t\r\n]*<string>/, "", s)
                            sub(/<\/string>$/, "", s)
                            has_name = 1
                            plist_name = s
                        } else if (match(full, /<string>--name=[^<]*<\/string>/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^<string>--name=/, "", s)
                            sub(/<\/string>$/, "", s)
                            has_name = 1
                            plist_name = s
                        } else if (match(full, /"--name"[ \t]*,[ \t]*"[^"]*"/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^"--name"[ \t]*,[ \t]*"/, "", s)
                            sub(/"$/, "", s)
                            has_name = 1
                            plist_name = s
                        } else if (match(full, /"--name=[^"]*"/)) {
                            s = substr(full, RSTART, RLENGTH)
                            sub(/^"--name=/, "", s)
                            sub(/"$/, "", s)
                            has_name = 1
                            plist_name = s
                        }

                        if (has_name) {
                            exit !(plist_name == want)
                        }
                        if (runs_x0xd) {
                            exit !(want == "")
                        }
                        if (want == "") {
                            ok = (label == "x0xd" || (length(label) > 5 && substr(label, length(label) - 4) == ".x0xd"))
                            exit !ok
                        } else {
                            s1 = "x0xd." want
                            s2 = "x0xd-" want
                            s3 = ".x0xd." want
                            s4 = ".x0xd-" want
                            ok = (label == s1 || label == s2 || (length(label) > length(s3) && substr(label, length(label) - length(s3) + 1) == s3) || (length(label) > length(s4) && substr(label, length(label) - length(s4) + 1) == s4))
                            exit !ok
                        }
                    }
                ' "$PLIST_PATH" 2>/dev/null; then
                    return 0
                fi
            done
            return 1
            ;;
        Linux)
            UNIT_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/x0xd.service"
            [ -f "$UNIT_FILE" ] || return 1
            if [ -L "$UNIT_FILE" ] && [ ! -s "$UNIT_FILE" ]; then
                return 1
            fi
            if awk -v want="$NAME" '
                /^[ \t]*ExecStart[ \t]*=/ {
                    line = $0
                    sub(/^[ \t]*ExecStart[ \t]*=[ \t]*/, "", line)
                    gsub(/"/, "", line)
                    n = split(line, toks, /[ \t]+/)
                    saw_x0xd = 0
                    unit_name = ""
                    for (i = 1; i <= n; i++) {
                        base = toks[i]
                        sub(/^.*\//, "", base)
                        if (!saw_x0xd) {
                            if (base == "x0xd") saw_x0xd = 1
                            continue
                        }
                        if (toks[i] == "--name" && i + 1 <= n) {
                            unit_name = toks[i + 1]
                            i++
                        } else if (index(toks[i], "--name=") == 1) {
                            unit_name = substr(toks[i], 8)
                        }
                    }
                    if (saw_x0xd) {
                        matched = (unit_name == want)
                        found = 1
                        exit
                    }
                }
                END { exit !(found && matched) }
            ' "$UNIT_FILE" 2>/dev/null; then
                return 0
            fi
            return 1
            ;;
    esac
    return 1
}

STOPPED_LOCK_PID=""
stop_running_daemon_with_fallback() {
    STOPPED_LOCK_PID=$(read_instance_lock_pid || true)
    STOP_RC=1
    if [ -f "$XOX" ]; then
        echo "Stopping running instance..."
        STOP_RC=0
        if [ -n "$NAME" ]; then
            "$XOX" --name "$NAME" stop >/dev/null 2>&1 || STOP_RC=$?
        else
            "$XOX" stop >/dev/null 2>&1 || STOP_RC=$?
        fi
    elif [ -n "$STOPPED_LOCK_PID" ] && pid_is_live_x0xd "$STOPPED_LOCK_PID"; then
        echo "Stopping running instance..."
    fi

    SENT_TERM=false
    if [ "$STOP_RC" -ne 0 ] && [ -n "$STOPPED_LOCK_PID" ] && pid_is_live_x0xd "$STOPPED_LOCK_PID"; then
        kill -TERM "$STOPPED_LOCK_PID" 2>/dev/null || true
        SENT_TERM=true
    fi

    STOP_TRIES=0
    if [ -n "$STOPPED_LOCK_PID" ]; then
        while kill -0 "$STOPPED_LOCK_PID" 2>/dev/null && [ "$STOP_TRIES" -lt 15 ]; do
            if [ "$STOP_RC" -ne 0 ] && [ "$SENT_TERM" != true ]; then
                break
            fi
            if [ "$SENT_TERM" != true ] && [ "$STOP_TRIES" -ge 3 ] && pid_is_live_x0xd "$STOPPED_LOCK_PID"; then
                kill -TERM "$STOPPED_LOCK_PID" 2>/dev/null || true
                SENT_TERM=true
            fi
            sleep 1
            STOP_TRIES=$((STOP_TRIES + 1))
        done
    elif [ "$STOP_RC" -eq 0 ]; then
        while instance_daemon_running && [ "$STOP_TRIES" -lt 15 ]; do
            sleep 1
            STOP_TRIES=$((STOP_TRIES + 1))
        done
    fi
}

XOX="$BIN/x0x"
SUPERVISOR_ALREADY_INSTALLED=false
if [ "$NO_START" != true ] && [ "$AUTOSTART" != true ]; then
    if has_installed_supervisor_file; then
        SUPERVISOR_ALREADY_INSTALLED=true
    fi
fi

if [ "$NO_START" = true ]; then
    if [ -f "$XOX" ] || instance_daemon_running; then
        stop_running_daemon_with_fallback
    fi
elif [ "$AUTOSTART" != true ] && [ "$SUPERVISOR_ALREADY_INSTALLED" != true ]; then
    if [ -f "$XOX" ] || instance_daemon_running; then
        stop_running_daemon_with_fallback
    fi
fi

# ── Install ─────────────────────────────────────────────────────────────────

mkdir -p "$BIN"

# The installed-verifier path on non-Darwin skips the earlier unpack; extract now.
if [ "$OS" != "Darwin" ]; then
    verify_archive_binaries
fi

NEW_XOXD="$BIN/x0xd.new.$$"
NEW_XOX="$BIN/x0x.new.$$"
cp "$EXTRACT/x0x-${PLATFORM}/x0xd" "$NEW_XOXD"
cp "$EXTRACT/x0x-${PLATFORM}/x0x" "$NEW_XOX"
chmod +x "$NEW_XOXD" "$NEW_XOX"
mv "$NEW_XOXD" "$BIN/x0xd"
mv "$NEW_XOX" "$BIN/x0x"
INSTALLED=" x0xd x0x"
echo "Installed:$INSTALLED"

# Clean up stale x0x-bootstrap binary (removed in v0.8.0)
if [ -f "$BIN/x0x-bootstrap" ]; then
    rm -f "$BIN/x0x-bootstrap"
    echo "Removed stale x0x-bootstrap (no longer needed since v0.8.0)"
fi

# The CLI as a user should type it in the hints below: a full path, since
# $BIN is often not on PATH yet, plus the instance name.
CLI_HINT="$BIN/x0x"
if [ -n "$NAME" ]; then
    CLI_HINT="$CLI_HINT --name $NAME"
fi

# Print one top-level field of a compact JSON object (string quotes
# stripped). The daemon's /health and /introduction replies are flat enough
# for this; it avoids needing jq or python on a fresh machine.
json_field() {
    # shellcheck disable=SC2020 # two characters, each mapped to a newline
    printf '%s' "$1" | tr ',{' '\n\n' | awk -v k="\"$2\":" '
        { sub(/^[ \t]*/, "") }
        index($0, k) == 1 {
            v = substr($0, length(k) + 1)
            sub(/^[ \t]*"/, "", v)
            sub(/"?[]} \t]*$/, "", v)
            print v
            exit
        }'
}

# The shell startup file a PATH line belongs in, or nothing for a shell
# whose syntax differs (fish) or that we do not recognise.
shell_rc_file() {
    case "${SHELL##*/}" in
        zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash)
            if [ "$OS" = "Darwin" ]; then
                # Terminal.app starts login shells, which read only the first
                # of these that exists. Creating ~/.bash_profile beside an
                # existing ~/.profile would stop bash reading ~/.profile.
                for f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                    if [ -f "$f" ]; then
                        echo "$f"
                        return 0
                    fi
                done
                echo "$HOME/.bash_profile"
            else
                echo "$HOME/.bashrc"
            fi
            ;;
        sh | dash | ksh) echo "$HOME/.profile" ;;
        *) echo "" ;;
    esac
}

# True when this is Linux bash and the login startup file bash reads first
# (the first of ~/.bash_profile, ~/.bash_login and ~/.profile that exists)
# already adds ~/.local/bin. Ubuntu's default ~/.profile does, and its
# default ~/.bashrc returns early for non-interactive shells, so a line
# appended to ~/.bashrc never runs for agent shells such as bash -lc (#2699).
linux_bash_login_profile_has_local_bin() {
    [ "$OS" = "Linux" ] || return 1
    [ "${SHELL##*/}" = "bash" ] || return 1
    for f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
        if [ -f "$f" ]; then
            if grep -F '.local/bin' "$f" >/dev/null 2>&1; then
                return 0
            else
                return 1
            fi
        fi
    done
    return 1
}

# PATH advice goes last so it is not scrolled away. When stdout is a
# terminal and /dev/tty can be read (curl | sh leaves stdin on the pipe),
# offer to append the line to the shell's startup file; the default is no.
path_advice() {
    case ":$PATH:" in
        *":$BIN:"*) return 0 ;;
    esac
    PATH_LINE="export PATH=\"\$HOME/.local/bin:\$PATH\""
    RC_FILE=$(shell_rc_file)
    echo ""
    echo "x0x is not on your PATH yet. To use plain 'x0x' in this shell, run:"
    echo ""
    echo "    $PATH_LINE"
    echo ""
    if [ -z "$RC_FILE" ]; then
        echo "Add that line to your shell's startup file to keep it."
        return 0
    fi
    if linux_bash_login_profile_has_local_bin; then
        # #2699: a new login shell already finds x0x; do not advise appending
        # to ~/.bashrc, and never offer to write it.
        echo "A new login shell will find x0x, because your login startup file already adds \$HOME/.local/bin."
        echo "This shell still needs the export above."
        return 0
    fi
    if [ -f "$RC_FILE" ] && grep -F '.local/bin' "$RC_FILE" >/dev/null 2>&1; then
        echo "$RC_FILE already mentions ~/.local/bin; open a new terminal to pick it up."
        return 0
    fi
    if [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
        printf 'Add it to %s now? [y/N] ' "$RC_FILE"
        ANSWER=""
        read -r ANSWER </dev/tty || ANSWER=""
        case "$ANSWER" in
            y | Y | yes | YES)
                # Best effort: the install has already succeeded, so an
                # unwritable file is a warning, not a failed install.
                if { printf '\n# Added by the x0x installer\n%s\n' "$PATH_LINE" >> "$RC_FILE"; } 2>/dev/null; then
                    echo "Added to $RC_FILE. Open a new terminal, or run the line above."
                    return 0
                fi
                echo "Warning: could not write to $RC_FILE; add the line above to it yourself." >&2
                return 0
                ;;
        esac
    fi
    echo "To keep it, add that line to $RC_FILE."
}

# ── Seed the shared peer cache ──────────────────────────────────────────────

mkdir -p "$SHARED_DIR"
# The daemon seeds the cache on first run from compiled-in peers.
# We just ensure the shared directory exists so all instances can find it.

# ── Start daemon ────────────────────────────────────────────────────────────

# --no-start: install only (e.g. CI, or hosts where the daemon must not
# join the network yet). Everything above — download, verification and the
# binary install — already ran.
if [ "$NO_START" = true ]; then
    echo ""
    echo "x0x installed (daemon not started: --no-start)"
    echo "  Binaries: $BIN/x0xd, $BIN/x0x"
    echo "  Start it later with: $CLI_HINT start"
    path_advice
    exit 0
fi

echo ""
XOXD="$BIN/x0xd"
PID=""
AUTOSTART_FAILED_RC=0
CUSTOM_SUPERVISOR_ROLLOVER_RC=0

start_nohup_daemon() {
    if [ -n "$NAME" ]; then
        echo "Starting: $XOXD --name $NAME"
        nohup "$XOXD" --name "$NAME" >> "$INSTANCE_DIR/x0xd.log" 2>&1 &
    else
        echo "Starting: $XOXD"
        nohup "$XOXD" >> "$INSTANCE_DIR/x0xd.log" 2>&1 &
    fi
    PID=$!
}

mkdir -p "$INSTANCE_DIR"
if [ "$AUTOSTART" = true ]; then
    PRE_RUNNING=false
    PRE_SUPERVISED=false
    if instance_daemon_running; then
        PRE_RUNNING=true
        if instance_daemon_supervised; then
            PRE_SUPERVISED=true
        fi
    fi
    # Release instance.lock before bootstrapping a RunAtLoad LaunchAgent or
    # starting x0xd.service, without touching an already-supervised daemon.
    if [ "$PRE_RUNNING" = true ] && [ "$PRE_SUPERVISED" != true ]; then
        stop_running_daemon_with_fallback
    fi

    AUTOSTART_RC=0
    if [ -n "$NAME" ]; then
        "$XOX" --name "$NAME" autostart || AUTOSTART_RC=$?
    else
        "$XOX" autostart || AUTOSTART_RC=$?
    fi
    if [ "$AUTOSTART_RC" -eq 0 ]; then
        case "$OS" in
            Darwin)
                LAUNCHD_UID=""
                if command -v id >/dev/null 2>&1; then
                    LAUNCHD_UID=$(id -u 2>/dev/null || true)
                elif [ -x /usr/bin/id ]; then
                    LAUNCHD_UID=$(/usr/bin/id -u 2>/dev/null || true)
                fi
                if [ -n "$LAUNCHD_UID" ] && command -v launchctl >/dev/null 2>&1; then
                    launchctl kickstart "gui/$LAUNCHD_UID/com.saorsalabs.x0xd" >/dev/null 2>&1 || true
                fi
                ;;
            Linux)
                if command -v systemctl >/dev/null 2>&1; then
                    UNIT_VERB=start
                    if [ "$PRE_SUPERVISED" = true ]; then
                        UNIT_VERB=restart
                        # X0X_SUPERVISED or INVOCATION_ID can come from an
                        # unrelated service. Only the unit's own process may
                        # keep the lock across the restart.
                        if ! user_unit_owns_lock; then
                            stop_running_daemon_with_fallback
                        fi
                    fi
                    systemctl --user "$UNIT_VERB" x0xd || {
                        systemctl --user reset-failed x0xd >/dev/null 2>&1 || true
                        systemctl --user "$UNIT_VERB" x0xd || AUTOSTART_RC=$?
                    }
                    if [ "$AUTOSTART_RC" -eq 0 ] && ! wait_for_user_unit_lock; then
                        echo "Error: x0xd.service did not take over: x0xd (pid $OWN_PID) still holds $INSTANCE_DIR/instance.lock." >&2
                        echo "  The new binaries are installed, but that process may still run the old one." >&2
                        echo "  Stop it and whatever service starts it, then run:" >&2
                        echo "    systemctl --user reset-failed x0xd; systemctl --user restart x0xd" >&2
                        exit 1
                    fi
                else
                    AUTOSTART_RC=127
                fi
                ;;
        esac
    fi
    if [ "$AUTOSTART_RC" -ne 0 ]; then
        if [ "$PRE_SUPERVISED" = true ]; then
            # Custom or legacy supervisor refused `x0x autostart`: stop the old
            # supervised binary cleanly so its own supervisor respawns it on
            # the newly installed binary.
            stop_running_daemon_with_fallback
            RESPAWN_TRIES=0
            while ! instance_daemon_running && [ "$RESPAWN_TRIES" -lt 10 ]; do
                sleep 1
                RESPAWN_TRIES=$((RESPAWN_TRIES + 1))
            done
            if instance_daemon_running; then
                CUSTOM_SUPERVISOR_ROLLOVER_RC=$AUTOSTART_RC
            else
                AUTOSTART_FAILED_RC=$AUTOSTART_RC
                start_nohup_daemon
            fi
        else
            AUTOSTART_FAILED_RC=$AUTOSTART_RC
            start_nohup_daemon
        fi
    fi
elif [ "$SUPERVISOR_ALREADY_INSTALLED" = true ]; then
    if instance_daemon_running; then
        stop_running_daemon_with_fallback
    fi
    START_RC=0
    if [ -n "$NAME" ]; then
        "$XOX" --name "$NAME" start || START_RC=$?
    else
        "$XOX" start || START_RC=$?
    fi
    if [ "$START_RC" -ne 0 ]; then
        start_nohup_daemon
    fi
else
    start_nohup_daemon
fi

# Wait for port file
PORTFILE="$INSTANCE_DIR/api.port"
TRIES=0
while [ ! -f "$PORTFILE" ] && [ $TRIES -lt 30 ]; do
    sleep 1
    TRIES=$((TRIES + 1))
done

if [ ! -f "$PORTFILE" ]; then
    echo "Timeout waiting for daemon. Check: cat $INSTANCE_DIR/logs/x0xd.log (stderr: $INSTANCE_DIR/x0xd.log)"
    exit 1
fi

API=$(cat "$PORTFILE")

# Wait for healthy
TRIES=0
HEALTH_OK=false
while [ $TRIES -lt 15 ]; do
    API=$(cat "$PORTFILE" 2>/dev/null || true)
    if [ -n "$API" ] && HEALTH=$(http_get "http://$API/health" 2>/dev/null); then
        HEALTH_OK=true
        break
    fi
    sleep 1
    TRIES=$((TRIES + 1))
done

if [ "$HEALTH_OK" != true ]; then
    echo "Timeout waiting for healthy daemon. Check: cat $INSTANCE_DIR/logs/x0xd.log (stderr: $INSTANCE_DIR/x0xd.log)"
    exit 1
fi

if [ -z "$PID" ]; then
    LOCK_FILE_PID=$(read_instance_lock_pid || true)
    if [ -n "$LOCK_FILE_PID" ]; then
        if [ -z "$STOPPED_LOCK_PID" ] || [ "$LOCK_FILE_PID" != "$STOPPED_LOCK_PID" ] || kill -0 "$LOCK_FILE_PID" 2>/dev/null; then
            PID="$LOCK_FILE_PID"
        fi
    fi
fi

TOKEN=$(cat "$INSTANCE_DIR/api-token" 2>/dev/null || true)
INTRO=$(http_get_auth "http://$API/introduction" "$TOKEN" 2>/dev/null || echo '{}')
AGENT_ID=$(json_field "$INTRO" agent_id)
IDENTITY_WORDS=$(json_field "$INTRO" identity_words)
VERSION=$(json_field "$HEALTH" version)
PEERS=$(json_field "$HEALTH" peers)
case "$PEERS" in
    '' | null) PEERS="unknown" ;;
    0) PEERS="0 (still connecting; this usually takes a few seconds)" ;;
esac

echo ""
echo "x0x is running"
echo "  Agent:    ${AGENT_ID:-unknown}"
if [ -n "$IDENTITY_WORDS" ] && [ "$IDENTITY_WORDS" != "null" ]; then
    echo "  Identity: $IDENTITY_WORDS"
fi
echo "  Version:  ${VERSION:-unknown}"
echo "  Peers:    $PEERS"
echo "  API:      http://$API"
echo "  Log:      $INSTANCE_DIR/logs/x0xd.log (stderr: $INSTANCE_DIR/x0xd.log)"
if [ -n "$PID" ]; then
    echo "  PID:      $PID"
fi
echo "  Details:  $CLI_HINT health   and   $CLI_HINT agent"

if [ "$CUSTOM_SUPERVISOR_ROLLOVER_RC" -ne 0 ]; then
    echo ""
    echo "Note: kept existing service supervisor ($CLI_HINT autostart exited $CUSTOM_SUPERVISOR_ROLLOVER_RC instead of replacing it)." >&2
    echo "  x0xd was restarted under its existing supervisor on the newly installed binary." >&2
    echo "  To inspect or migrate the supervisor later, run: $CLI_HINT doctor   or   $CLI_HINT autostart --repair" >&2
elif [ "$AUTOSTART_FAILED_RC" -ne 0 ]; then
    echo ""
    echo "Warning: could not configure autostart on boot (exit $AUTOSTART_FAILED_RC)." >&2
    if [ "$OS" = "Linux" ]; then
        echo "  Linux --autostart requires a running systemd user session (not available in most containers or WSL without systemd)." >&2
    fi
    echo "  x0x is installed and running now, but it will not start on boot. To start it manually, run:" >&2
    if [ -n "$NAME" ]; then
        echo "    $XOXD --name $NAME   (or: $CLI_HINT start)" >&2
    else
        echo "    $XOXD   (or: $CLI_HINT start)" >&2
    fi
fi

# ── Summary ─────────────────────────────────────────────────────────────────

echo ""
echo "Try:"
echo "  $CLI_HINT gui                  Open the web GUI"
echo "  $CLI_HINT agent card           Your shareable identity card"
echo "  $CLI_HINT autostart            Start on boot"
echo "  $CLI_HINT autostart --remove   Remove autostart"
echo ""
echo "Docs: https://github.com/$REPO"
path_advice
