#!/bin/sh
# varve installer — the first hop, and only the first hop.
#
# This script downloads one released varve binary and VERIFIES it against the
# release's SHA256SUMS.txt before anything is extracted or written. Every
# update after this one is `varve self-update`, which re-verifies with the
# running binary against the pinned trust root (old-verifies-new). This script
# deliberately does not reimplement that.
#
# From the v0.26.0 release onward this script is itself a release asset, so its
# own sha256 is in that release's signed SHA256SUMS.txt and you can verify this
# file before you run it. Earlier releases do NOT carry it — check the release's
# asset list rather than assuming. See the README, or `varve docs bootstrap`,
# for the verify-then-run form.
#
#   sh install.sh [--version <TAG>] [--dir <DIR>]
#
# Environment:
#   VARVE_VERSION      release tag to install (default: latest)
#   VARVE_INSTALL_DIR  where to put the binary (default: $HOME/.varve/bin)
#   VARVE_ALLOW_ROOT   set to 1 to permit running as root (default: refuse)

set -eu

REPO="pulseengine/varve"
RELEASES="https://github.com/${REPO}/releases"
VERSION="${VARVE_VERSION:-latest}"
INSTALL_DIR="${VARVE_INSTALL_DIR:-${HOME}/.varve/bin}"

say()  { printf '%s\n' "$*"; }
step() { printf '==> %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'USAGE'
varve installer

  sh install.sh [--version <TAG>] [--dir <DIR>]

  --version <TAG>   release tag to install (e.g. v0.25.0); default: latest
  --dir <DIR>       install directory; default: $HOME/.varve/bin
  -h, --help        this message

Equivalent environment variables: VARVE_VERSION, VARVE_INSTALL_DIR.
Set VARVE_ALLOW_ROOT=1 to permit running as root (refused by default).
USAGE
}

# The post-install shadow check (REQ-INSTALLSHADOW-001 clause 2). A function so
# tools/systest/install-shadow.sh can run THIS code, not a copy of it. Reads
# INSTALL_DIR and ${installed}; sets ${winner}, which the PATH advice below uses.
check_shadow() {
	winner="$(command -v varve 2>/dev/null || true)"
	if [ -n "$winner" ] && [ "$winner" != "${INSTALL_DIR}/varve" ]; then
		winner_version="$("$winner" --version 2>/dev/null || echo "unknown version")"
		say ""
		say "WARNING: \`varve\` on your PATH is NOT the binary just installed."
		say ""
		say "    your shell runs   ${winner}  (${winner_version})"
		say "    this installed    ${INSTALL_DIR}/varve  (${installed})"
		say ""
		say "Everything below, and every command in the docs, will use the first one."
		say "To make this install win, put its directory FIRST on PATH:"
		say ""
		say "    export PATH=\"${INSTALL_DIR}:\$PATH\""
		say ""
		say "…or remove the other one. If it came from cargo: cargo uninstall varve"
		say ""
	fi
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version) [ "$#" -ge 2 ] || die "--version needs a tag"; VERSION="$2"; shift 2 ;;
		--dir)     [ "$#" -ge 2 ] || die "--dir needs a path";     INSTALL_DIR="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*)         usage >&2; die "unknown argument: $1" ;;
	esac
done

# Test hook for tools/systest/install-shadow.sh: run only the shadow check,
# against an already-"installed" ${INSTALL_DIR}/varve. Not for users.
if [ "${VARVE_INSTALL_SHADOW_CHECK_ONLY:-0}" = "1" ]; then
	installed="$("${INSTALL_DIR}/varve" --version)" || die "no varve at ${INSTALL_DIR}/varve"
	check_shadow
	exit 0
fi

# ── Refuse to run as root ─────────────────────────────────────────────────
# A supply-chain tool that installs itself system-wide by accident is a bad
# default: varve is a per-user tool, and a root-owned binary on a shared PATH
# is a much larger blast radius than this script's job warrants.
if [ "$(id -u)" = "0" ] && [ "${VARVE_ALLOW_ROOT:-0}" != "1" ]; then
	die "refusing to run as root. varve installs per-user, into \$HOME/.varve/bin.
       If you really want a root-owned install, re-run with VARVE_ALLOW_ROOT=1
       and set VARVE_INSTALL_DIR to the destination you intend."
fi

# ── Detect the host, or refuse ────────────────────────────────────────────
# Guessing a triple is how you get a binary that segfaults or silently runs
# under emulation. varve names the triples it selects and stops.
detect_target() {
	os="$(uname -s)"
	arch="$(uname -m)"
	case "${os}/${arch}" in
		Darwin/arm64)                 echo "aarch64-apple-darwin" ;;
		Darwin/x86_64)
			# A shell under Rosetta 2 on Apple silicon reports x86_64, but the
			# machine runs the arm64 build natively, so that is the one to use.
			if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = "1" ]; then
				echo "aarch64-apple-darwin"
				return 0
			fi
			# Owner decision 2026-11-20: PulseEngine no longer builds for
			# Intel macOS. Say so by name rather than falling through to the
			# generic "unsupported" list, and never hand an Intel Mac the
			# arm64 build.
			die "Intel macOS (x86_64-apple-darwin) is no longer published by varve
       (owner decision 2026-11-20). Releases up to and including v0.47.0 carry
       an x86_64-apple-darwin archive; check a later release's asset list
       before assuming it has one.
       Build from source instead: cargo install varve
       (a source build is not covered by the release signature — see
        \`varve docs bootstrap\`)."
			;;
		# The static build starts on every Linux. The gnu build needs the glibc
		# of the machine it was linked on, or a newer one (varve#443).
		Linux/aarch64 | Linux/arm64)  echo "aarch64-unknown-linux-musl" ;;
		Linux/x86_64 | Linux/amd64)   echo "x86_64-unknown-linux-musl" ;;
		*)
			die "unsupported platform: ${os} ${arch}.
       varve publishes binaries for exactly these targets:
         aarch64-apple-darwin,
         aarch64-unknown-linux-gnu, x86_64-unknown-linux-gnu,
         aarch64-unknown-linux-musl, x86_64-unknown-linux-musl
       (this script selects the musl build on Linux: it is statically linked
        and runs whatever the glibc)
       Build from source instead: cargo install varve
       (a source build is not covered by the release signature — see
        \`varve docs bootstrap\`)."
			;;
	esac
}

TARGET="$(detect_target)"

# ── Tools ─────────────────────────────────────────────────────────────────
if command -v curl >/dev/null 2>&1; then
	DOWNLOADER=curl
elif command -v wget >/dev/null 2>&1; then
	DOWNLOADER=wget
else
	die "neither curl nor wget is available; cannot download anything."
fi

# No sha256 tool means no verification, and an unverified install of a
# verification tool is worse than no install. Refuse rather than proceed.
if command -v sha256sum >/dev/null 2>&1; then
	sha256_of() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
	sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }
else
	die "no sha256 tool found (looked for sha256sum and shasum).
       Refusing to install unverified — install coreutils (sha256sum) or
       perl's shasum and re-run, or follow the manual verified path in
       \`varve docs bootstrap\`."
fi

fetch() { # fetch <url> <dest>
	case "$DOWNLOADER" in
		curl) curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1" ;;
		wget) wget -q -O "$2" "$1" ;;
	esac
}

fetch_stdout() { # fetch_stdout <url>
	case "$DOWNLOADER" in
		curl) curl -fsSL --proto '=https' --tlsv1.2 "$1" ;;
		wget) wget -q -O - "$1" ;;
	esac
}

# ── Resolve the tag ───────────────────────────────────────────────────────
# The archive name embeds the version, so "latest" has to become a real tag
# before any URL can be built.
resolve_latest() {
	if [ "$DOWNLOADER" = curl ]; then
		# The /releases/latest redirect names the tag; no API rate limit.
		effective="$(curl -fsSLI --proto '=https' --tlsv1.2 \
			-o /dev/null -w '%{url_effective}' "${RELEASES}/latest")"
		tag="${effective##*/}"
	else
		tag="$(fetch_stdout "https://api.github.com/repos/${REPO}/releases/latest" \
			| tr ',' '\n' | grep '"tag_name"' | head -1 | cut -d'"' -f4)"
	fi
	case "$tag" in
		v*) echo "$tag" ;;
		*)  die "could not resolve the latest varve release tag (got '${tag}').
       Pass an explicit tag: sh install.sh --version v0.25.0" ;;
	esac
}

if [ "$VERSION" = "latest" ]; then
	step "Resolving the latest varve release"
	VERSION="$(resolve_latest)"
fi

ASSETS="${RELEASES}/download/${VERSION}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM HUP

# ── What the release contains ─────────────────────────────────────────────
step "Downloading SHA256SUMS.txt"
fetch "${ASSETS}/SHA256SUMS.txt" "${WORK}/SHA256SUMS.txt" \
	|| die "download failed: ${ASSETS}/SHA256SUMS.txt — refusing to install unverified.
       Check the tag exists."

# The sums file lists names as `./<asset>`; match the whole field, never a
# substring, so one asset name cannot stand in for another.
sum_of() { # sum_of <asset>
	awk -v want="$1" '
		{ name = $2; sub(/^\.\//, "", name); sub(/^\*/, "", name)
		  if (name == want) { print $1; exit } }
	' "${WORK}/SHA256SUMS.txt"
}

ARCHIVE="varve-${VERSION}-${TARGET}.tar.gz"
expected="$(sum_of "$ARCHIVE")"
if [ -z "$expected" ]; then
	case "$TARGET" in
		*-linux-musl)
			# Releases before the static builds existed have only the gnu one.
			TARGET="${TARGET%-musl}-gnu"
			ARCHIVE="varve-${VERSION}-${TARGET}.tar.gz"
			expected="$(sum_of "$ARCHIVE")" ;;
	esac
fi

say "varve ${VERSION}  (${TARGET})"

[ -n "$expected" ] \
	|| die "SHA256SUMS.txt for ${VERSION} has no entry for ${ARCHIVE} — refusing to install."

step "Downloading ${ARCHIVE}"
fetch "${ASSETS}/${ARCHIVE}" "${WORK}/${ARCHIVE}" \
	|| die "download failed: ${ASSETS}/${ARCHIVE}"

# ── Verify the archive BEFORE anything is extracted ───────────────────────
actual="$(sha256_of "${WORK}/${ARCHIVE}")"

if [ "$actual" != "$expected" ]; then
	die "checksum mismatch for ${ARCHIVE} — NOT installing.
         expected: ${expected}
         actual:   ${actual}
       The bytes you received are not the bytes this release published.
       Do not run them. Report this at ${RELEASES}."
fi
step "sha256 verified against SHA256SUMS.txt"
say "    ${actual}"

# ── Verify SHA256SUMS.txt itself, when cosign is available ────────────────
# The checksum above proves the archive matches the sums file. It says nothing
# about who wrote the sums file. cosign closes that; without it, say so plainly
# rather than letting the user believe the install was signature-checked.
COSIGN_IDENTITY='^https://github\.com/pulseengine/varve/\.github/workflows/release\.yml@'
COSIGN_ISSUER='https://token.actions.githubusercontent.com'

if command -v cosign >/dev/null 2>&1; then
	step "Verifying SHA256SUMS.txt signature with cosign"
	fetch "${ASSETS}/SHA256SUMS.txt.cosign.bundle" "${WORK}/SHA256SUMS.txt.cosign.bundle" \
		|| die "cosign is installed but the signature bundle could not be downloaded — refusing."
	cosign verify-blob \
		--bundle "${WORK}/SHA256SUMS.txt.cosign.bundle" \
		--certificate-identity-regexp "$COSIGN_IDENTITY" \
		--certificate-oidc-issuer "$COSIGN_ISSUER" \
		"${WORK}/SHA256SUMS.txt" \
		|| die "cosign could not verify SHA256SUMS.txt — NOT installing."
	step "signature verified: SHA256SUMS.txt was produced by ${REPO}'s release workflow"
	SIGNATURE_CHECKED=yes
else
	SIGNATURE_CHECKED=no
fi

# ── Install ───────────────────────────────────────────────────────────────
step "Extracting"
mkdir -p "${WORK}/unpack"
tar -xzf "${WORK}/${ARCHIVE}" -C "${WORK}/unpack"
[ -f "${WORK}/unpack/varve" ] || die "the archive does not contain a 'varve' binary."

mkdir -p "$INSTALL_DIR"
# What was here before, so the install can say what it REPLACED rather than
# implying the destination was empty (REQ-INSTALLSHADOW-001 clause 1).
previous=""
if [ -x "${INSTALL_DIR}/varve" ]; then
	previous="$("${INSTALL_DIR}/varve" --version 2>/dev/null || echo "an unreadable binary")"
fi
cp "${WORK}/unpack/varve" "${INSTALL_DIR}/varve.new"
chmod 0755 "${INSTALL_DIR}/varve.new"
mv "${INSTALL_DIR}/varve.new" "${INSTALL_DIR}/varve"

installed="$("${INSTALL_DIR}/varve" --version)" \
	|| die "the installed binary does not run: ${INSTALL_DIR}/varve"
if [ -n "$previous" ] && [ "$previous" != "$installed" ]; then
	step "Installed ${installed} to ${INSTALL_DIR}/varve (replaced ${previous})"
elif [ -n "$previous" ]; then
	step "Reinstalled ${installed} to ${INSTALL_DIR}/varve (unchanged)"
else
	step "Installed ${installed} to ${INSTALL_DIR}/varve"
fi

# ── What the user has, and what they do not ───────────────────────────────
say ""
if [ "$SIGNATURE_CHECKED" = no ]; then
	say "NOTE: the SIGNATURE was NOT checked. cosign is not installed, so this"
	say "      install verified integrity (sha256 against SHA256SUMS.txt) but not"
	say "      authorship. To check it now:"
	say ""
	say "        cosign verify-blob \\"
	say "          --bundle SHA256SUMS.txt.cosign.bundle \\"
	say "          --certificate-identity-regexp '${COSIGN_IDENTITY}' \\"
	say "          --certificate-oidc-issuer ${COSIGN_ISSUER} \\"
	say "          SHA256SUMS.txt"
	say ""
	say "      (download both from ${ASSETS})"
	say ""
fi

# Which varve will the user's shell ACTUALLY run? Being on PATH is not the
# same as being first on it, and "already on PATH" was a reassuring way to say
# nothing. varve refuses to claim success when PATH shadows a pinned tool
# (REQ-SHADOW-001); the same reasoning has to apply to varve itself, or a
# bootstrap can leave you running a build it did not install
# (REQ-INSTALLSHADOW-001 clause 2).
#
# Resolved the way the shell resolves it, rather than by guessing at locations.
check_shadow

case ":${PATH}:" in
	*":${INSTALL_DIR}:"*)
		if [ -z "$winner" ] || [ "$winner" = "${INSTALL_DIR}/varve" ]; then
			say "${INSTALL_DIR} is on PATH, and is what \`varve\` runs."
		fi
		;;
	*)
		say "Add it to PATH:"
		say ""
		say "    export PATH=\"${INSTALL_DIR}:\$PATH\""
		say ""
		say "…and put that line in your shell profile (~/.profile, ~/.zshrc, …)."
		;;
esac

say ""
say "Next:"
say "    varve docs getting-started   # pin a layer and dispatch its tools"
say "    varve docs bootstrap         # what this script verified, and what it did not"
say "    varve self-update            # every update after this one; re-verified"
say "                                 # by the running binary against the trust root"
