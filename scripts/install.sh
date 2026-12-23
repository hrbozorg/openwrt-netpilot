#!/bin/sh
# NetPilot auto-installer for OpenWrt 22.03 / 23.05 / 24.10 / 25.x / SNAPSHOT
# Detects DISTRIB_RELEASE and DISTRIB_ARCH, downloads the latest matching
# package (.apk or .ipk) from GitHub Releases, verifies SHA-256, and installs it.
#
# Usage:
#   wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh
#   wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh -s -- --version v2.0.0 --with-bridge

set -eu

REPO="hrbozorg/openwrt-netpilot"
REQ_VERSION="${NETPILOT_VERSION:-}"
WITH_BRIDGE="${NETPILOT_WITH_BRIDGE:-0}"
PKG_RELEASE="1"

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version|-v)
			shift
			[ "$#" -gt 0 ] || { echo "Error: --version requires a tag (e.g. v2.0.0)" >&2; exit 1; }
			REQ_VERSION="$1"
			;;
		--with-bridge|-b)
			WITH_BRIDGE="1"
			;;
		--help|-h)
			echo "Usage: install.sh [--version vX.Y.Z] [--with-bridge]"
			exit 0
			;;
		*)
			echo "Error: unknown argument: $1" >&2
			exit 1
			;;
	esac
	shift
done

if [ ! -f /etc/openwrt_release ]; then
	echo "Error: /etc/openwrt_release not found. Run this script on an OpenWrt router." >&2
	exit 1
fi

# shellcheck disable=SC1091
. /etc/openwrt_release
RELEASE="${DISTRIB_RELEASE:-}"
ARCH="${DISTRIB_ARCH:-}"

if [ -z "$ARCH" ]; then
	echo "Error: DISTRIB_ARCH is empty in /etc/openwrt_release." >&2
	exit 1
fi

case "$ARCH" in
	x86_64|i386_pentium4|i386_pentium-mmx|\
	aarch64_generic|aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76|\
	arm_cortex-a7_neon-vfpv4|arm_cortex-a7_vfpv4|arm_cortex-a7|\
	arm_cortex-a8_vfpv3|arm_cortex-a9|arm_cortex-a9_neon|arm_cortex-a9_vfpv3-d16|\
	arm_cortex-a15_neon-vfpv4|arm_cortex-a5_vfpv4|\
	arm_arm926ej-s|arm_arm1176jzf-s_vfp|arm_fa526|arm_xscale|\
	riscv64_generic|riscv64_riscv64|loongarch64_generic|\
	mips_24kc|mips_mips32|\
	mipsel_24kc|mipsel_24kc_24kf|mipsel_74kc|mipsel_mips32|\
	mips64_octeonplus|mips64_mips64r2|mips64el_mips64r2|\
	powerpc64_e5500)
		;;
	*)
		echo "Error: unsupported OpenWrt architecture '$ARCH' (big-endian ARM armeb_xscale and 32-bit PowerPC are not supported)." >&2
		exit 1
		;;
esac

wget_supports_header() {
	_bin="$1"
	"$_bin" --help 2>&1 | grep -q -- '--header'
}

fetch_to() {
	_url="$1"
	_dst="$2"
	_accept="${3:-}"
	if [ -n "$_accept" ]; then
		# OpenWrt 22.03/23.05 uclient-fetch lacks --header; prefer curl when available.
		if command -v curl >/dev/null 2>&1; then
			curl -fsSL --connect-timeout 25 -H "Accept: $_accept" "$_url" -o "$_dst"
			return $?
		fi
		if command -v wget >/dev/null 2>&1 && wget_supports_header wget; then
			wget -qT 25 --header="Accept: $_accept" -O "$_dst" "$_url"
			return $?
		fi
		if command -v uclient-fetch >/dev/null 2>&1 && wget_supports_header uclient-fetch; then
			uclient-fetch -qT 25 --header="Accept: $_accept" -O "$_dst" "$_url"
			return $?
		fi
		return 2
	fi
	if command -v wget >/dev/null 2>&1; then
		wget -qT 25 -O "$_dst" "$_url"
	elif command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -qT 25 -O "$_dst" "$_url"
	elif command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 25 "$_url" -o "$_dst"
	else
		echo "Error: wget, uclient-fetch, or curl is required." >&2
		return 1
	fi
}

lookup_asset_url() {
	_json_file="$1"
	_name="$2"
	if command -v jsonfilter >/dev/null 2>&1; then
		jsonfilter -i "$_json_file" -e "@.assets[@.name=\"${_name}\"].url" 2>/dev/null | head -n 1 || true
		return 0
	fi
	awk -v target="$_name" '
		{
			line = $0
			while (match(line, /"url"[[:space:]]*:[[:space:]]*"https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/)) {
				u = substr(line, RSTART, RLENGTH)
				sub(/^"url"[[:space:]]*:[[:space:]]*"/, "", u)
				sub(/"$/, "", u)
				last_url = u
				line = substr(line, RSTART + RLENGTH)
			}
			if (index($0, "\"name\": \"" target "\"") > 0 || index($0, "\"name\":\"" target "\"") > 0) {
				if (last_url != "") {
					print last_url
					exit
				}
			}
		}
	' "$_json_file" 2>/dev/null || true
}

download_release_asset() {
	_json_file="$1"
	_name="$2"
	_fallback_url="$3"
	_dst="$4"
	_api_url="$(lookup_asset_url "$_json_file" "$_name")"
	_no_hdr=0
	if [ -n "$_api_url" ]; then
		_rc=0
		fetch_to "$_api_url" "$_dst" "application/octet-stream" 2>/dev/null || _rc=$?
		if [ "$_rc" -eq 0 ] && [ -s "$_dst" ]; then
			return 0
		fi
		[ "$_rc" -eq 2 ] && _no_hdr=1
		rm -f "$_dst"
	fi
	if fetch_to "$_fallback_url" "$_dst" && [ -s "$_dst" ]; then
		return 0
	fi
	if [ "$_no_hdr" -eq 1 ]; then
		echo "Hint: this OpenWrt build's uclient-fetch lacks --header support for GitHub API asset downloads." >&2
		echo "      If github.com is blocked/timing out on your network, install curl first (e.g. opkg update && opkg install curl) and retry." >&2
	fi
	return 1
}

TMPDIR_NP="$(mktemp -d /tmp/netpilot-install.XXXXXX 2>/dev/null || echo "/tmp/netpilot-install.$$")"
mkdir -p "$TMPDIR_NP"
trap 'rm -rf "$TMPDIR_NP"' EXIT INT TERM

RELEASE_JSON="${TMPDIR_NP}/release.json"
if [ -n "$REQ_VERSION" ]; then
	case "$REQ_VERSION" in
		v*) TAG="$REQ_VERSION" ;;
		*)  TAG="v$REQ_VERSION" ;;
	esac
	echo "Fetching NetPilot release ${TAG} metadata from GitHub..."
	fetch_to "https://api.github.com/repos/${REPO}/releases/tags/${TAG}" "$RELEASE_JSON" || : > "$RELEASE_JSON"
else
	echo "Fetching latest NetPilot release metadata from GitHub..."
	fetch_to "https://api.github.com/repos/${REPO}/releases/latest" "$RELEASE_JSON" || {
		echo "Error: failed to query GitHub Releases API." >&2
		exit 1
	}
	if command -v jsonfilter >/dev/null 2>&1; then
		TAG="$(jsonfilter -i "$RELEASE_JSON" -e '@.tag_name' 2>/dev/null || true)"
	else
		TAG=""
	fi
	if [ -z "$TAG" ]; then
		TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$RELEASE_JSON" | head -n 1)"
	fi
	if [ -z "$TAG" ]; then
		echo "Error: could not determine latest release tag from GitHub API." >&2
		exit 1
	fi
fi

VER="${TAG#v}"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
	PKG_FILE="netpilot-${VER}-r${PKG_RELEASE}-${ARCH}.apk"
elif command -v opkg >/dev/null 2>&1; then
	PKG_MGR="opkg"
	PKG_FILE="netpilot_${VER}-${PKG_RELEASE}_${ARCH}.ipk"
else
	echo "Error: neither apk nor opkg found on this system." >&2
	exit 1
fi

echo "Detected: OpenWrt ${RELEASE:-unknown} | arch=${ARCH} | pkg=${PKG_MGR} | release=${TAG}"
echo "Downloading ${PKG_FILE}..."
PKG_PATH="${TMPDIR_NP}/${PKG_FILE}"
download_release_asset "$RELEASE_JSON" "$PKG_FILE" "${BASE_URL}/${PKG_FILE}" "$PKG_PATH" || {
	echo "Error: failed to download ${PKG_FILE} from GitHub Releases (${TAG})." >&2
	exit 1
}

if command -v sha256sum >/dev/null 2>&1; then
	SUMS_PATH="${TMPDIR_NP}/SHA256SUMS.txt"
	if download_release_asset "$RELEASE_JSON" "SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt" "$SUMS_PATH" 2>/dev/null; then
		EXPECTED="$(awk -v f="$PKG_FILE" '$2 == f || $2 == "*"f {print $1; exit}' "$SUMS_PATH")"
		if [ -n "$EXPECTED" ]; then
			ACTUAL="$(sha256sum "$PKG_PATH" | awk '{print $1}')"
			if [ "$EXPECTED" != "$ACTUAL" ]; then
				echo "Error: SHA-256 mismatch for ${PKG_FILE} (expected ${EXPECTED}, got ${ACTUAL})." >&2
				exit 1
			fi
			echo "SHA-256 verified."
		fi
	fi
fi

if [ "$PKG_MGR" = "apk" ]; then
	if [ -s /etc/apk/keys/netpilot.pem ] && apk add "$PKG_PATH"; then
		:
	else
		echo "Notice: installing APK with --allow-untrusted (verified via GitHub SHA256SUMS.txt when available)."
		apk add --allow-untrusted "$PKG_PATH"
	fi
else
	opkg install "$PKG_PATH"
fi

if [ "$WITH_BRIDGE" = "1" ]; then
	if [ "$PKG_MGR" = "apk" ]; then
		BRIDGE_FILE="netpilot-radius-bridge-${VER}-r${PKG_RELEASE}-${ARCH}.apk"
	else
		BRIDGE_FILE="netpilot-radius-bridge_${VER}-${PKG_RELEASE}_${ARCH}.ipk"
	fi
	echo ""
	echo "Downloading optional ${BRIDGE_FILE}..."
	BRIDGE_PATH="${TMPDIR_NP}/${BRIDGE_FILE}"
	if download_release_asset "$RELEASE_JSON" "$BRIDGE_FILE" "${BASE_URL}/${BRIDGE_FILE}" "$BRIDGE_PATH"; then
		if [ -s "${TMPDIR_NP}/SHA256SUMS.txt" ] && command -v sha256sum >/dev/null 2>&1; then
			B_EXP="$(awk -v f="$BRIDGE_FILE" '$2 == f || $2 == "*"f {print $1; exit}' "${TMPDIR_NP}/SHA256SUMS.txt")"
			if [ -n "$B_EXP" ]; then
				B_ACT="$(sha256sum "$BRIDGE_PATH" | awk '{print $1}')"
				if [ "$B_EXP" != "$B_ACT" ]; then
					echo "Error: SHA-256 mismatch for ${BRIDGE_FILE} (expected ${B_EXP}, got ${B_ACT})." >&2
					exit 1
				fi
				echo "SHA-256 verified for ${BRIDGE_FILE}."
			fi
		fi
		if [ "$PKG_MGR" = "apk" ]; then
			if [ -s /etc/apk/keys/netpilot.pem ] && apk add "$BRIDGE_PATH"; then
				:
			else
				apk add --allow-untrusted "$BRIDGE_PATH"
			fi
		else
			opkg install "$BRIDGE_PATH"
		fi
		echo "netpilot-radius-bridge ${TAG} installed."
	else
		echo "Warning: ${BRIDGE_FILE} was not found in release ${TAG} (available from v2.0.0+)." >&2
	fi
fi

echo ""
echo "NetPilot ${TAG} installed (disabled by default)."
echo "Enable via LuCI (Network -> NetPilot) or run:"
echo "  uci set netpilot.main.enabled='1' && uci commit netpilot"
echo "  /etc/init.d/netpilot enable && /etc/init.d/netpilot start"
