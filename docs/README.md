# NetPilot for OpenWrt

[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%20%7C%20SNAPSHOT%20%7C%2022--24%20(EOL)-00B5E2.svg)](https://openwrt.org/)
[![Go](https://img.shields.io/badge/Go-1.24%20%7C%20CGO__ENABLED%3D0-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](../LICENSE)

**NetPilot (`netpilot`)** is an ultra-lightweight, zero-dependency **pure-Go + atomic JSON store + LuCI** captive portal, native RFC 2865/2866/3579/5176 RADIUS/CoA/2FA NAS, and bandwidth/quota controller for **OpenWrt 22–25** (`25.12` & `SNAPSHOT` primary; `22.03`–`24.10` legacy/EOL).

Designed for **home users, hotels, cafés, organizations, network administrators, and ISPs**, NetPilot runs in **~10.3 MB RAM** across **33 OpenWrt `DISTRIB_ARCH` targets** (including `mips`/`mipsle`, `mips64`/`mips64le`, and `powerpc64_e5500`) and works seamlessly with OpenWrt bridges, switches, and VLAN interfaces.

## Key Features
- **Mode A (Default — `quota_only`, No Captive Portal):** Global hourly, daily, weekly, yearly, or unlimited traffic quotas and bandwidth caps with automatic `dnsmasq`/DUID + static-lease device tracking across randomized MACs and static IPs, keeping LAN, Samba/SMB, and NFS open and uncounted on quota expiry.
- **Mode B (`captive_portal`) & Hybrid (`hybrid`):** Open Wi-Fi captive portal (`/portal`, `/generate_204`, `/hotspot-detect.html`) with user authentication, configurable Guest access, Vouchers (CSV), Walled Garden, Multi-VLAN Zones, `nftables` redirect/isolation, and customizable `template.zip` / `theme.zip` themes.
- **Per-Client Outgoing VPN Routing (PBR) & Kill Switch:** Route users or devices through WireGuard, OpenVPN, OpenConnect, PPP, or Multi-WAN with IPv4/IPv6 kill switch and safe Passwall/Passwall2/Tor/Tailscale/`mwan3` coexistence.
- **Native RADIUS, CoA & 2FA OTP:** Pure-Go client & strict UDP CoA/Disconnect listener (`radius_mode = off | managed | external`), persistent at-least-once Accounting Outbox (`accounting-outbox.json`), `Message-Authenticator` enforced by default + CoA source IP allowlist, 64-bit `Gigawords`, `Acct-Terminate-Cause`, opt-in `Accounting-On`/`Off`, `Access-Challenge` OTP, and optional **`netpilot-radius-bridge`** companion (read-only `doctor`/`reconcile`/`pull`, local `export`/`import`, and plan-first, approval-gated `wizard`). NetPilot is strictly a RADIUS Client / NAS and never silently modifies your RADIUS Server.
- **Traffic & Speed Limits + Multi-Calendar Expiration:** Per-user/device Download/Upload Kbps shaping (`tc` HTB + `nft` fallback), quotas (MB), and **Gregorian**, **Jalali (Shamsi)**, and **Arabic (Hijri)** calendars synced to OpenWrt's local clock.
- **Hardened LuCI UI & Operations:** Native OpenWrt JS interface, `ubus` + `root` admin auth, per-IP brute-force login rate limiting (`429`), live JSON Backup/Restore (`/api/backup`, `/api/restore`), 200-entry in-memory Audit Log (`/api/events`), RADIUS Diagnostics & Live CoA (`/api/radius/coa`), custom PEM/ACME TLS on `:8443`, and `netpilot` operational CLI.

See also the root [README.md](../README.md) and [CHANGELOG.md](../CHANGELOG.md).

## Installation (OpenWrt)

- **OpenWrt 25+ & Snapshot (`apk`):**
  ```sh
  . /etc/openwrt_release
  KEY_URL="https://master.dl.sourceforge.net/project/netpilot/netpilot.pem"
  case "$DISTRIB_RELEASE" in
    SNAPSHOT*) FEED_URL="https://master.dl.sourceforge.net/project/netpilot/snapshots/packages/$DISTRIB_ARCH/netpilot/packages.adb" ;;
    *)         FEED_URL="https://master.dl.sourceforge.net/project/netpilot/releases/packages-${DISTRIB_RELEASE%.*}/$DISTRIB_ARCH/netpilot/packages.adb" ;;
  esac
  mkdir -p /etc/apk/keys /etc/apk/repositories.d
  (command -v curl >/dev/null 2>&1 && curl -fsSL "$KEY_URL" -o /etc/apk/keys/netpilot.pem) || wget -O /etc/apk/keys/netpilot.pem "$KEY_URL"
  grep -qxF "$FEED_URL" /etc/apk/repositories.d/customfeeds.list 2>/dev/null || echo "$FEED_URL" >> /etc/apk/repositories.d/customfeeds.list
  apk update && apk add netpilot
  # Optional SQL companion (~1.5 MB):
  apk add netpilot-radius-bridge
  ```
- **OpenWrt 22–24 (`opkg` — legacy/EOL):**
  ```sh
  . /etc/openwrt_release
  KEY_URL="https://master.dl.sourceforge.net/project/netpilot/netpilot.pub"
  FEED_URL="src/gz netpilot https://master.dl.sourceforge.net/project/netpilot/releases/packages-${DISTRIB_RELEASE%.*}/$DISTRIB_ARCH/netpilot"
  (command -v curl >/dev/null 2>&1 && curl -fsSL "$KEY_URL" -o /tmp/netpilot.pub) || wget -O /tmp/netpilot.pub "$KEY_URL"
  opkg-key add /tmp/netpilot.pub && rm -f /tmp/netpilot.pub
  grep -qxF "$FEED_URL" /etc/opkg/customfeeds.conf 2>/dev/null || echo "$FEED_URL" >> /etc/opkg/customfeeds.conf
  opkg update && opkg install netpilot
  # Optional SQL companion (~1.5 MB):
  opkg install netpilot-radius-bridge
  ```
- **GitHub Auto-Install Script:**
  ```sh
  wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh
  # With optional netpilot-radius-bridge:
  wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh -s -- --with-bridge
  ```

> **Security note:** Under OpenWrt's security policy, only `25.12` and `SNAPSHOT` receive upstream fixes. For Captive Portal / Hybrid deployments, run patched OpenWrt `25.12.5+` (or legacy `24.10.8+`) to mitigate `odhcpd` DHCPv6 flaws (`CVE-2026-53921`, `CVE-2026-62948`).

Then enable NetPilot and open **Network -> NetPilot** in LuCI (`/cgi-bin/luci/admin/network/netpilot`).

## Documentation & Related Repos
- [Development Philosophy](DEVELOPMENT_PHILOSOPHY.md)
- [Architecture, Workflow Modes & Setup Guide](architecture-and-setup.md)
- [RADIUS Compatibility Matrix](RADIUS-COMPATIBILITY.md)
- Standalone portal theme repository: [netpilot-theme](https://github.com/hrbozorg/netpilot-theme) (local default `THEME_DIR=../netpilot-theme`)

## License
MIT License.
