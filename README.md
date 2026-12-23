# NetPilot

[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%20%7C%20SNAPSHOT%20%7C%2022--24%20(EOL)-00B5E2.svg)](https://openwrt.org/)
[![Go](https://img.shields.io/badge/Go-1.24%20%7C%20CGO__ENABLED%3D0-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Lightweight **pure-Go (zero external deps) + atomic JSON store + native LuCI** bandwidth controller, captive portal, native RADIUS/CoA NAS, and per-client VPN router for OpenWrt 22–25.

---

## Highlights

- **Quota & Speed Limits** — Global and per-device caps (`global`, `exempt`, `custom`, `blocked`, `unmanaged`) with randomized-MAC tracking.
- **LAN-Safe Quota Expiry** — Keeps LAN, Samba/SMB, and NFS open and uncounted when Internet quota runs out.
- **Captive Portal & Hybrid Mode** — Branded login, Guest access, Vouchers (CSV), Walled Garden, Multi-VLAN Zones, and custom [`netpilot-theme`](https://github.com/hrbozorg/netpilot-theme) packages.
- **Per-Client VPN Routing** — Route individual users/devices over WireGuard, OpenVPN, OpenConnect, or WAN with IPv4/IPv6 kill switch.
- **Native RADIUS, CoA & 2FA OTP** — Pure-Go RFC 2865/2866/3579/5176 client & CoA listener (`off` / `managed` / `external`), persistent at-least-once Accounting Outbox, strict `Message-Authenticator` + CoA source allowlist, 64-bit `Gigawords`, `Access-Challenge` OTP, and optional [`netpilot-radius-bridge`](#optional-netpilot-radius-bridge) admin/SQL helper (see [RADIUS Compatibility](docs/RADIUS-COMPATIBILITY.md)).
- **Hardened & Low-Memory** — ~10.3 MB RAM, login rate limiting (`429`), live JSON Backup/Restore, in-memory Audit Log, dynamic UCI ports, HTTPS/ACME, and safe Passwall/Tor/Tailscale/`mwan3` coexistence.

---

## Supported Architectures

13 static `CGO_ENABLED=0` Go builds mapped across **33 OpenWrt `DISTRIB_ARCH` targets** (zero external dependencies):

| CPU Family | Go Target | ISA / ABI | OpenWrt `DISTRIB_ARCH` Targets |
| :--- | :--- | :--- | :--- |
| **x86-64** | `linux/amd64` | amd64 | `x86_64` |
| **x86 (32-bit)** | `linux/386` | 386 | `i386_pentium4`, `i386_pentium-mmx` |
| **ARM64 (AArch64)** | `linux/arm64` | arm64 | `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76` |
| **ARMv7 (hard-float)** | `linux/arm` | `GOARM=7` | `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a8_vfpv3`, `arm_cortex-a9_neon`, `arm_cortex-a9_vfpv3-d16`, `arm_cortex-a15_neon-vfpv4`, `arm_cortex-a5_vfpv4` |
| **ARMv7 (soft-float)** | `linux/arm` | `GOARM=7,softfloat` | `arm_cortex-a7`, `arm_cortex-a9` |
| **ARMv5 / v6** | `linux/arm` | `GOARM=5` | `arm_arm926ej-s`, `arm_arm1176jzf-s_vfp`, `arm_fa526`, `arm_xscale` |
| **MIPS (big-endian)** | `linux/mips` | `GOMIPS=softfloat` | `mips_24kc`, `mips_mips32` |
| **MIPS (little-endian)** | `linux/mipsle` | `GOMIPS=softfloat` | `mipsel_24kc`, `mipsel_24kc_24kf`, `mipsel_74kc`, `mipsel_mips32` |
| **MIPS64** | `linux/mips64` / `mips64le` | `GOMIPS64=softfloat` | `mips64_octeonplus`, `mips64_mips64r2`, `mips64el_mips64r2` |
| **PowerPC64** | `linux/ppc64` | ppc64 | `powerpc64_e5500` |
| **RISC-V (64-bit)** | `linux/riscv64` | riscv64 | `riscv64_generic`, `riscv64_riscv64` |
| **LoongArch64** | `linux/loong64` | loong64 | `loongarch64_generic` |

<sub>Not supported: 32-bit `PowerPC` (`powerpc_464fp`, `powerpc_8548`) and big-endian `armeb_xscale` (not in standard Go `linux/*` targets). NetPilot installs disabled by default (`enabled='0'`).</sub>

---

## Installation

### Prerequisites *(only if `wget`/HTTPS fails)*

Stock OpenWrt images ship with `wget` (`uclient-fetch`), TLS, `awk`, `sed`, `sha256sum`, `jsonfilter`, and `luci-base`. On minimal or custom builds missing HTTPS download support, install them first:

```sh
# OpenWrt 25+ / Snapshot (apk)
apk update && apk add uclient-fetch libustream-mbedtls ca-bundle ca-certificates

# OpenWrt 22–24 (opkg)
opkg update && opkg install uclient-fetch libustream-mbedtls ca-bundle ca-certificates
```

*(Alternatively, install `wget-ssl` or `curl`. On OpenWrt 22.03 and 23.05, install `curl` if direct downloads from `github.com` time out, since older `uclient-fetch` lacks `--header` support for GitHub API asset downloads.)*

### 1. SourceForge Package Feed (`apk` / `opkg`)

**OpenWrt 25+ & Snapshot (`apk`):**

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
# Optional SQL schema / migration / sync companion (~1.5 MB):
apk add netpilot-radius-bridge
```

**OpenWrt 22–24 (`opkg` — legacy/EOL):**

```sh
. /etc/openwrt_release
KEY_URL="https://master.dl.sourceforge.net/project/netpilot/netpilot.pub"
FEED_URL="src/gz netpilot https://master.dl.sourceforge.net/project/netpilot/releases/packages-${DISTRIB_RELEASE%.*}/$DISTRIB_ARCH/netpilot"
(command -v curl >/dev/null 2>&1 && curl -fsSL "$KEY_URL" -o /tmp/netpilot.pub) || wget -O /tmp/netpilot.pub "$KEY_URL"
opkg-key add /tmp/netpilot.pub && rm -f /tmp/netpilot.pub
grep -qxF "$FEED_URL" /etc/opkg/customfeeds.conf 2>/dev/null || echo "$FEED_URL" >> /etc/opkg/customfeeds.conf
opkg update && opkg install netpilot
# Optional SQL schema / migration / sync companion (~1.5 MB):
opkg install netpilot-radius-bridge
```

> Under [OpenWrt's security policy](https://openwrt.org/docs/guide-developer/security), only the latest stable release (`25.12`) and `SNAPSHOT` receive upstream security fixes. Older `opkg` releases (`21.02`–`24.10`) are End-of-Life and provided on a legacy best-effort basis.
>
> **Security note (Captive Portal / Hybrid):** Pre-authentication forwarding allows DHCPv6 (`UDP 546/547`), DNS (`53`), and DHCPv4 (`67/68`) so clients can obtain addresses before login. Always run patched OpenWrt **`25.12.5+`** (or legacy **`24.10.8+`**) to mitigate critical `odhcpd` DHCPv6 vulnerabilities (`CVE-2026-53921`, `CVE-2026-62948`).

### 2. Auto-Install Script (GitHub Releases)

Detects your OpenWrt release, package manager (`apk` or `opkg`), and `DISTRIB_ARCH`, downloads the latest matching package, verifies SHA-256, and installs it:

```sh
wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh

# Include optional netpilot-radius-bridge helper:
wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh -s -- --with-bridge
```

### Optional: `netpilot-radius-bridge`

Lightweight pure-Go companion CLI for inspecting local FreeRADIUS setups and migrating NetPilot's local user store without bloating core `netpilot`. **NetPilot is a RADIUS Client / NAS and never silently modifies your RADIUS Server.** Outside the explicitly previewed and approved `wizard` workflow, every command is read-only toward the RADIUS Server:

- Read-only / local commands: `doctor` (local directory only; validates with `radiusd -d <dir> -C`; never remote), `export` (stdout only, non-destructive by default), `import` (local `users.json`), `pull` (read-only SQL `SELECT` → local `users.json`), `reconcile` (read-only stale `radacct` report; `-print-sql` for manual admin SQL).
- Disabled direct-mutation commands: `sync-files`, `sql-init`, `sync` (and `doctor -fix-dict`).
- Sole provisioning workflow: `netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend files|sqlite|mysql|postgresql` (plan-only by default; requires interactive confirmation or `-apply`, creates backups, preserves custom blocks, validates via `radiusd -C`, and rolls back on failure). Generate a strong secret first with `netpilot secret -apply` (updates NetPilot's client-side credential only).

`external` RADIUS mode does not require installing this bridge.

Enable after install via **LuCI → Network → NetPilot** or CLI:

```sh
uci set netpilot.main.enabled='1' && uci commit netpilot
/etc/init.d/netpilot enable && /etc/init.d/netpilot start
```

---

## Compatibility & Conflicting Services

> **Warning:** Running **SQM** or **UPnP** alongside NetPilot can interfere with bandwidth shaping, captive portal isolation, or per-client VPN routing. Disable them unless you account for the trade-offs below.

- **SQM (`luci-app-sqm` / `sqm-scripts`)**
  - **Conflict on LAN (`br-lan`):** Linux permits only one `root` and one `ingress` `tc` qdisc per interface. NetPilot attaches `htb 1:999` (`root`) and `ingress` on its listen interfaces (`br-lan`), so enabling SQM on the same interface causes direct shaping conflicts.
  - **WAN-only (`wan` / `pppoe-wan`):** SQM on WAN uses a separate IFB device and does not overwrite `br-lan`, though total throughput becomes `min(SQM, NetPilot per-user)` (double shaping) and Software/Hardware Flow Offloading must remain disabled.
- **UPnP (`luci-app-upnp` / `miniupnpd-nftables`)**
  - Use `miniupnpd-nftables` on OpenWrt 22–25 (`fw4`). NetPilot's outbound blocking and quota metering still apply (`inet netpilot` is isolated from `inet miniupnpd`).
  - **Caveats:** Unauthenticated Captive Portal guests can still reach `miniupnpd`'s local router ports (SSDP `UDP 1900` / SOAP) via `input` unless restricted by ACLs or disabled on guest networks, and inbound WAN port forwards fail for clients routed over VPN tunnels (`Outgoing Interface`).
- **Multi-WAN (`mwan3` / `mwan3-nft`)**
  - NetPilot's PBR uses `fwmark 0x4e500000/0xffff00ff` (bits `16–31` and `0–7`) and preserves bits `8–15` (`0x0000ff00`), keeping `mwan3`'s default `mmx_mask` (`0x3f00`) untouched. On OpenWrt 25.12, prefer native `mwan3-nft` over legacy `iptables-nft`.

---

## Build from Source

Requires **Go 1.24+** and **Python 3**. **Node.js** is optional—`node -c` on `app.js` is skipped automatically if Node.js is not installed.

```sh
# All architectures & formats (Linux / macOS)
./scripts/build.sh --version 2.0.0 --arch all --format all

# All architectures & formats (Windows PowerShell)
.\scripts\build.ps1 -Version 2.0.0 -Arch all -Format all

# Single / specific target (e.g. x86_64 -> --arch amd64; supports comma-separated lists)
./scripts/build.sh --version 2.0.0 --arch amd64 --format ipk
./scripts/build.sh --version 2.0.0 --arch amd64,arm64 --format tar
.\scripts\build.ps1 -Version 2.0.0 -Arch amd64 -Format ipk

# Skip checks (go vet, go test, and optional node -c JS check)
./scripts/build.sh --version 2.0.0 --arch amd64 --format ipk --skip-tests
.\scripts\build.ps1 -Version 2.0.0 -Arch amd64 -Format ipk -SkipTests

# Makefile shortcuts
make check               # go vet + go test + node -c
make vet test            # Go checks only (no Node.js JS check)
make build               # amd64 (x86_64): .tar.gz + .ipk + SHA256SUMS.txt
make ipk ARCH=amd64      # .ipk for a specific target (see --arch list below)
make release             # all architectures + SHA256SUMS.txt
make feed                # OpenWrt opkg/apk/snapshot feed tree under dist/sf-feed/
```

Supported `--package` values: `all` (default), `netpilot`, `bridge` (`netpilot-radius-bridge`).
Supported `--arch` values: `all`, `amd64` (`x86_64`), `386`, `arm64`, `armv7`, `armv7sf`, `armv5`, `mips`, `mipsle`, `mips64`, `mips64le`, `ppc64`, `riscv64`, `loong64`.
Supported `--format` values: `all`, `tar`, `ipk`, `apk` (native OpenWrt 25 `.apk` requires `apk-tools` v3 `apk mkpkg` or `--sdk /path/to/openwrt-sdk`).

---

## Contributing

Contributions are welcome! Feel free to **fork** the repository, submit **pull requests**, or **open issues** for bugs, performance improvements, and router compatibility reports to help keep NetPilot fast, reliable, and clean.

## Links & License

- [Architecture & Setup](docs/architecture-and-setup.md) · [RADIUS Compatibility](docs/RADIUS-COMPATIBILITY.md) · [Development Philosophy](docs/DEVELOPMENT_PHILOSOPHY.md) · [Changelog](CHANGELOG.md) · [Themes](https://github.com/hrbozorg/netpilot-theme)
- Released under the [MIT License](LICENSE).
