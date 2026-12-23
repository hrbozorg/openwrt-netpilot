# NetPilot Development Philosophy

**NetPilot (`netpilot`)** is an ultra-lightweight, zero-dependency pure-Go + atomic JSON store + LuCI networking, captive portal, native RADIUS/CoA NAS, and per-client VPN traffic-management package built natively for **OpenWrt (25.12 & SNAPSHOT primary; 22.03–24.10 legacy/EOL)**.

## 1. Core Design Pillars

### Ultra-Lightweight Footprint
- **Single Static Go Binary (`CGO_ENABLED=0`, Zero External Deps):** Pure Go standard library — no PHP, Python, Node.js, Java, or CGO runtime required on the router. Cuts runtime memory to **~10.35 MB RSS (`VmRSS: 10,604 kB`)** and supports **13 Go targets / 33 OpenWrt `DISTRIB_ARCH` targets** including `mips`/`mipsle`, `mips64`/`mips64le`, and `powerpc64_e5500`.
- **Atomic JSON Store (`/etc/netpilot/data/`):** Local zero-config, `flock`-protected file store with debounced telemetry flushes and live `.tar.gz` Backup/Restore — no MySQL/PostgreSQL or embedded SQLite dependency in core `netpilot`.
- **Separated Optional Companion (`netpilot-radius-bridge`):** Separate zero-dep companion package (~1.5 MB `.ipk`/`.apk`, `Depends: libc`) keeping core `netpilot` minimal. **NetPilot is a RADIUS Client / NAS** — outside the explicitly previewed and approved `wizard` workflow (plan-only by default, backup, journal, validate, rollback), every Bridge command is read-only toward the RADIUS Server (`doctor` local inspection, `reconcile` stale-session report, `pull` read-only SQL `SELECT` → local store, `export`/`import`). Direct `sync-files`, `sql-init`, `sync`, and `doctor -fix-dict` mutations are disabled.
- **Native OpenWrt Kernel & Service Integration:** Uses OpenWrt's existing `procd`, `uhttpd`, `rpcd`, `tc` (HTB), `nftables` / `iptables`, pure-Go RFC 2865/2866/3579/5176 RADIUS/CoA/2FA client & listener, and optional `freeradius3`.

### Built for Every Audience — Home to ISP
NetPilot bridges the gap between simplicity for non-technical users and power for network professionals:
- **Home & Regular Users:** Simple, readable LuCI tabs under **Network -> NetPilot**, sensible defaults (`br-lan`), 1-click dependency wizard, LAN-safe quota expiry (Samba/NFS stay open), and easy user/guest limits.
- **Hotels, Cafés & Offices:** Passwordless open Wi-Fi captive portal with customizable Bootstrap-style branding (`template.zip` / `theme.zip`), Vouchers (CSV), Walled Garden, one-click Guest access, and SSL/HTTPS (`ACME` or custom PEM certificates).
- **Network Administrators, Organizations & ISPs:** Per-user MAC/IP binding, Upload/Download Kbps shaping, traffic quotas, multi-calendar expiration (**Gregorian**, **Jalali**, **Arabic Hijri** synced to router time), native RFC 2865/2866/3579/5176 RADIUS (`WISPr` / `ChilliSpot` + 64-bit `Gigawords`, `MikroTik`, `Access-Challenge` 2FA OTP, live CoA/Disconnect), login rate limiting (`429`), in-memory audit log, per-client VPN PBR with IPv4/IPv6 kill-switch, and full compatibility with **OpenWrt VLANs, bridges, and switches**.

### Simplify Without Destroying Advanced Usage
- **Progressive Disclosure:** Common settings appear cleanly upfront using OpenWrt's native `.cbi-value` / `.cbi-tabmenu` layout, while advanced controls (MAC binding, custom calendar expiry, VLAN interface selection, ACME DNS-01 providers, RADIUS diagnostics & CoA, Backup/Restore, audit log, custom themes) remain tucked cleanly under dedicated sections without cluttering basic workflows.
- **Non-Conflicting Multi-Mode Workflow:** Whether an admin wants **Mode A (`quota_only`)** (silent hourly/daily/weekly/yearly quotas for LAN & Wi-Fi users with no captive portal), **Mode B (`captive_portal`)** (full captive portal + guest onboarding), or **`hybrid`** mode, all share the same atomic JSON store and enforcement engine.
- **Non-Destructive Coexistence:** FreeRADIUS sync writes strictly inside fenced `# BEGIN NETPILOT` / `# END NETPILOT` blocks so custom SQL, EAP, or `inner-tunnel` setups are preserved, and NetPilot surfaces explicit warnings for SQM/UPnP conflicts and keeps `fwmark` masks disjoint from Passwall, Tailscale, and `mwan3`.

### Actionable Package Hints (LuCI-Native Guidance)
Instead of failing silently or forcing users to guess missing OpenWrt packages, NetPilot displays concise, clickable LuCI Package Manager hints directly alongside each feature (matching OpenWrt's native device configuration hints):
- FreeRADIUS server (optional, user-owned) -> `freeradius3`, `freeradius3-mod-files`, `freeradius3-mod-pap` (plus `freeradius3-mod-expr` when using stock SQL `queries.conf`)
- Optional read-only diagnostics / approval-gated Wizard CLI -> `netpilot-radius-bridge`
- Speed limiting (`tc`) -> `tc-tiny`, `kmod-sched-core`, `kmod-sched-act-police`
- ACME SSL certificates -> `acme-acmesh`, `acme-acmesh-dnsapi`

### OPNsense-Style Customizable Captive Portal Themes
- Out of the box, NetPilot ships a clean, responsive **Bootstrap-5-inspired sign-in captive portal** (`index.html`, `style.css`, `favicon.svg`).
- Administrators can download `template.zip` directly from LuCI, customize the favicon, logo, colors, wording, or layout to match their hotel/business/ISP brand, and upload `theme.zip` back into OpenWrt without modifying Go source code or rebuilding the `.ipk`/`.apk`.

## 2. Publishing & Community Distribution
NetPilot is structured for clean open-source distribution on **GitHub** and **SourceForge** (`https://master.dl.sourceforge.net/project/netpilot/releases/`):
- `netpilot/` contains only the clean OpenWrt SDK package source (`Makefile`, `go.mod`, `cmd/netpilot/`, `cmd/netpilot-radius-bridge/`, `internal/`, `files/`), producing both `netpilot` and optional `netpilot-radius-bridge`.
- The customizable default captive portal theme lives in the standalone [`netpilot-theme`](https://github.com/hrbozorg/netpilot-theme) repository (local default `THEME_DIR=../netpilot-theme`).
- `scripts/build_packages.py`, `scripts/build_feed.py`, and `.github/workflows/release.yml` publish signed OpenWrt `opkg` and `apk` feeds (deduplicated per arch) to SourceForge FRS alongside GitHub Releases.
- `docs/` contains user, architecture, compatibility, and philosophy Markdown documentation (`README.md`, `DEVELOPMENT_PHILOSOPHY.md`, `architecture-and-setup.md`, `RADIUS-COMPATIBILITY.md`).
