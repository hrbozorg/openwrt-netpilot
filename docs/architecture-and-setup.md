# NetPilot (`netpilot`) — Architecture, Workflow Modes, Captive Portal & FreeRADIUS Guide

## 1. Overview
**`netpilot`** (package name for `apk add netpilot` / `opkg install netpilot`) is a lightweight, zero-dependency pure-Go + atomic JSON store + LuCI application designed for **OpenWrt 22–25** (`25.12` & `SNAPSHOT` primary; `22.03`–`24.10` legacy/EOL).

It provides:
- **Unified User & Quota Management:** Add, edit, and delete users in the atomic, `flock`-protected JSON store (`/etc/netpilot/data/*.json`) with MAC/IP binding, Upload/Download speed limits (`tc` HTB + `nft` fallback), total traffic quotas (MB), and expiration policies (`unlimited`, `day`, `week`, `year`, `years`, or exact custom date/time in **Gregorian**, **Jalali**, or **Arabic Hijri/Ghamari** calendars synced to OpenWrt's local clock).
- **Captive Portal, Hybrid Mode & Guest Access:** Open Wi-Fi / hotspot splash page (`/portal`, `/generate_204`, `/hotspot-detect.html`) with user sign-in, Vouchers (CSV), Walled Garden, Multi-VLAN Zones, and configurable **Continue as Guest** access.
- **Native Pure-Go RADIUS, CoA & 2FA OTP:** RFC 2865/2866/3579/5176 `Access-Request` (strict `Message-Authenticator` + deterministic `NAS-IP-Address`), `Access-Challenge` / 2FA OTP (`State` attr 24), durable at-least-once Accounting Outbox (`accounting-outbox.json`, `accounting-state.json`, 64-bit `Gigawords`, `Acct-Terminate-Cause`, opt-in `Accounting-On`/`Off`), and source-allowlisted UDP CoA/Disconnect listener (`radius_mode = off | managed | external`) with ACK-only-after-persist-and-enforce. FreeRADIUS server administration lives exclusively in the optional **`netpilot-radius-bridge`** companion CLI.
- **Hardened Operations & Low Footprint:** ~10.35 MB RSS (`VmRSS: 10,604 kB`), per-IP login brute-force rate limiting (`10` fails / `5m` → `429`), live `.tar.gz` Backup/Restore (`GET /api/backup`, `POST /api/restore`), 200-entry in-memory Audit Log (`GET`/`DELETE /api/events`), and `POST /api/radius/coa`.
- **Multi-Interface Selection:** Configurable listen/enforcement interfaces (default `br-lan`) via LuCI.
- **SSL / ACME Certificates:** Built-in custom PEM certificate upload and ACME auto-issuance (`acme.sh` DNS-01 for Cloudflare, ArvanCloud, AWS Route53, DigitalOcean, DuckDNS, or HTTP-01) serving HTTPS on `:8443`.
- **LuCI Menu Location:** `Network -> NetPilot` (`/cgi-bin/luci/admin/network/netpilot`).

---

## 2. Operational Modes & Project Workflow
`netpilot` is designed around **two complementary, non-conflicting operational modes** (plus `hybrid`) that share the same atomic JSON store (`/etc/netpilot/data/*.json`), pure-Go RADIUS/CoA stack, and kernel enforcement layer (`tc` + `nft`/`iptables`). Enabling one mode does not conflict with the other—Mode B builds directly on top of Mode A.

```text
+-------------------------------------------------------------------+
|                   Shared Core (netpilot :8085)                    |
|  - Atomic JSON Store (/etc/netpilot/data/*.json, flock)           |
|  - Multi-Calendar Engine (Gregorian / Jalali / Arabic Hijri)      |
|  - Pure-Go RADIUS/CoA/2FA (off | managed | external)              |
|  - Non-Destructive FreeRADIUS 3 Sync (# BEGIN/END NETPILOT)       |
|  - Kernel Enforcement (tc HTB + nft fallback / PBR kill-switch)   |
+---------------------------------+---------------------------------+
                                  |
         +------------------------+------------------------+
         |                                                 |
         v                                                 v
+----------------------------------+    +----------------------------------+
| Mode A: Quota & Expiry Only      |    | Mode B: Captive Portal + Limits  |
| (No Captive Portal / No Guest)   |    | (Open Wi-Fi / Hotspot + Guest)   |
+----------------------------------+    +----------------------------------+
| - Wi-Fi (WPA2/3) & LAN clients   |    | - Open Wi-Fi (no Wi-Fi password) |
| - Identified by MAC / IP / DUID  |    | - Redirects probes to /portal    |
| - Daily/Weekly/Yearly/Custom     |    | - User / RADIUS / 2FA / Guest    |
|   calendar expiration & quotas   |    | - Inherits all Mode A quotas,    |
| - Guest login stays disabled     |    |   speed limits, & expiry rules   |
+----------------------------------+    +----------------------------------+
```

### Mode A (Default) — Direct Global Quota, Speed & Device Control (`quota_only`, No Captive Portal / No Login)
Use this default mode (`mode='quota_only'`; **Mode A** is default in `/etc/config/netpilot` and listed first in LuCI, followed by `captive_portal`, with `hybrid` last) when clients connect via WPA2/WPA3 Wi-Fi or wired LAN **without** username/password or captive portal splash-page login:
1. **Global Periodic Policy (Replaces Guest Login in Tab 1):** Under **Global Limits & Devices**, set global **Download/Upload (Kbps)**, **Traffic Quota (MB)**, and automatic reset period (**Hourly**, **Daily**, **Weekly**, **Yearly**, or **Unlimited**), plus optional global **Outgoing Interface / Kill Switch** (persisted in `/etc/netpilot/data/config.json` and UCI `netpilot.global`).
2. **Automatic Device Discovery, `dnsmasq` Static Leases & `DUID/IAID` (`internal/devices/devices.go`):** Every 5 seconds (`enforceTick`), `netpilot` reconciles kernel `ip neigh show` (prioritizing `REACHABLE` > `DELAY`/`PROBE` > `STALE` per MAC), `/tmp/dhcp.leases` (including RFC 4361 `ff:<IAID>:<DUID>` client-ids), and OpenWrt UCI DHCP static leases (`uci -q show dhcp` `config host` entries: `name`, `mac`, `ip`, `leasetime`, `duid`, `hostid` IPv6 token, `tag`, `match_tag`). Matching follows **MAC -> DUID/IAID & ClientID -> IP -> Hostname**, ensuring devices keep their identity even when MAC addresses are randomized or dynamic IPs rotate.
3. **Per-Device Overrides, Simple UX & Native DHCP Static Lease Sync (`devices.json` / `/api/devices`):** The LuCI rule dialog keeps basic setup minimal (**Device Name**, **Device IP / MAC / Name**, **Rule**: Exempt / Custom Limit / Global Default / Blocked), while **Advanced Options** expose OpenWrt-aligned **Match Method** (`auto`, `duid`, `mac`, `ip`, `hostname`), **DUID/IAIDs**, **Lease Time**, **IPv6 Token**, **Set/Match Tag**, an optional **Sync as OpenWrt DHCP Static Lease** toggle (managing `dhcp.np_dev_<id>=host` + `dnsmasq reload`), and a native OpenWrt `.cbi-dropdown` outgoing interface selector with firewall zone badges, interface icons, and checkboxes.
4. **Reset Rollover:** When an hourly/daily/weekly/yearly period elapses (or on manual **Reset**), usage counters reset to `0` and any quota-blocked device is automatically unblocked.

### Mode B — Captive Portal + Guest Login + Quota & Speed Limits
Use this mode when providing an **open Wi-Fi network without a Wi-Fi password** (or a guest/public VLAN) where clients must see a captive portal login page before accessing the internet:
1. **Captive Portal Detection & Redirect:** Clients connecting to the selected interface (e.g., `br-lan` or a guest bridge) trigger OS captive portal probes (`/generate_204`, `/hotspot-detect.html`) or visit `/portal` on `:8085` (or `:8443` when TLS is configured).
2. **Authentication Paths on `/portal`:**
   - **Registered / External RADIUS User Login (`/portal/login`):** Client enters `username` and `password` (with optional RFC 2865 `Access-Challenge` 2FA OTP prompt). In local mode, `netpilot` checks `enabled`, expiration timestamp (`expires_at`), traffic quota (`traffic_used_mb < traffic_limit_mb`), and optional MAC binding. External RADIUS sessions (`auth_source="radius"`) survive daemon restarts/reboots via `restoreActiveSessions()`.
   - **Guest Login (`/portal/guest`):** When **Enable Guest Login** is enabled in **Guest Portal**, unauthenticated Wi-Fi users can click **Continue as Guest**. `netpilot` creates/updates a `guest-<ip>` record applying the configured guest Download/Upload Kbps, Traffic Quota (MB), and expiration.
3. **Enforcement on Success:** `netpilot` resolves the client MAC via `ip neigh show <ip>`, records the active session in `/etc/netpilot/data/sessions.json`, adds the MAC to the `nft` `inet netpilot allowed_macs` set (or `iptables` fallback on older kernels), and applies `tc` HTB bandwidth limits (or `nft` fallback) across all configured listen interfaces.

### How Mode A and Mode B Work Together Without Conflict
- **Superset Architecture:** Mode B includes every capability of Mode A (user CRUD, MAC binding, FreeRADIUS sync, `tc` shaping, traffic quotas, and multi-calendar expiration) and adds the HTTP/HTTPS captive portal + guest onboarding layer on top.
- **Flexible Deployment:** Run **Mode A only**, **Mode B**, or a **Hybrid Setup** across interfaces—all managed from **Network -> NetPilot**.

---

## 3. Required OpenWrt Dependencies
Installable via `apk` (OpenWrt 25+) / `opkg` (OpenWrt 22–24), or auto-checked/installed via the **Interfaces & FreeRADIUS** Wizard:
- `luci-base` — LuCI web UI framework (`uhttpd` + `rpcd`)
- `freeradius3`, `freeradius3-mod-files`, `freeradius3-mod-pap`, `freeradius3-mod-chap`, `freeradius3-mod-mschap`, `freeradius3-mod-expiration`, `freeradius3-mod-detail`, `freeradius3-utils` *(add `freeradius3-mod-expr` when using SQL modules `freeradius3-mod-sql-sqlite` / `sql-mysql` / `sql-postgresql` on OpenWrt 25.12)*
- **Optional SQL Companion:** `netpilot-radius-bridge` (~1.5 MB `.ipk`/`.apk`, `Depends: libc`) for FreeRADIUS SQL schema init, doctor checks, export/import, sync, reverse pull, and stale `radacct` reconciliation.
- `tc-tiny`, `kmod-sched-core`, `kmod-sched-act-police` — Traffic control (`tc` HTB download + ingress police upload rate limiting)
- `nftables` (`fw4`, built into OpenWrt 22–25; `iptables` optional fallback) — Prerouting/postrouting quota metering (`np_ul_`/`np_dl_`) & blocking (`np_blk_`), compatible with Passwall / Passwall2 TPROXY & REDIRECT (`mangle - 1` / `dstnat - 1`)
- `libopenssl-legacy` — Required on OpenWrt 23+ for FreeRADIUS 3 OpenSSL 3 TLS legacy provider
- **Optional (for ACME DNS-01/HTTP-01 SSL):** `acme-acmesh` + `acme-acmesh-dnsapi` (`acme` + `acme-dnsapi` on OpenWrt 22)
- **Optional (for Outgoing VPN Tunnels via PBR):** `kmod-wireguard` + `wireguard-tools` (`wg*`), `openvpn-openssl` (`tun*`/`tap*`), or `openconnect` (`vpn-*`/`oc*`) — LuCI provides direct Package Manager quick-install links when creating/editing users or defaults.

---

## 4. FreeRADIUS Modes, Accounting Outbox & `netpilot-radius-bridge`
- **Strict Separation:** NetPilot Core is an edge networking agent (`CGO_ENABLED=0`, zero external deps) and **never** installs packages, edits `/etc/freeradius3/*`, modifies dictionaries, executes `radiusd -C`, or restarts `radiusd`. See [RADIUS-COMPATIBILITY.md](RADIUS-COMPATIBILITY.md) for the exact capability matrix.
- **Core CLI & API:** `netpilot radius <mode|check|outbox|test|coa|disconnect>`, `GET /api/radius/outbox`, `POST /api/radius/test`, `POST /api/radius/coa`, `POST /api/radius/disconnect`, read-only `GET /api/wizard`.
- **Modes (`radius_mode`):**
  - `off` — Pure local JSON store authentication (default).
  - `managed` — Local FreeRADIUS owned by the administrator (optionally assisted through the previewed, explicitly approved `netpilot-radius-bridge wizard`); Core communicates strictly over RADIUS UDP.
  - `external` — Connects to an external FreeRADIUS server (SQLite, MariaDB, PostgreSQL, LDAP, or ISP AAA) without installing `netpilot-radius-bridge`.
- **Persistent Accounting Outbox (`/etc/netpilot/data/`):**
  - `accounting-outbox.json` & `accounting-state.json` persist events **before** UDP transmission with per-session FIFO ordering, bounded exponential backoff (`2s`–`5m`), duplicate `Interim-Update` coalescing, cap `512` events with loud `overflow_count` logging, and `.corrupt.<unix>` preservation.
  - Uses one stable persisted `Acct-Session-Id` across `Start`, `Interim-Update`, and `Stop` (at-least-once UDP semantics with `Event-Timestamp` and `Acct-Delay-Time`).
- **CoA / Disconnect Security:**
  - Strict `Message-Authenticator` enforcement enabled by default (`radius_require_msg_auth='1'`).
  - Source IP/CIDR allowlist (`radius_coa_clients`; defaults to loopback + configured RADIUS server(s)).
  - Strict unambiguous session matching + `PendingCoA` persist → apply `tc`/`nft` → verify → commit → `CoA-ACK` (rolls back and returns RFC 5176 `Error-Cause` `402`/`404`/`503`/`504`/`506` on failure).
- **Optional `netpilot-radius-bridge` CLI:**
  - `doctor [-dir /etc/freeradius3] [-backend files|sqlite|mysql|postgresql]` — read-only check of a **local** FreeRADIUS directory (never remote), backend modules, dictionary attributes, `acct_unique`, and `radiusd -d <dir> -C` (`-fix-dict` rejected).
  - `wizard [-dir /etc/freeradius3] [-backend ...] [-sql-init] [-import-users-sql] [-replace-managed-attrs] [-apply]` — **sole** sanctioned provisioning boundary. Plan-only by default; requires interactive confirmation or `-apply`, captures pre/post-install backups (including on failed package installs) preserving symlinks, UID/GID, full POSIX mode bits, and base64-encoded Linux xattrs (`0600` `metadata.json`), hashes regular files in directory snapshots, records a conservative change journal (`PackageStatus`/`SQLInitStatus`/`SQLUsersStatus`/`UncertainOps`), enforces strict SQL fail-fast flags and `InnoDB` checks, validates via `radiusd -d <dir> -C`, and rolls back modified files on error without deleting package-created defaults or auto-uninstalling packages.
  - `export` (`sql`/`csv`/`authorize` to stdout only; `-out` removed), `import` (`csv` → local `users.json`), `pull` (read-only SQL `SELECT` → local `users.json`), and `reconcile` (read-only stale `radacct` report; `-print-sql` emits manual admin SQL without modifying DB).
  - Direct `sync-files`, `sql-init`, and `sync` (including background SQL watch) are disabled to enforce RADIUS Server ownership.
- **OpenWrt `25.12` SQL Note:** Official `freeradius3-mod-sql` does not pull `freeradius3-mod-expr` automatically, and `freeradius3-common-3.2.10-r2` omits `dictionary.rfc4818` (`Delegated-IPv6-Prefix`). Check locally with `netpilot-radius-bridge doctor -backend sqlite`; add manually or preview via `netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend sqlite`.

> **Security note (Captive Portal / Hybrid):** Pre-authentication forwarding permits DHCPv6 (`UDP 546/547`), DNS (`53`), and DHCPv4 (`67/68`) before login. Run patched OpenWrt **`25.12.5+`** (or legacy **`24.10.8+`**) to mitigate critical `odhcpd` DHCPv6 vulnerabilities (`CVE-2026-53921`, `CVE-2026-62948`).

---

## 5. SSL Certificates & ACME Auto-Issuance
- Exposed in LuCI under **Network -> NetPilot -> Certificates & ACME** (`GET/POST /api/certs`, `POST /api/certs/acme`).
- **ACME DNS-01 / HTTP-01:** Supports **Cloudflare** (`CF_Token`, `CF_Zone_ID`), **ArvanCloud** (`Arvan_Token` via `https://napi.arvancloud.ir/cdn/4.0/domains/{domain}/dns-records` with `Authorization: Apikey <token>`), **AWS Route53**, **DigitalOcean**, **DuckDNS**, and **Standalone HTTP-01** via `acme.sh` (`/usr/lib/acme/client/acme.sh`).
- **Custom / Manual Certificate:** Validates PEM certificate and private key pairs via `crypto/tls.X509KeyPair` and saves them to `/etc/netpilot/certs/portal.crt` and `/etc/netpilot/certs/portal.key`, automatically starting HTTPS on `:8443` (`-tls-listen`).

---

## 6. Multi-Calendar Expiration (Gregorian / Jalali / Arabic Hijri)
- Implemented in `internal/cal/cal.go` using the JDF Jalali converter and Ghamari/Hijri converter.
- `GET /api/time` returns OpenWrt's current system clock in `gregorian`, `jalali`, and `arabic` along with `timezone`.
- Custom expiration dates (`expire_type: "custom"`) in `gregorian`, `jalali`, or `arabic` (`YYYY-MM-DD HH:MM`) are converted using OpenWrt's local timezone (`time.Local`) and stored as UTC `RFC3339`.

---

## 7. Building, Theme Repository & SourceForge Feed Publishing
Copy `netpilot/` into your OpenWrt SDK `package/netpilot/` directory and run:
```bash
make package/netpilot/compile V=s
```
Or use the cross-platform scripts (`scripts/build.sh`, `scripts/build.ps1`, `scripts/build_packages.py`) and `scripts/build_feed.py` (`make release && make feed`).

### Standalone Portal Theme Repository
The default captive portal theme is maintained separately in [`netpilot-theme`](https://github.com/hrbozorg/netpilot-theme) (local default path: `THEME_DIR=../netpilot-theme`). Exported `theme.zip` packages can be uploaded directly in LuCI without rebuilding NetPilot.

### SourceForge FRS Feed Structure
GitHub Actions (`.github/workflows/release.yml`) publishes both GitHub Releases and signed feeds to `frs.sourceforge.net:/home/frs/project/<SF_PROJECT>/` (default `SF_PROJECT=netpilot`):

```text
netpilot.pub                                      # usign/opkg public key
netpilot.pem                                      # apk-tools v3 public key
releases/
  faillogs-21.02/
  faillogs-22.03/
  faillogs-23.05/
  faillogs-24.10/
  faillogs-25.12/
  packages-21.02/<arch>/netpilot/                 # .ipk, Packages, Packages.gz, Packages.sig
  packages-22.03/<arch>/netpilot/
  packages-23.05/<arch>/netpilot/
  packages-24.10/<arch>/netpilot/
  packages-25.12/<arch>/netpilot/                 # .apk, signed packages.adb
snapshots/
  packages/<arch>/netpilot/                       # .apk, signed packages.adb
```
Supported `<arch>` values (33 OpenWrt `DISTRIB_ARCH` targets from 13 static zero-dep Go builds): `x86_64`, `i386_pentium4`, `i386_pentium-mmx`, `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a7`, `arm_cortex-a8_vfpv3`, `arm_cortex-a9`, `arm_cortex-a9_neon`, `arm_cortex-a9_vfpv3-d16`, `arm_cortex-a15_neon-vfpv4`, `arm_cortex-a5_vfpv4`, `arm_arm926ej-s`, `arm_arm1176jzf-s_vfp`, `arm_fa526`, `arm_xscale`, `mips_24kc`, `mips_mips32`, `mipsel_24kc`, `mipsel_24kc_24kf`, `mipsel_74kc`, `mipsel_mips32`, `mips64_octeonplus`, `mips64_mips64r2`, `mips64el_mips64r2`, `powerpc64_e5500`, `riscv64_generic`, `riscv64_riscv64`, `loongarch64_generic`. *(32-bit PowerPC and big-endian `armeb_xscale` are not in standard Go `linux/*` targets.)*

### Direct Feed Installation on OpenWrt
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
- **Auto-Install Script (GitHub Releases):**
  ```sh
  wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh
  # Include optional netpilot-radius-bridge:
  wget -qO- https://raw.githubusercontent.com/hrbozorg/openwrt-netpilot/main/scripts/install.sh | sh -s -- --with-bridge
  ```

### Required GitHub Actions Secrets & Key Generation
| Secret | Purpose |
| :--- | :--- |
| `SF_USER` | SourceForge username for `rsync` over SSH |
| `SF_SSH_KEY` | Private SSH key authorized in your SourceForge account |
| `SF_PROJECT` | SourceForge project unix name (optional, defaults to `netpilot`) |
| `OPKG_SIGN_KEY` | `usign` private key used to generate `Packages.sig` |
| `OPKG_PUB_KEY` | `usign` public key copied to root `netpilot.pub` (or commit `keys/netpilot.pub`) |
| `APK_SIGN_KEY` | EC PEM private key used to sign `.apk` and `packages.adb` (root `netpilot.pem` derived automatically) |

```sh
ssh-keygen -t ed25519 -f sf_deploy_key -N ""
usign -G -p netpilot.pub -s netpilot.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out apk-private.pem
openssl pkey -in apk-private.pem -pubout -out netpilot.pem
```

---

## 8. Troubleshooting LuCI Menu & Browser Access
- If **Network -> NetPilot** does not appear immediately after installation:
  ```sh
  rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/*
  /etc/init.d/rpcd restart
  /etc/init.d/uhttpd restart
  ```
  Then log out and log back in (or open in Incognito / press `Ctrl+Shift+R` with cache disabled) so LuCI refreshes its cached JS view and `sessionStorage` menu tree.
- **GNS3 vs. Real Router:** On a real OpenWrt router, administrators browse LuCI directly at the router's LAN IP (e.g., `http://192.168.1.1/cgi-bin/luci/admin/network/netpilot`) with no GNS3 VM `iptables` port-forwarding required.

## 9. UCI Configuration Interface (`/etc/config/netpilot`)
`netpilot` is fully manageable via OpenWrt's native `uci` CLI, `procd` reload triggers (`service_triggers`), and LuCI:
```sh
uci show netpilot
uci set netpilot.main.enabled='0'              # installs disabled by default; set '1' to activate
uci set netpilot.main.mode='quota_only'        # quota_only | captive_portal | hybrid
uci set netpilot.main.radius_mode='off'           # off | managed | external
uci set netpilot.main.radius_server='127.0.0.1'   # auth server
uci set netpilot.main.radius_acct_server=''       # optional separate acct server
uci set netpilot.main.radius_nas_ip=''            # explicit IPv4 NAS-IP-Address (recommended for remote)
uci set netpilot.main.radius_coa_clients=''       # comma-separated allowed CoA source IPs/CIDRs
uci set netpilot.main.radius_require_msg_auth='1' # strict BlastRADIUS/RFC 5176 protection (default '1')
uci set netpilot.main.radius_acct_on_off='0'      # emit Accounting-On/Off on start/stop ('1' to enable)
uci set netpilot.main.default_outgoing='wg0'   # optional default VPN / multi-WAN outgoing device
uci set netpilot.main.default_kill_switch='1'  # block WAN leak if default_outgoing goes down
uci set netpilot.main.radius_secret='mysecret'
uci add_list netpilot.main.iface='eth0'
uci set netpilot.guest.download_kbps='4096'
uci set netpilot.guest.outgoing_iface='tun0'
uci set netpilot.guest.kill_switch='1'
uci set netpilot.global.enabled='1'
uci set netpilot.global.period='day'            # hour | day | week | year | unlimited
uci set netpilot.global.download_kbps='4096'
uci set netpilot.global.upload_kbps='2048'
uci set netpilot.global.traffic_limit_mb='2000'
uci commit netpilot
/etc/init.d/netpilot reload
```
Changes made from LuCI (`Save UCI Config`, `Save Interfaces`, `Save Guest Config`) are also automatically persisted back to `/etc/config/netpilot` via `uci commit netpilot`.

---

## 10. Outgoing Interface Policy-Based Routing (WireGuard / OpenVPN / OpenConnect / Multi-WAN)
- Implemented in `internal/pbr/pbr.go` with per-user, per-guest, and global default (`default_outgoing` / `default_kill_switch`) selection via LuCI, REST API (`GET /api/interfaces` `outgoing_available`), and UCI.
- **Routing & Firewall Pipeline (`inet netpilot` + `ip rule`):**
  - Uses deterministic `fwmark` range `0x4e500100 + slot` (mask `0xffff0000 == 0x4e500000`, disjoint from Passwall `0x50005731`, Passwall2 `0x50005732`, and Tailscale `0x00ff0000`) and routing tables `201+` (`priority 201+`).
  - `pbr_kill` (`prerouting -175`) and `pbr_mark` (`prerouting -170`) exempt local router (`fib daddr type local`), multicast (`224.0.0.0/4`), broadcast (`255.255.255.255`), and configured LAN subnets (`np_pbr_lan_<cidr>`, inserted dynamically so portal/LuCI/DNS stay reachable even if `br-lan` acquires its IP after daemon startup).
  - `pbr_nat` (`postrouting srcnat - 1`) auto-masquerades traffic leaving the selected tunnel/WAN device, `pbr_mss` (`postrouting 140`) clamps TCP SYN MSS to path MTU, `sysctl rp_filter=2` enables loose reverse-path checks on tunnels, and `np_pbr_fwd` in `inet fw4 forward` permits forwarding even when the VPN interface is not assigned to the `wan` firewall zone.
  - **VPN Kill-Switch (`kill_switch=true`):** Every 5-second enforcer tick monitors interface state (`isDeviceUp`). When the assigned outgoing interface goes down, `netpilot` installs a `blackhole default metric 4096` route in the device table and inserts the `pbr_kill` drop rule *before* removing `pbr_mark` (zero leak window) while preserving local router portal access; when the interface recovers, `pbr_mark` is restored *before* clearing `pbr_kill`.
