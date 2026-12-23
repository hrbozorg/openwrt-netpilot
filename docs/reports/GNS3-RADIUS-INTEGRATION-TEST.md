# NetPilot — Isolated GNS3 RADIUS Integration Test Report

**Date:** 2026-12-23
**Repository:** `https://github.com/hrbozorg/openwrt-netpilot`
**Branch:** `main` (recorded prior to clean repository re-initialization)
**Tested Scope:** NetPilot `v2.0.0` baseline (initial live campaign + `netpilot/Makefile` SDK fix & test-race fixes)
**Product Code Changes Required:** `netpilot/Makefile` fixed for real OpenWrt `25.12.6` SDK static multi-binary packaging (`CGO_ENABLED=0`, explicit `Build/Compile` and `Build/InstallDev`, LF endings, Client-First description); 4 test-only `-race`/cleanup fixes in `cli_test.go`, `client_test.go`, `features_test.go`, `p1_test.go`. Zero runtime Go logic bugs found.

> All credentials, shared secrets, and APK signing keys used in this lab were ephemeral and test-only; secret values are redacted below. Tests ran strictly inside an isolated virtual lab with no links to external/office networks or production infrastructure.

---

## 1. Lab Environment Overview

- **Virtualization:** Isolated GNS3 virtual lab running on a dedicated Linux compute VM (QEMU + Docker).
- **Host Isolation:** No routes matching the RFC 2544 test subnet (`198.18.0.0/16`) existed on the test host, and no pre-existing virtual topologies or physical interfaces were modified.

---

## 2. Exact Isolated Topology

**GNS3 Project:** `NetPilot-RADIUS-Integration` (disposable isolated project).
**Isolation:** Internal GNS3 Ethernet switch (`SW-Isolated`) only. Zero Cloud, NAT, WAN, or physical NIC links.

```text
                       +-------------------------------+
                       |          SW-Isolated          |
                       |   (GNS3 Ethernet Switch L2)   |
                       +-------------------------------+
                         | e0     | e1       | e2     | e3
                         |        |          |        |
          +--------------+   +----+----+ +---+-----+  +--------------+
          |                  |         | |         |                 |
+------------------+ +--------------+ +--------------+ +------------------+
| OpenWrt-NetPilot | | FreeRADIUS-A | | FreeRADIUS-B | |   Linux-Client   |
|  198.18.77.1/24  | |198.18.77.10  | |198.18.77.11  | | 198.18.77.100/24 |
|  QEMU 25.12.6    | | Auth :1812   | |Acct/SQL :1813| | Portal/CoA/HTTP  |
|  (linked clone)  | |custom policy | |CoA radclient | |  artifact host   |
+------------------+ +--------------+ +--------------+ +------------------+
```

---

## 3. Nodes, Software Versions & Addressing

| Node | Type | IP Address | Software / Role |
| :--- | :--- | :--- | :--- |
| `SW-Isolated` | `ethernet_switch` | L2 only | Isolated switch (`e0..e3`) |
| `OpenWrt-NetPilot` | QEMU linked clone (`OpenWrt 25.12.6`) | `198.18.77.1/24` | OpenWrt `25.12.6 r33311-981c978eff`, `x86_64`, `apk-tools 3.0.5`, kernel `6.12.112`, NetPilot `2.0.0-beta.1` (Core + optional Bridge) |
| `FreeRADIUS-A` | Docker (`np-lab-debian:latest`) | `198.18.77.10/24` | Debian Bookworm, `FreeRADIUS Version 3.2.1`, Auth `1812/udp`, custom dict (`Lab-Custom-Tag 3000`), custom `authorize`, OTP `Access-Challenge` policy |
| `FreeRADIUS-B` | Docker (`np-lab-debian:latest`) | `198.18.77.11/24` | Debian Bookworm, `FreeRADIUS Version 3.2.1`, Acct `1813/udp`, SQLite (`radacct`/`radcheck`/`radreply`), `acct_unique`, `radclient` CoA sender |
| `Linux-Client` | Docker (`np-lab-debian:latest`) | `198.18.77.100/24` | Test client (`curl`, `python3`, `radclient`) + local HTTP artifact server (`:8000`) serving `.apk` v3 packages |

---

## 4. Package Deployment Results (`apk-tools 3.0.5`)

Built via `scripts/build_packages.py` + `alpine:edge` Docker `apk mkpkg` with an ephemeral EC P-256 signing key (removed after test):

| Scenario | Status | Evidence |
| :--- | :--- | :--- |
| Build signed `netpilot-2.0.0_beta1-r1-x86_64.apk` (4,419,256 B) | PASS | `build_packages.py` ran `go vet`, `go test` (11/11), `node -c`, and emitted signed `.apk` v3 |
| Build signed `netpilot-radius-bridge-2.0.0_beta1-r1-x86_64.apk` (1,519,158 B) | PASS | Verified binary-only companion package |
| Install Core `.apk` on OpenWrt `25.12.6` (`apk add --no-network`) | PASS | `RC=0`, `OK: 29.8 MiB in 183 packages`, post-install succeeded, default `enabled='0'`, empty `radius_secret` |
| Verify Core operation **without** Bridge installed | PASS | `which netpilot-radius-bridge` → `BRIDGE_ABSENT`; daemon started (`pid 3456`), `nft(inet netpilot)=active`, `Accounting-On` acked |
| Install optional Bridge `.apk` on OpenWrt `25.12.6` | PASS | `RC=0`, `OK: 33.2 MiB in 184 packages`, `netpilot-radius-bridge 2.0.0-beta.1 (linux/amd64)` |
| `tc-tiny` / `kmod-sched-core` live HTB shaping | PASS | Installed signed OpenWrt `25.12.6` `tc-tiny (6.18.0-r2)`, `kmod-sched-core (6.12.112-r1)`, `kmod-sched-act-police (6.12.112-r1)`, `kmod-ifb (6.12.112-r1)` via local offline mirror; `netpilot status` reported `[OK] tc-tiny (/sbin/tc)` and created `qdisc htb 1: dev br-lan`, `class htb 1:4d64 rate 6Mbit ceil 6Mbit`, and ingress `police 0x1 rate 2Mbit` for active session `np-3` (`otpuser`) |
| OpenWrt `25.12.6` SDK `make package/netpilot/compile` + live install | PASS | After fixing `netpilot/Makefile`, SDK built `netpilot-2.0.0-r1.apk` (`4.0M`, Core only, statically linked `netpilot 2.0.0`) and `netpilot-radius-bridge-2.0.0-r1.apk` (`1.3M`, Bridge only, statically linked `netpilot-radius-bridge 2.0.0`); upgraded cleanly on `OpenWrt-NetPilot` via `apk add --allow-untrusted` |

---

## 5. Phase 4 — Real RADIUS Authentication Results

NetPilot configured in `radius_mode='external'`, `radius_server='198.18.77.10'`, `radius_acct_server='198.18.77.11'`, `radius_nas_id='np-gns3-nas1'`, `radius_nas_ip='198.18.77.1'`, `radius_require_msg_auth='1'`.

| Scenario | Status | Actual Output / Evidence |
| :--- | :--- | :--- |
| Server omitting `Message-Authenticator` (Debian `3.2.1` default, pre-BlastRADIUS) | PASS | Rejected strictly: `RADIUS auth failed: missing Message-Authenticator in radius response (strict mode)` (`RC=1`) — NetPilot strict mode was **not** weakened |
| Valid credentials (`vipuser`: WISPr, ChilliSpot + 64-bit Gigawords 5 GiB, `Session-Timeout`, `Idle-Timeout`, `Filter-Id`, VLAN, `Reply-Message`) | PASS | `ACCEPTED down=10000kbps up=4000kbps limit_bytes=5242880000 session_timeout=3600s idle_timeout=600s filter_id="wg-test"` (`RC=0`) |
| Valid credentials, no optional policy attributes (`plainuser`) | PASS | `ACCEPTED down=0kbps up=0kbps limit_bytes=0 ...` + `[INFO] No optional policy reply attributes ... This does not identify which server module is installed` (`RC=0`) |
| Unknown custom enterprise attribute (`unknownattruser`, `Lab-Custom-Tag 3000`) | PASS | `ACCEPTED down=5000kbps ...` (`RC=0`), ignored cleanly with no parse error |
| Invalid password (`vipuser`) | PASS | `REJECTED (Welcome VIP User)` (`RC=1`) |
| Wrong shared secret | PASS | `RADIUS auth failed: read udp 198.18.77.1:53775->198.18.77.10:1812: i/o timeout` (`RC=1`) |
| Real 2-step `Access-Challenge` OTP captive portal login (`otpuser` → `123456`) | PASS | `STEP1: 303 /portal/login?challenge=...` → HTML OTP form (`challenge_token`, `otp`) → `STEP2: 303 /portal/status?ok=Connected`; session `3 \| otpuser \| radius \| 6000/2000` active |
| Separate Auth (`198.18.77.10:1812`) & Acct (`198.18.77.11:1813`) servers | PASS | Auth packets observed only on `FreeRADIUS-A`; Acct packets observed only on `FreeRADIUS-B` |
| `netpilot radius check` local-scope reporting | PASS | Printed `Scope: This checks LOCAL client settings and outbox state only. Remote RADIUS server modules, SQL drivers, and dictionaries cannot be inspected via standard RADIUS.` |

*(After verifying strict rejection of missing `Message-Authenticator`, `update reply { &Message-Authenticator := 0x00 }` was added on `FreeRADIUS-A` per standard BlastRADIUS mitigation for pre-3.2.5 FreeRADIUS.)*

---

## 6. Phase 5 — Accounting & Outbox Outage Recovery Results

| Scenario | Status | Actual Output / Evidence |
| :--- | :--- | :--- |
| `Accounting-On` at startup (`radius_acct_on_off='1'`) | PASS | `acked=1`, `Last Accounting-On: 2026-12-22T23:22:33Z`, packet verified in `FreeRADIUS-B` pcap |
| Real portal login `Accounting-Start` (`vipuser`) | PASS | `FreeRADIUS-B` SQLite `radacct`: row `2 \| vipuser \| np-1 \| 198.18.77.1 \| 198.18.77.100 \| 1797981834` |
| Stable `Acct-Session-Id` & `NAS-IP-Address` across Start → Stop | PASS | `np-1` and `198.18.77.1` matched across `sessions.json` and `radacct` |
| `Acct-Terminate-Cause` on CoA Disconnect (`np-1`) | PASS | `radacct`: `1797981848 \| Admin-Reset` |
| `Acct-Terminate-Cause` on portal logout (`np-2`) | PASS | `radacct`: `1797981862 \| User-Request` |
| Outbox retention during `FreeRADIUS-B` outage | PASS | Before: `Pending: 0/512, enqueued=5, acked=5`. Stopped `FreeRADIUS-B` + logged out `np-2` → `Pending: 1/512, enqueued=6, acked=5, retries=1` (`connection refused`) |
| Outbox survival across real NetPilot daemon restart | PASS | Restarted `/etc/init.d/netpilot` while `FreeRADIUS-B` was down → `Pending: 3/512, enqueued=8, acked=5` (`Stop np-2`, `Accounting-Off`, `Accounting-On` all survived) |
| Automatic recovery delivery after `FreeRADIUS-B` returned | PASS | `Pending: 0/512, enqueued=8, acked=8, retries=5, overflow=0`; `radacct` recorded row `3 \| vipuser \| np-2 \| 1797981856 \| 1797981862 \| User-Request` |
| `Interim-Update` live tick | SKIPPED | 60s interim interval not waited out during short interactive run (unit-tested in `outbox_test.go`) |
| Full OpenWrt VM cold reboot during outage | SKIPPED | Tested daemon restart (`/etc/init.d/netpilot restart`) against persistent `/etc/netpilot/data/` JSON outbox; full QEMU reboot not executed in this pass |

---

## 7. Phase 6 — RFC 5176 CoA & Disconnect Results

CoA listener bound to `198.18.77.1:3799` with `radius_coa_clients='198.18.77.11'`.

| Scenario | Status | Actual Response |
| :--- | :--- | :--- |
| Valid `CoA-Request` (`12M/5M` + `Session-Timeout=1800`, `FreeRADIUS-B` `198.18.77.11`) | PASS | `Received CoA-ACK Id 174` (38 B, valid `Message-Authenticator`) |
| Unknown `Acct-Session-Id` (`nonexistent-sid`) | PASS | `Received CoA-NAK Id 135`, `Error-Cause = Session-Context-Not-Found` (`503`), `Reply-Message = "no matching active session"` |
| Conflicting duplicate `Session-Timeout` (`900` & `1200`) | PASS | `Received CoA-NAK Id 152`, `Error-Cause = Invalid-Request` (`404`), `Reply-Message = "conflicting Session-Timeout attributes"` |
| Malformed Vendor-Specific attribute (`len < 6`) | PASS | `code=45 (CoA-NAK) id=99`, `Error-Cause=404`, `Reply-Message="malformed Vendor-Specific attribute"`, 16 B `Message-Authenticator` |
| Wrong shared secret | PASS | Silently dropped (`No reply from server`) |
| Missing `Message-Authenticator` (strict mode) | PASS | Silently dropped (`No reply from server`) |
| Unauthorized source IP (`Linux-Client` `198.18.77.100`) | PASS | Silently dropped (`No reply from server`) |
| Valid `Disconnect-Request` (`vipuser`, `np-1`) | PASS | `Received Disconnect-ACK Id 82`; session removed, `radacct` updated with `Admin-Reset` |
| Ambiguous multi-session match live | SKIPPED | Single `Linux-Client` host IP (`198.18.77.100`) tested; multi-session ambiguity unit-tested in `radius_reliability_test.go` |
| Live `tc` HTB rule mutation after CoA | PASS | Sent RFC 5176 `CoA-Request` (`12M/5M`) from `FreeRADIUS-B` (`198.18.77.11`) for active session `np-3` (`otpuser`) → `Received CoA-ACK Id 18` (`38 B`, valid `Message-Authenticator`). Live `br-lan` rules updated immediately: `class htb 1:4d64` changed `6Mbit → 12Mbit`, ingress `police` changed `2Mbit (0x1) → 5Mbit (0x2)`, and `netpilot session list` updated `6000/2000 → 12000/5000` |

---

## 8. Phase 7 — Client-First Ownership Verification

Before/after SHA-256 hashes of every file under `/etc/freeradius/3.0`, daemon PIDs, and `radcheck`/`radreply` contents after running NetPilot startup, restart, `status`, `radius check`, `radius test`, portal logins, OTP `Access-Challenge`, local user CRUD (`add`/`passwd`/`disable`/`enable`/`del`), CoA/Disconnect, Outbox outage/recovery, and Bridge read-only/disabled commands:

| Target | Status | Before | After |
| :--- | :--- | :--- | :--- |
| `FreeRADIUS-A` `/etc/freeradius/3.0` tree hash | PASS | `23a1b88a618c505d42c6bc4097973dc39f611c3e37c234484f9afe4f779c2746` | **Exact match** (`pid 427` → `427`) |
| `FreeRADIUS-B` `/etc/freeradius/3.0` tree hash | PASS | `45ecd3479af3c5675528ade6f7ca852d19f5d707461743a37a0b20ce9506563e` | **Exact match** (`pid 413` → `530`, restarted *only* by Phase 5 outage test) |
| `FreeRADIUS-B` `radcheck` & `radreply` (`sqlalice`) | PASS | `<redacted password>`, `Admin Custom Welcome`, VLAN `200`, `Session-Timeout=7200`, `WISPr-Down=8000000` | **Exact match** (zero rows modified) |
| Local user CRUD (`add`/`passwd`/`disable`/`enable`/`del`) | PASS | Printed Client-First ownership notice; **zero** `sync-files` suggestions | Verified |
| `doctor` (read-only) | PASS | `RC=0`; explicitly stated LOCAL directory inspection only | Verified |
| `doctor -fix-dict` | PASS | Rejected (`RC=2`): `doctor is strictly read-only; -fix-dict is not permitted.` | Verified |
| `sync-files` direct | PASS | Disabled (`RC=1`), zero files modified | Verified |
| `sql-init` direct | PASS | Disabled (`RC=1`), zero schema modified | Verified |
| `sync` direct | PASS | Disabled (`RC=1`), zero SQL writes | Verified |
| `export -format authorize -out ...` | PASS | Rejected (`RC=2`): `flag provided but not defined: -out` | Verified |
| `reconcile -dialect sqlite -print-sql` | PASS | `RC=0`, printed manual SQL with read-only note | Verified |

*(Protocol-driven `radacct` updates from `Accounting-Start`/`Stop`/`On`/`Off` arrived naturally on `FreeRADIUS-B`. Stock FreeRADIUS `Accounting-On` also closed pre-existing row `stale-sid-001` as expected server-side RFC 2866 behavior.)*

---

## 9. Phase 8 — Disposable Wizard Live Integration Results

Executed **strictly** against disposable directory `/tmp/disp-fr` on `OpenWrt-NetPilot` (seeded with `client custom_ap`, `custom_user`, and `sites-enabled/default.apk-new`).

| Scenario | Status | Actual Output / Evidence |
| :--- | :--- | :--- |
| Wizard plan-only / interactive decline (`[y/N]`) | PASS | Printed full 4-item plan; `Declined. No files, packages, databases, or services were modified.` (`RC=0`) |
| Wizard `-apply` (fenced blocks, custom config preservation) | PASS | Preserved `client custom_ap { ipaddr = <test-ip> }`, `custom_user Cleartext-Password := "<redacted>"`, and `default.apk-new`; created timestamped backup directory under `/tmp/disp-fr/` |
| Wizard truthful skipped validation when `radiusd` absent | PASS | Printed `Validation SKIPPED (radiusd binary not found locally). Config applied to /tmp/disp-fr without local validation.` |
| Live Wizard rollback with real `apk add freeradius3` | PASS | On clean OpenWrt (`ls /etc/freeradius3` → absent, `freeradius3` not installed), ran `PATH=/tmp/fake-bin:$PATH netpilot-radius-bridge wizard -install -apply -dir /etc/freeradius3 -secret '<redacted>'` with failing `radiusd -d /etc/freeradius3 -C` stub. Wizard installed real signed `freeradius3-mod-pap` + `freeradius3-mod-files` via `apk`, caught validation failure (`RC=1`), preserved package-created defaults (`clients.conf` 12788 B, `dictionary` 1420 B, `sites-enabled/default` 39425 B, `mods-config/files/authorize` 6594 B), retained both `pre-install/` and `post-install/` backups, and truthfully reported irreversible package install (`could not be auto-rolled back`) |

---

## 10. Packet Capture Evidence (Retained Inside Lab Nodes, Not Committed)

- **`FreeRADIUS-A:/tmp/phase45-auth.pcap`** (`10` packets):
  - `198.18.77.1.60318 > 198.18.77.10.1812: RADIUS, Access-Request (1), id: 0x88 length: 110`
  - `198.18.77.10.1812 > 198.18.77.1.60318: RADIUS, Access-Accept (2), id: 0x88 length: 142`
  - `198.18.77.1.41405 > 198.18.77.10.1812: RADIUS, Access-Request (1), id: 0x37 length: 110`
  - `198.18.77.10.1812 > 198.18.77.1.41405: RADIUS, Access-Challenge (11), id: 0x37 length: 64`
- **`FreeRADIUS-B:/tmp/phase56-acct-coa.pcap`** (flushed header captured `Accounting-Request (4)` id `0x79` → `Accounting-Response (5)` id `0x79`; `radclient` logged full CoA/Disconnect packet dumps with IDs `174`, `135`, `152`, `115`, `48`, `82`, `109` and `Message-Authenticator` values).

---

## 11. Follow-up Verification (OpenWrt SDK, Live SQL Databases & Full Race Detector)

- **OpenWrt `25.12.6` `x86_64` SDK (`openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64`):**
  - Initial SDK inspection uncovered 3 real `netpilot/Makefile` defects:
    1. `GO_PKG_CGO:=0` was ignored because OpenWrt's `golang-package.mk` line 211 hardcodes `CGO_ENABLED=1`, producing dynamically linked binaries.
    2. `GO_PKG_BUILD_BIN_DIR` (derived from `GO_HOST_TARGET_DIFFERENT`) failed same-arch builds with `Error: No binaries were built`.
    3. Default `Build/InstallDev` referenced `.go_work/build/src/netpilot` when `Build/Configure` was overridden.
  - Fixed with explicit `CGO_ENABLED=0` `Build/Compile`, overridden `Build/InstallDev`, LF line endings, and Client-First Bridge description.
  - Verified extracted APK contents via SDK `apk extract`:
    - `netpilot-2.0.0-r1.apk` (`4.0M`): `/etc/config/netpilot`, `/etc/init.d/netpilot`, `/usr/bin/netpilot`, LuCI menu/ACL/view, `/lib/apk/packages/netpilot.*` (no `netpilot-radius-bridge`). `file`: `ELF 64-bit LSB executable, x86-64, statically linked, stripped` (`netpilot 2.0.0 (linux/amd64)`).
    - `netpilot-radius-bridge-2.0.0-r1.apk` (`1.3M`): `/usr/bin/netpilot-radius-bridge`, `/lib/apk/packages/netpilot-radius-bridge.list` (no `netpilot`). `file`: `ELF 64-bit LSB executable, x86-64, statically linked, stripped` (`netpilot-radius-bridge 2.0.0 (linux/amd64)`).
  - Note: SDK `make package/netpilot/compile` via full top-level tree required `feeds/base` (`lua`/`ucode`) headers for `lucihttp`, so final verification invoked `make -r -w -C package/netpilot BUILD_SUBDIR=package/netpilot TOPDIR=/sdk clean prepare compile install` after compiling `golang-bootstrap` and `golang/host`.
- **Live SQL Verification (Docker ephemeral containers):**
  - **MariaDB `11.8.10-MariaDB`** (`mysql` dialect): **PASS** — default `export -format sql` emits zero `DELETE` statements; `-replace-managed-attrs` updated NetPilot attributes (including `ChilliSpot-Max-Total-Gigawords = 1`) while preserving custom admin `Reply-Message` and `Tunnel-Private-Group-Id = 110`; `reconcile -print-sql` emitted read-only note; `radacct` stayed unmodified (`open_count=1`).
  - **PostgreSQL `17.12`** (`postgresql` dialect): **PASS** — identical results (`Reply-Message`, `Tunnel-Private-Group-Id = 220`, `radacct` `open_count=1`).
- **Full-Repo Race Detector (`golang:1.24`):**
  - Fixed 4 pre-existing test-only `-race`/async `TempDir` cleanup issues (`cli_test.go`, `client_test.go`, `features_test.go`, `p1_test.go`).
  - `go test -race -count=1 ./...` exited **`0`** across all 11 packages.

---

## 12. Summary Counts & Remaining Risks

- **PASS:** `35` live GNS3 scenarios (+ OpenWrt `25.12.6` SDK multi-binary `.apk`, MariaDB `11.8.10`, PostgreSQL `17.12`, and full-repo `go test -race -count=1 ./...`)
- **FAIL:** `0` scenarios
- **BLOCKED:** `0` scenarios
- **SKIPPED:** `3` scenarios (60s `Interim-Update` live tick, cold QEMU reboot during outage, multi-IP ambiguous CoA match — covered by unit tests)
