# NetPilot RADIUS Compatibility Matrix

This document accurately tracks NetPilot's RADIUS, accounting, dynamic authorization (CoA/Disconnect), and backend integration support based on actual implementation and reproducible tests.

## Architecture Separation

```text
+-----------------------------------+       RADIUS (UDP)        +-------------------+       SQL / Files / LDAP       +--------------+
|          NetPilot Core            |  <--------------------->  |    FreeRADIUS 3   |  <-------------------------->  | SQL Backend  |
|  (edge networking agent, no deps) |  1812/1813/3799 (strict)  |    (AAA engine)   |   (optional; outside Core)     | (SQLite,     |
+-----------------------------------+                           +-------------------+                                |  MariaDB,    |
                  ^                                                       ^                                          |  PostgreSQL) |
                  | (reads/writes JSON store only when run)               | (optional admin/schema/sync)             +--------------+
                  +-------------------------+  +--------------------------+
                                            |  |
                                 +-------------------------+
                                 | netpilot-radius-bridge  |
                                 | (optional admin helper) |
                                 +-------------------------+
```

- **NetPilot Core** is independently runnable with zero external Go dependencies (`CGO_ENABLED=0`). It never installs FreeRADIUS, edits `/etc/freeradius3/*`, modifies dictionaries, initializes SQL schemas, or restarts `radiusd`.
- **`netpilot-radius-bridge`** is an optional companion CLI. Outside the explicitly previewed and approved `wizard` workflow (plan-only by default, backup, journal, validate, rollback), **every command is read-only toward the RADIUS Server**: `doctor` (local directory only), `reconcile` (read-only stale `radacct` report; `-print-sql` for manual SQL), `pull` (read-only SQL `SELECT` → local `users.json`), `export` (stdout only), and `import` (local `users.json`). Direct `sync-files`, `sql-init`, and `sync` (including background SQL watch) are disabled.
- **Runtime RADIUS packet exchange does NOT depend on the bridge.** `radius_mode = external` works without installing `netpilot-radius-bridge`.

## Capability Matrix

### 1. Core RADIUS Authentication (RFC 2865 / RFC 3579)

| Capability | Status | Notes / Verification |
| :--- | :--- | :--- |
| PAP `Access-Request` (`User-Name`, `User-Password`, `NAS-Identifier`, `NAS-IP-Address`, `Framed-IP-Address`, `Calling-Station-Id`) | **Fully implemented and tested** | Pure-Go unit tests (`client_test.go`, `security_test.go`) and prior OpenWrt 25.12.6 FreeRADIUS SQLite/MariaDB/PostgreSQL E2E tests. |
| `Message-Authenticator` generation & strict verification (BlastRADIUS hardening) | **Fully implemented and tested** | Enabled by default (`radius_require_msg_auth='1'`). Rejects missing/invalid `Message-Authenticator` on `Access-Accept`/`Reject`/`Challenge`; explicit opt-out via `radius_require_msg_auth='0'`. |
| `Response Authenticator` validation | **Fully implemented and tested** | MD5 verification using `hmac.Equal` on all auth, acct, and CoA/Disconnect responses. |
| Deterministic `NAS-IP-Address` resolution | **Fully implemented and tested** | Explicit `radius_nas_ip` or outbound IPv4 socket detection; refuses silent `127.0.0.1` fallback for remote servers. |
| Separate Auth & Accounting servers/ports (`radius_server`, `radius_acct_server`, `radius_auth_port`, `radius_acct_port`) | **Implemented (unit-tested)** | Supported in UCI, CLI, API, and LuCI; separate dual-host live lab run pending. |
| `Access-Challenge` / 2FA OTP (`State` attr 24) | **Implemented, unit-tested (live pending)** | One-time 5-minute challenge token, XSS-escaped OTP form, unit-tested in `p1_test.go`; live OTP server test pending. |
| `Filter-Id` (attr 11) PBR interface override | **Implemented, unit-tested (`Access-Accept` only)** | Parsed from `Access-Accept` at initial login for outgoing interface selection. **Not implemented on incoming `CoA-Request`.** |
| CHAP / MS-CHAPv2 / EAP | **Not supported** | Out of scope for NetPilot Core PAP portal login. |
| RadSec (RADIUS over TLS) | **Not supported** | Planned only as a potential future phase. |

### 2. RADIUS Accounting (RFC 2866 / RFC 2869)

| Capability | Status | Notes / Verification |
| :--- | :--- | :--- |
| `Accounting-Start` / `Interim-Update` / `Stop` | **Implemented, unit-tested (v2.0.0 live-tested)** | Stable persisted `Acct-Session-Id` reused across `Start`, `Interim-Update`, and `Stop`. All termination paths (`handlePortalLogout`, CoA Disconnect, admin disconnect, user disable/delete, expiry/quota/idle/keepalive, CLI `session kick`) route through the crash-safe `PendingStop` journal. |
| Crash-safe `PendingStop` intent (`sessions.json`) | **Implemented, unit-tested (live pending)** | Persisted BEFORE session deactivation and live teardown; immune to session pruning; cleared ONLY after `Accounting-Stop` is durably persisted in the Outbox with deterministic `EventID` (`stop-<sid>-<id>`). Reconciled on startup and every enforcer tick (`radius_reliability_test.go`). |
| Persistent Accounting Outbox (`accounting-outbox.json`, `accounting-state.json`, `accounting-txn.json`, `accounting-txn.quarantine.json`) | **Implemented, unit-tested (live pending)** | Write-ahead journal (`accounting-txn.json`) with POSIX parent-directory `fsync` after journal rename, after target materialization, and after journal removal, reporting exact `CommitStage` (`not_committed`, `txn_renamed_dirsync_uncertain` with `IsDurable()=false`, `txn_durable_targets_incomplete`, `targets_durable_cleanup_incomplete`, `finalized`). Commits `accounting-txn.quarantine.json` (written, file-fsynced, renamed, dir-fsynced) **before** moving corrupt `accounting-txn.json` to `.corrupt.*` so subsequent opens, `EnqueueContext()`, `/api/radius/outbox` (`503`, `quarantined: true`, no `pending_count`), and `/api/backup` (`409 Conflict`) never fall back to stale files. Uses deadline-aware `db.WithDirLockContext` (cap-1 channel mutex + non-blocking Unix `flock`; Windows uses intra-process locking only), `NewAccountingOutboxContext`, `SendAccountingEventContext`, and `ResolveNASIPv4StrictContext` (cancellable lock waits and subprocesses with `ctx.Err()` checks between recoverable stages; synchronous filesystem syscalls `MkdirAll`/`ReadFile`/`Write`/`Rename`/`fsync`/dir `fsync` are not forcibly cancellable once entered). Supports `EnqueueBatch`, lock-free UDP delivery, exact `ev.ID` reconciliation, bounded queue (`512` events default), strict per-session and `_nas_` FIFO ordering (older pending `Accounting-On`/`Accounting-Off` events are never bypassed and keep persisted `NextRetryAt` backoff), bounded exponential backoff (`2s`–`5m`), and collision-safe `.corrupt.<unix>.<seq>` backups. |
| Delivery guarantee | **At-least-once (UDP)** | Exactly-once is not mathematically guaranteed over UDP; `Event-Timestamp` (attr 55), `Acct-Delay-Time` (attr 41), and stable `Acct-Session-Id` enable server-side deduplication and reconciliation. |
| 64-bit `Gigawords` (`TotalBytes = Gigawords * 4294967296 + Octets`) | **Fully implemented and tested** | Verified >4 GiB in `outbox_test.go` and `client_test.go`. Direction follows RFC 2866 NAS perspective: `Input` = client upload (`bytesOut`), `Output` = client download (`bytesIn`). |
| `Acct-Terminate-Cause` on `Stop` | **Fully implemented and tested** | Sends `Admin-Reset` (6), `Session-Timeout` (5), `Idle-Timeout` (4), `Lost-Carrier` (2). |
| `Accounting-On` (7) / `Accounting-Off` (8) | **Implemented, not fully tested live** | Opt-in via `radius_acct_on_off='1'`; unit-tested over loopback UDP (`security_test.go`). Live FreeRADIUS SQL verification pending. |
| `Acct-Interim-Interval` (attr 85) | **Implemented (unit-tested)** | Parsed from `Access-Accept` and applied per session in the enforcer loop. |
| Outbox diagnostics (`netpilot radius outbox`, `GET /api/radius/outbox`) | **Fully implemented and tested** | Reports `available`, pending count, max capacity, acked/retry/overflow/corrupt counters, `deferred_count`, `deferred_dropped` (evicted `Interim-Update`s + rejected events), `init_error`, timestamps, and last error. Returns HTTP `503` JSON when the Outbox is unavailable (untracked direct UDP fallback is disabled). |

### 3. Dynamic Authorization: CoA & Disconnect (RFC 3576 / RFC 5176)

| Capability | Status | Notes / Verification |
| :--- | :--- | :--- |
| Strict `Message-Authenticator` on CoA/Disconnect | **Fully implemented and tested** | Required by default on incoming requests and responses (`security_test.go`). |
| CoA source IP/CIDR allowlist (`radius_coa_clients`) | **Fully implemented and tested** | Defaults to loopback + configured `radius_server`/`radius_acct_server`; unauthorized sources are dropped and logged (`security_test.go`). |
| Strict session matching (no ambiguous fallback) | **Implemented, unit-tested (live pending)** | Validates `NAS-Identifier`/`NAS-IP-Address` (fails closed with `Error-Cause=506` if configured `NAS-IP-Address` cannot be verified), requires ALL supplied selectors to match, rejects conflicting duplicate identifiers/policy attrs and malformed lengths (`404`), rejects ambiguous multi-session matches (`404`), returns `402` when selectors/policy attrs are missing (`radius_reliability_test.go`, `security_test.go`). |
| ACK-only-after-persist-and-enforce with rollback | **Implemented, unit-tested (live pending)** | Persists `PendingCoA` before applying `tc`/`nft`, rolls back & returns `CoA-NAK (Error-Cause=506)` if apply or commit fails, clears interrupted `PendingCoA` on restart (`radius_reliability_test.go`). |
| `WISPr-Bandwidth-Max-Up/Down`, `ChilliSpot-Max-Total-Octets/Gigawords`, `MikroTik-Rate-Limit`, `MikroTik-Total-Limit/Gigawords`, `Session-Timeout`, `Idle-Timeout` | **Partially / mostly supported (unit-tested; v2.0.0 live-tested)** | Rejects conflicting duplicate policy attrs, conflicting ChilliSpot vs MikroTik quotas, invalid attribute lengths, truncated VSA sub-TLVs, and invalid `MikroTik-Rate-Limit` strings (`0/0` unlimited accepted) with `CoA-NAK (Error-Cause=404)`. **`Filter-Id` is NOT supported on CoA** (supported on `Access-Accept` only). Full vendor-specific MikroTik/Cisco/Juniper interop has not been certified. |

### 4. Optional `netpilot-radius-bridge` Companion

| Capability | Status | Notes / Verification |
| :--- | :--- | :--- |
| `doctor [-backend files\|sqlite\|mysql\|postgresql]` | **Implemented, unit-tested (read-only)** | Inspects a **local** FreeRADIUS directory only (never remote). Rejects `-fix-dict` (`exit 2`). Uses Bridge-specific `ResolveBridgeDependencies` (excludes NetPilot Core packages), checks dictionary attrs, `acct_unique`, and `radiusd -d <dir> -C` (`boundary_test.go`, `bridge_test.go`). |
| `wizard [-dir ...] [-backend ...] [-sql-init] [-import-users-sql] [-replace-managed-attrs] [-apply]` | **Implemented, unit-tested (live re-test pending)** | **Sole** sanctioned mutation boundary. Plan-only by default (detects SQL user collisions & custom attrs; skips colliding users unless `-replace-managed-attrs`, which scopes updates strictly to NetPilot-managed attributes). Two-phase pre/post-install backups (including on failed package runs) preserve user files, package-created defaults, symlinks, UID/GID, full POSIX mode bits, and Linux xattrs (base64-encoded in `0600` `metadata.json`). Directory snapshots hash regular files with SHA-256 to catch same-size edits and changes outside the four backed-up paths. Validates the actual `-d <dir> -C` target (`ValidationSkipped=true`, `ValidationOK=false` when `radiusd` is absent). Uses strict SQL fail-fast flags (`sqlite3 -bail -batch`, `psql -X -w -v ON_ERROR_STOP=1`, `mariadb`/`mysql --batch`), requires `InnoDB` for MariaDB/MySQL atomic claims, splits `SQLInitStatus` and `SQLUsersStatus`, and conservatively treats package updates/failures as non-reversible (`PackageStatus`, `UncertainOps`, `FilesRolledBack`, `FullRollback`, `IrreversibleOps`). |
| `sync-files`, `sql-init`, `sync` (direct) | **Disabled by design** | Return non-zero with clear explanation pointing to preview-first `wizard` (or read-only stdout `export -format sql`). No background SQL watch loop exists (`boundary_test.go`). |
| `export` (stdout only: `sql`/`csv`/`authorize`), `import` (`csv` → local store), `pull` (read-only SQL `SELECT` → local store), `reconcile` (read-only stale `radacct` report) | **Implemented, unit-tested** | `export` rejects `-out` so it cannot overwrite RADIUS files or symlink targets; default SQL export emits no `DELETE`. `reconcile` never runs `UPDATE radacct`; pass `-print-sql` to print manual SQL for the RADIUS server admin (`boundary_test.go`, `bridge_test.go`). |

### 5. Operator Recovery Procedure (Outbox Quarantine & PBR Recovery)

NetPilot intentionally refuses automatic self-healing when durability metadata is corrupt or ambiguous so it never overwrites the only valid accounting records or leaves pre-existing router sysctls unrecoverable.

#### A. Accounting Outbox Quarantine (`accounting-txn.quarantine.json` & `.corrupt.*`)

1. **Why the daemon refuses to resume:** Whenever `accounting-txn.json` is empty, truncated, invalid JSON, unsupported version, or counter-inconsistent, NetPilot writes and directory-fsyncs `accounting-txn.quarantine.json` *before* renaming the corrupt journal to `accounting-txn.json.corrupt.<unix>[.<seq>]`. This prevents subsequent restarts from silently falling back to stale `accounting-outbox.json` / `accounting-state.json`. While quarantined, `GET /api/radius/outbox` returns HTTP `503` (`quarantined: true`) and `GET /api/backup` returns HTTP `409 Conflict`.
2. **Stop the daemon and back up all evidence first:**
   ```sh
   /etc/init.d/netpilot stop
   cp -a /etc/netpilot/data /root/netpilot-data-backup-$(date +%s)
   ```
   Back up `accounting-txn.quarantine.json`, `accounting-txn.json` (if still present), all `accounting-txn.json.corrupt.*` files, `accounting-outbox.json`, and `accounting-state.json`.
3. **Inspect the preserved journal and quarantine marker:**
   - Read `accounting-txn.quarantine.json` to see the exact failure reason and preserved `backup_file`.
   - Compare the `generation` and `state.total_enqueued` / `state.total_acked` values in `accounting-state.json` against the preserved journal (if readable).
   - If the journal is valid JSON from a higher generation (e.g. only rejected for an unrelated issue), prefer recovering that higher generation's `events` and `state`.
   - If the journal is truncated or unreadable, check your RADIUS server's `radacct` records for the affected window so you can decide whether any `Start` / `Stop` / `Interim-Update` events are missing before trusting the older `accounting-outbox.json` / `accounting-state.json`.
4. **Restore a validated snapshot:**
   - Ensure `accounting-outbox.json` is a valid JSON array of `AccountingEvent` objects and `accounting-state.json` has `version: 1`, `total_enqueued >= total_acked + len(events)`, and matching `next_seq_by_session` values.
   - Move the inspected `accounting-txn.json` / `.corrupt.*` evidence into your backup directory (do not delete until verified).
   - **Do NOT blindly delete `accounting-txn.quarantine.json` to bypass an error.** Only remove `accounting-txn.quarantine.json` after you have validated the restored snapshot files.
5. **Restart and verify health:**
   ```sh
   /etc/init.d/netpilot start
   netpilot radius outbox
   ```
   Confirm `available: true`, no `quarantined` flag, expected `pending_count` / `total_acked`, and normal accounting delivery to your RADIUS server.

#### B. PBR, TC & DHCP Option 114 Recovery Records

- **PBR (`pbr-recovery.json`):** NetPilot persists `rules_active`, stable interface-to-table mappings (`dev_tables`), NetPilot-owned `route_tables` (`201`–`290`, excluding Linux reserved tables `253` `default`, `254` `main`, and `255` `local`), and pre-NetPilot `orig_rp_filter` values atomically in `<data_dir>/pbr-recovery.json` (default `/etc/netpilot/data/pbr-recovery.json`, mode `0600`) **before** changing kernel `rp_filter` sysctls, creating PBR chains/rules, or adding blackhole/policy routes. Interface names are validated against Linux `IFNAMSIZ-1` (15 chars) and safe characters (allowing `br-lan`, `eth0.2160`, `wg0`, `pppoe-wan`, rejecting path/control chars). Allocation skips reserved tables `253`/`254`/`255`, never caches invalid or unpersisted slots, and restores `dev_tables` across restarts regardless of client processing order. Marker persistence failures abort route application before any mutation. During cleanup, recorded table IDs are retried even if their policy rules were already deleted, and the file is removed only after every rule, table flush, and `rp_filter` restore succeeds.
- **TC (`tc-recovery.json`):** Tracks **independent** root and ingress ownership plus per-purpose allocations (`default_root_class`, `ip_root_class`, `ip_root_filter`, `ip_ingress_filter`, `root_service_prios`, `ing_service_prios`, `root_lan_bypass`, `ing_lan_bypass`). Validates interface names against Linux `IFNAMSIZ-1` and safe characters. Before adding a qdisc, class, or filter, NetPilot inspects existing kernel objects, refuses foreign qdiscs or colliding `1:999` classes, allocates collision-free class IDs and filter priorities (independent for root vs ingress, with explicit exhaustion errors and no preemptive `filter del`), persists selected IDs before applying kernel updates, and deletes only durably owned NetPilot artifacts during updates, removals, and cleanup. An entire qdisc is removed only when durably owned and zero unrelated classes/filters remain. Legacy `ifaces`-only entries without explicit direction ownership are treated as ambiguous and never blindly deleted.
- **DHCP Option 114 (`dhcp-option114-pending.json`):** Persists `reload_pending: true` before `uci commit dhcp` so a failed or canceled `/etc/init.d/dnsmasq reload` is retried on the next cleanup attempt even when UCI already matches (`changed == false`).
- If any recovery record is reported corrupt: back it up (`cp -a /etc/netpilot/data/*-recovery*.json /root/`), inspect kernel/UCI state manually (`sysctl net.ipv4.conf.<dev>.rp_filter`, `ip rule show`, `ip route show table 201`, `tc qdisc show`, `uci get dhcp.lan.dhcp_option`), restore any remaining NetPilot-owned entries, and only then remove the corrupt record.

### 6. Known OpenWrt 25.12 FreeRADIUS SQL Quirks

- `freeradius3-mod-sql` does not automatically pull `freeradius3-mod-expr` (needed by stock `queries.conf` `%{tolower:...}`).
- `freeradius3-common` (`3.2.10-r2`) omits `dictionary.rfc4818` (`Delegated-IPv6-Prefix`); `netpilot-radius-bridge doctor` reports it read-only, and administrators may add it manually or preview the change via `netpilot-radius-bridge wizard`.
- Enable `acct_unique` in `sites-enabled/default` when using SQL accounting so `radacct.acctuniqueid` does not collide on concurrent sessions.
- `sqlite/schema.sql` omits `IF NOT EXISTS` on `CREATE INDEX`; inside `wizard -backend sqlite -sql-init`, re-import is skipped when `radcheck` already exists.
