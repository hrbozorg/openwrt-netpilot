# AGENTS.md — NetPilot for OpenWrt

High-signal operating manual for AI coding agents (Claude Code, Cursor, Codex, etc.). Keep changes minimal, preserve all invariants below, and verify against official upstream docs before modifying version-sensitive code.

> [!CAUTION]
> **CRITICAL — DEVELOPER PRIVACY & NO-LEAK POLICY (READ FIRST):**
> Never write, copy, paste, or commit ANY developer/workstation/private-lab information into repository files (docs, test reports, README, source code, comments, fixtures, tests, or Git commit messages):
> - **NO local filesystem paths** (`C:\...`, `D:\...`, `/home/<user>/...`, `/Users/<user>/...`, tool install paths). Use `<repo-root>`, `<sdk-dir>`, or `<path>`.
> - **NO personal host/network identifiers** (LAN/Host-Only IPs, adapter names, real MAC addresses, VM/hypervisor/project UUIDs, host RAM/disk/kernel fingerprints, or unrelated local project/VM names). Use RFC 5737 / RFC 2544 / locally-administered placeholder values (`198.18.x.x`, `02:aa:bb:cc:dd:xx`, `<host>`).
> - **NO credentials, keys, tokens, or passwords** — not even ephemeral/test-only secrets from local labs. Always write `<redacted>`.
> - **NO personal email addresses** in commit authors when a GitHub `noreply` address is configured.
> - **BEFORE every commit**, scan `git diff --cached` for leaked paths, IPs, MACs, UUIDs, private keys, tokens, and secrets. If any leak is found, STOP and sanitize it before committing or pushing.

---

## 1. Hard Guardrails

- **MUST NOT** modify `../netpilot-theme` (if it happens to exist on the machine) or assume any contributor has it locally.
  - *Why:* `netpilot-theme` is an external, optional repo. Default portal templates are compiled directly into `netpilot/internal/portal/theme.go` (`builtinPortalTemplates`).
- **MUST NOT** introduce external Go dependencies into NetPilot Core without explicit architectural approval.
- **MUST NOT** introduce `CGO` into the core binary (`CGO_ENABLED=0` static pure-Go stdlib binary).
- **MUST NOT** add mandatory database services (SQLite, MySQL, MariaDB, PostgreSQL) to the OpenWrt router.
- **MUST NOT** make NetPilot Core depend on `netpilot-radius-bridge` for runtime operation.
- **MUST NOT** move SQL drivers or FreeRADIUS server administration (`apk`/`opkg` installs, `/etc/freeradius3/*` edits, dictionaries, schema init, migrations, `radiusd` restarts) into NetPilot Core.
- **MUST NOT** mutate, regenerate, synchronize, or repair any RADIUS Server configuration, dictionary, SQL schema, `radcheck`/`radreply` user record, `radacct` accounting row, package, or `radiusd` service outside the explicitly previewed and approved `netpilot-radius-bridge wizard` workflow.
  - *Hard rule:* **NetPilot is a RADIUS Client / NAS. The user owns their RADIUS Server.** Outside the Wizard, NetPilot is strictly read-only toward RADIUS Server config and databases (no auto-sync, no background SQL watch loop, no `doctor -fix-dict`, no direct `sync-files`/`sql-init`/`sync`, no `reconcile` UPDATEs).
  - Wizard changes require: read-only plan preview, explicit approval (interactive confirmation or `-apply`), file backups with preserved permissions, change journal, config preservation outside NetPilot-owned blocks, validation (`radiusd -C`), and rollback on failure.
  - Missing server capabilities generate clear warnings and documentation based on observable protocol behavior — never claim remote module detection from local file checks.
- **MUST NOT** introduce heavy runtime services (Python, Node, PHP, Java, brokers, central controllers) solely for convenience.
- **MUST NOT** break existing UCI configuration compatibility without an explicit migration strategy.
- **MUST NOT** silently discard session or accounting data (use the persistent Accounting Outbox and log errors loudly).
- **MUST NOT** claim ISP-grade, RFC, or vendor compatibility without reproducible tests.
- **MUST NOT** modify live router firewall rules, commit secrets/keys/passwords, push directly to `main`/`master`, or run `git push --force` / `git reset --hard` unless explicitly authorized.
- **MUST NOT** commit personal/workstation-specific information into code, comments, docs, test reports, or commit messages (e.g., local drive/home paths like `C:\...`, `D:\...`, `/home/<user>/...`; real LAN/Host-Only IPs, adapter names, MAC addresses, VM/project UUIDs, host disk/RAM fingerprints; unrelated project names; or even ephemeral/test passwords and secrets — always use `<redacted>` or neutral placeholders).
- **MUST NOT** hardcode listening ports (`8085`, `8443`), router IPs, `127.0.0.1` as a remote NAS-IP fallback, or credentials; read config from UCI (`uci.Load` → `main.go` flags).
- **MUST** keep `netpilot.main.enabled='0'` in default config so installs never hijack traffic unexpectedly.
- **MUST** keep LF line endings on `scripts/build.sh`, `netpilot/files/etc/init.d/netpilot`, and embedded `postinst`/`prerm` scripts.
- **SHOULD** keep `README.md` concise; put deep specs in `docs/`. Put obsolete scratch artifacts in `.trush/` (gitignored).
- *Architectural principle:* **NetPilot Core is an edge networking agent, not a database platform or a FreeRADIUS administration framework.** The lightweight architecture takes precedence over convenience.

---

## 1A. Mandatory Engineering, Documentation & Git Workflow

### Pre-Change Checklist (Before Editing Code)
1. Read `AGENTS.md`.
2. Inspect Git status and current branch (`git status --short --branch`, `git branch --show-current`, `git remote -v`, `git log -5 --oneline`).
3. Preserve any uncommitted user work — never run `git clean`, `git reset --hard`, or blind `git stash`.
4. Identify affected components and read the relevant source code and tests in full.
5. Identify relevant documentation files.
6. Establish actual current behavior from source code (never assume docs are up to date).
7. Formulate a concise implementation plan.

### Post-Change Checklist (Before Reporting Done)
1. Format source code (`gofmt`).
2. Run relevant unit tests (`go test -count=1 ./...`).
3. Run integration tests where lab infrastructure/tools are available; honestly report unavailable tests.
4. Run static analysis (`go vet ./...`, `node -c app.js`, `py_compile`, `sh -n`).
5. Verify package builds (`CGO_ENABLED=0` cross-builds, binary size check).
6. Review security implications (authenticators, `Message-Authenticator`, source IP allowlists, secret handling, XSS/injection).
7. Review memory, flash-write, and performance implications.
8. Update all relevant documentation in the same branch/change.
9. Update `CHANGELOG.md` (under `## [Unreleased]` unless explicitly releasing).
10. Review the complete Git diff (`git diff`, `git diff --cached`).
11. Verify unrelated files have not been modified and no secrets, personal paths/host details, or scratch files are staged (scan `git diff --cached`).
12. Report test results, binary/memory metrics, and outstanding limitations honestly.

### Mandatory Documentation Maintenance
Whenever a change alters behavior, architecture, config/UCI, CLI commands, API endpoints, package dependencies, installation steps, compatibility, security, or performance, **inspect this list and update every relevant file in the same change**:
- `README.md`
- `CHANGELOG.md`
- `docs/architecture-and-setup.md`
- `docs/RADIUS-COMPATIBILITY.md`
- `docs/DEVELOPMENT_PHILOSOPHY.md`
- `docs/README.md`
- CLI / API / UCI / RADIUS / Bridge references
- Installation & upgrade guides, troubleshooting docs
- Package manifests (`netpilot/Makefile`, `scripts/build_packages.py`, `scripts/build_feed.py`)
- Build scripts, `.github/workflows/release.yml`, and config templates (`netpilot/files/etc/config/netpilot`)

Verify for every completed task: (1) README reflects actual architecture; (2) install commands are accurate; (3) config examples are valid; (4) API & CLI references match code; (5) `CHANGELOG.md` describes actual changes; (6) versions & dependencies are consistent; (7) obsolete references are removed; (8) documentation links are valid.

### CHANGELOG Policy (Keep a Changelog)
- Use sections: `Added`, `Changed`, `Fixed`, `Security`, `Removed`, `Deprecated`.
- Record work-in-progress changes under `## [Unreleased]`. Only create a released version heading when explicitly performing a release.
- Never claim support, compatibility, test results, performance figures, or architectures that were not actually implemented and verified.

### Version Consistency
Keep version declarations synchronized across Go `main.version`, `Makefile`, `netpilot/Makefile`, `scripts/build_packages.py`, `scripts/build_feed.py`, `scripts/build.{sh,ps1}`, `scripts/install.sh`, `.github/workflows/release.yml`, and docs. Do not arbitrarily bump the project version for routine development changes.

### Git Branching & Commit Policy (Model A: Short Branches → `main`)
- **`main`** is the single protected integration/release branch (`protect-main` ruleset: no deletion, no force-push, PR required with 1 approval + `@hrbozorg` `CODEOWNERS` review + dismiss stale reviews + last-push approval + resolved review threads + CI `check`). Never commit or push development changes directly to `main`.
- No permanent `dev` branch is used; contributors work on forks or short-lived component branches and submit Pull Requests targeting `main`.
- **`refs/tags/v*`** release tags are protected (`protect-release-tags` ruleset: admin-only deletion, update, and force-push).
- Follow short, clean component-based branch names (sing-box style):
  - Prefer **one lowercase word** (max two short words joined with `-` when necessary), ideally under 20 characters.
  - Name branches after the main development area, **not** the full task description: e.g. `radius`, `bridge`, `accounting`, `coa`, `portal`, `docs`, `ci`, `testing`, `network`, `security`, `fix`.
  - Avoid verbose prefixes (`feat/`, `feature/`, `refactor/`), task descriptions, commit messages, timestamps, or generic names (`agent-1`, `agent-work`, `temporary-work`).
  - Before creating a branch, check local and remote branches; never overwrite, delete, or reuse another agent's active branch without verifying its status.
- Stage files explicitly and review `git diff --cached` before every commit.
- Use Conventional Commits (`feat(radius): ...`, `fix(radius): ...`, `refactor(bridge): ...`, `docs: ...`, `ci: ...`, `test(radius): ...`).
- Push only the short branch (`git push -u origin <branch>`); open a PR targeting `main`, and never merge automatically.

---

## 2. Single Source of Truth (SSOT)

| Concern | Authoritative File(s) | Precedence / Notes |
| :--- | :--- | :--- |
| **Runtime config & defaults** | `netpilot/files/etc/config/netpilot` → `internal/uci/uci.go` → `cmd/netpilot/main.go` | `init.d/netpilot` passes UCI as CLI flags; on startup `main.go` syncs UCI `guest` & `global` into the JSON store (preserving `PeriodResetAt` if `Period` matches). |
| **Persistent state & schema** | `internal/db/db.go` + `internal/db/features.go` | Atomic JSON file store (`/etc/netpilot/data/*.json`, mapped from legacy `.db` paths via `ResolveStoreDir`) with `flock`, `Reload()`, and debounced 60s telemetry flush. |
| **Admin auth** | `internal/portal/auth.go` + `ratelimit.go` | Checks OpenWrt `ubus call session access` (`scope: uci, object: netpilot, function: write`) with 30s cache and per-IP brute-force throttling (10 fails / 5m → `429`); unit tests inject `AuthSessionFn`/`AuthLoginFn` or `DisableAuth`. |
| **Quota, block & shaping enforcement** | `internal/tc/tc.go` + `internal/tc/local_policy.go` | Single owner of `inet netpilot` metering/blocking chains, `wg_*` / `local_nets*` sets, and `tc` HTB/ingress rules. |
| **Per-client VPN/WAN PBR & kill-switch** | `internal/pbr/pbr.go` | Single owner of `fwmark` slots, routing tables `201+`, `pbr_*` chains, `fw4` forward accept rule, and Passwall bypass rules. |
| **Device identity & DHCP leases** | `internal/devices/devices.go` | Reconciles `ip neigh`, `/tmp/dhcp.leases`, and UCI `config host` (`MAC → DUID/IAID & ClientID → IP → Hostname`). |
| **HTTP/HTTPS portal & API surface** | `internal/portal/{portal,features,radius_handlers,backup,challenge,events,ratelimit,theme}.go` | Owns `/portal*`, `/captive-api` (RFC 8908), probe paths, `/api/radius/*` (incl. `/outbox`), `/api/backup`, `/api/restore`, `/api/events`, and read-only `GET /api/wizard`. |
| **Built-in portal templates** | `internal/portal/theme.go` | Embedded fallback HTML/CSS/JS; runtime overrides live in `theme_dir` (`/etc/netpilot/theme`) via uploaded `theme.zip`. |
| **LuCI UI** | `files/www/luci-static/resources/view/netpilot/app.js` | Native OpenWrt single-file JS view; menu in `files/usr/share/luci/menu.d/`, ACL in `files/usr/share/rpcd/acl.d/`. |
| **Pure-Go RADIUS, Outbox & CoA (Core)** | `internal/radius/{radius,client,outbox,coa}.go` | RFC 2865/2866/3579/5176 client (strict `Message-Authenticator` default, `ResolveNASIPv4Strict`, `Accounting-On`/`Off`), persistent `accounting-outbox.json`/`accounting-state.json`, source-allowlisted CoA listener, and read-only host probes (`OpenWrtMajor`, `PkgManager`, `CheckConflicts`, `CheckDependencies`). **Never** modifies `/etc/freeradius3/*` or restarts `radiusd`. |
| **Optional FreeRADIUS Admin & SQL Bridge** | `cmd/netpilot-radius-bridge/{main,ops,phase2,sqlgen,freeradius_admin}.go` | Separate zero-dep binary (`netpilot-radius-bridge`). Read-only diagnostics/queries (`doctor`, `reconcile`, `export`, `import` local, `pull` read-only SELECT). Direct `sync-files`/`sql-init`/`sync` are disabled; the explicitly approved `wizard` (plan-only by default, backup + journal + validate + rollback) is the sole sanctioned mutation boundary. |
| **Packaging & feeds** | `netpilot/Makefile`, `scripts/build_packages.py`, `scripts/build_feed.py`, `.github/workflows/release.yml` | Root `Makefile` and `scripts/build.{sh,ps1}` are thin wrappers only. |
| **Go toolchain & deps** | `netpilot/go.mod` | Go `1.24`, **zero external dependencies** (pure Go stdlib). |

---

## 3. Hot vs Safe-to-Edit Files

| Tier | Files | Rule |
| :--- | :--- | :--- |
| **HOT (high blast radius)** | `internal/tc/{tc,local_policy}.go`, `internal/pbr/pbr.go`, `internal/portal/portal.go` (~2.5k lines), `internal/portal/{auth,radius_handlers,backup,challenge}.go`, `internal/db/{db,features}.go`, `internal/uci/uci.go`, `files/.../app.js`, `files/etc/init.d/netpilot`, `.github/workflows/release.yml` | Read full surrounding context before editing. Make surgical edits; never refactor unrelated code. Check hook priorities, comments, and cross-table invariants. |
| **MODERATE** | `internal/devices/devices.go`, `internal/radius/radius.go`, `internal/portal/theme.go`, `scripts/build_{packages,feed}.py`, `netpilot/Makefile` | Keep cross-version OpenWrt behavior and CLI flags backward-compatible. |
| **SAFE / ISOLATED** | `internal/cal/`, `internal/certs/`, `docs/`, `README.md`, `CHANGELOG.md`, `Makefile`, `scripts/build.{sh,ps1}`, `*_test.go` | Safe to edit independently; still run matching checks. |

---

## 4. Non-Negotiable Invariants (and Consequences of Breaking Them)

| Invariant | Exact Rule | Consequence if Broken |
| :--- | :--- | :--- |
| **Disjoint `fwmark` & routing tables** | `markPrefix = 0x4e500000 + slot` (`slot` `1..90`), `pbr_mark` uses masked `meta mark set meta mark & 0x0000ff00 | fwmark`, `ip rule` uses `0xffff00ff`, `fw4`/`passwall` match `0xffff0000 == 0x4e500000`, tables `201+` (`pbr.go`). Avoid Passwall (`0x50005731/2`), `mwan3` (`0x3f00`), and Tailscale (`0x00ff0000`). | Packets collide with Passwall/`mwan3`/Tailscale policy routing → silent VPN leaks, routing loops, or broken remote access. |
| **Passwall FakeIP never local** | `198.18.0.0/15` MUST NOT be added to `@local_nets` or LAN exemptions (`local_policy.go`). | All proxied Internet traffic bypasses quota metering and stays unblocked after quota expires. |
| **Zero-leak kill-switch order** | On tunnel down: add `blackhole default metric 4096` and `pbr_kill` drop rule **before** deleting `pbr_mark`. On recovery: restore `pbr_mark` **before** removing `pbr_kill`. | Brief clearnet leak window exposes client IP over WAN during tunnel flaps. |
| **Local reachability in PBR** | Keep `np_pbr_local`, `np_pbr_mcast`, `np_pbr_bcast`, and `np_pbr_lan_<cidr>` inserted at the **top** of `pbr_kill` and `pbr_mark` (use `nft insert`, not `add`). | Clients lose access to `/portal`, DNS, and LuCI—especially if `br-lan` gets its IP after daemon startup. |
| **Default over-quota policy** | `tc.DefaultLocalTrafficPolicy()` MUST keep `BlockLANAfterQuota=false`, `AllowSambaAfterQuota=true`, `AllowNFSAfterQuota=true`, `CountLANTraffic=false`. | Quota expiry breaks local file transfers (Samba ports `445/139/138/137`, NFS `2049/111`) and burns Internet quota on LAN traffic. |
| **Feed signature semantics** | `opkg`: sign **uncompressed** `Packages` (`usign -S -m Packages -s <key> -x Packages.sig`). `apk` (25.12): `apk mkndx --sign-key <priv.pem> --output packages.adb *.apk`. | OpenWrt clients reject the entire feed with signature verification errors. |
| **LuCI `E()` helper safety** | MUST flatten arrays passed to `E()` (never nested arrays as text/URL children). | LuCI renders comma-joined garbage URLs (historically broke `libopenssl-legacy` link). |
| **Rule comment tags** | Preserve exact `nft` comment prefixes: `np_dl_<ip>`, `np_ul_<ip>`, `np_uplim_<ip>_<bps>`, `np_dnlim_<ip>_<bps>`, `np_blkm_<mac>`, `np_pbr_<ip>`, `np_pbr_<ip>_v6`, `np_pbr_fwd`, `np_pbr_bypass_pw`. | Counter regexes (`ReadClientBytes`) return `0`, token buckets reset every tick, and cleanup leaks orphaned firewall rules. |
| **Architecture support** | 13 Go targets (`amd64`, `386`, `arm64`, `armv7`, `armv7sf`, `armv5`, `mips`, `mipsle`, `mips64`, `mips64le`, `ppc64`, `riscv64`, `loong64`) mapped to 33 OpenWrt `DISTRIB_ARCH` feeds in `scripts/build_packages.py` & `scripts/build_feed.py`. Use `GOMIPS=softfloat`/`GOMIPS64=softfloat`. | 32-bit PowerPC (`powerpc_464fp`, `powerpc_8548`) and `armeb_xscale` are not supported by standard Go `linux/*`. |

---

## 5. Critical Networking Pipeline & Coexistence

All `netpilot` chains live in `table inet netpilot`. Packet flow ordering is load-bearing:

```text
PREROUTING (ingress from client)
  -200  netpilot.blocked        drop over-quota / blocked clients (after local/Samba/NFS/WG exemptions)
  -190  netpilot.accounting_ul  ip saddr <ip> counter comment "np_ul_<ip>"   (MUST be before Passwall!)
  -180  netpilot.up_limit       nft upload limit fallback when tc ingress police unavailable
  -175  netpilot.pbr_kill       local/LAN return rules at top; drop client IPv4 & IPv6 on VPN kill-switch
  -170  netpilot.pbr_mark       local/LAN return rules at top; masked fwmark `meta mark & 0x0000ff00 | (0x4e500000+slot)`
  -151  passwall/passwall2      mangle/TPROXY — netpilot inserts top `return` for `np_pbr_bypass_pw`
  -101  passwall/passwall2      dstnat/REDIRECT — same `np_pbr_bypass_pw` return

FORWARD
  inet fw4 forward              netpilot inserts `np_pbr_fwd` accept for mark 0x4e500000/0xffff0000
                                (*Why:* VPN tunnel interfaces are often outside the `wan` firewall zone)

POSTROUTING (egress to client / WAN / tunnel)
  srcnat-1  netpilot.pbr_nat    masquerade out selected tunnel/WAN device
  140       netpilot.pbr_mss    TCP SYN MSS clamp to path MTU
  145       netpilot.down_limit nft download limit fallback when tc HTB unavailable (before quota accounting)
  150       netpilot.accounting_dl  ip daddr <ip> counter comment "np_dl_<ip>"
```

- **Why `-200` / `-190` beat Passwall (`-151` / `-101`):** TPROXY/REDIRECT and local SOCKS proxies (e.g., Tor `127.0.0.1:9050` or OpenVPN-over-Tor `tun0`) intercept packets at `-151`/`-101`. Counting/blocking before `-151` guarantees proxied traffic is metered and enforced accurately.
- **Why `rp_filter=2`:** Set per tunnel device (`net.ipv4.conf.<dev>.rp_filter=2`) so asymmetric return packets over VPN/multi-WAN tunnels are not dropped by strict RPF.
- **IPv6 leak prevention:** When `kill_switch=true` and `isTunnelDevice(dev)` (and MAC is known), `pbr_kill` drops non-local IPv6 by `ether saddr` so IPv6 cannot bypass an IPv4 VPN tunnel.
- **`tc` local bypass:** `ensureTCLocalBypass` (egress `parent 1:`, prio `10+`) and `ensureTCIngressLocalBypass` (ingress `parent ffff:`, prio `10+`) exempt Samba/NFS ports (`445,139,138,137,2049,111`) from rate limits.
- **Tailscale:** Uses `0x00ff0000` mark; keep NetPilot mark/mask disjoint and do not flush foreign tables.

---

## 6. OpenWrt 22.03 → 25.x Multi-Version Patterns & Upstream Research

### Mandatory Pre-Change Upstream Checks
Before editing networking, packaging, Go, or LuCI code, verify current official docs/release notes for the area you touch:
- OpenWrt releases/packages/APK & Security Policy: https://openwrt.org/releases/start · https://openwrt.org/docs/guide-user/additional-software/apk · https://openwrt.org/docs/guide-developer/security *(only `main`/`SNAPSHOT` + one stable release receive security fixes; check release notes and GitHub Security Advisories, as wiki advisories are discontinued and not every fix receives a CVE)*
- Kernel / `nftables` / `fw4` / `tc`: https://wiki.nftables.org/ · https://man7.org/linux/man-pages/
- Go toolchain (zero external deps): https://go.dev/doc/devel/release
- LuCI JS API: https://openwrt.github.io/luci/jsapi/ · https://github.com/openwrt/luci
- `dnsmasq` / RFC 8908 / 8910: https://thekelleys.org.uk/dnsmasq/doc.html · https://datatracker.ietf.org/doc/html/rfc8908 · https://datatracker.ietf.org/doc/html/rfc8910
- Passwall / Passwall2 / Tailscale / `acme.sh`: verify `fwmark`/hook priority changes on GitHub before altering coexistence logic.

### Existing Compatibility Patterns (Reuse, Do Not Fork)
- **Package manager:** Call `radius.PkgManager()` (`"apk"` on OpenWrt 25+, `"opkg"` on 22–24). Never hardcode `opkg` or `apk`.
- **Version checks:** Use `radius.OpenWrtMajor()` (e.g., `acme` on OpenWrt `22` vs `acme-acmesh` on `23+`; `libopenssl-legacy` required on `23+` for FreeRADIUS 3 + OpenSSL 3).
- **Firewall fallback:** Prefer `nft`; keep `iptables` fallback where already present (`AllowClient`/`BlockClient`). Notice `ensurePreroutingChain` migrates legacy `hook forward` chains safely.
- **Shaping fallback:** Try `tc` HTB + ingress `police`; if ingress police fails (e.g., missing `kmod-sched-act-police`), fall back to `nft` `up_limit` chain.
- **APK build:** OpenWrt 25.x requires `apk-tools` v3 (`apk mkpkg`/`apk mkndx`), built in CI via `alpine:edge` Docker container using `scripts/build_packages.py --format apk --skip-compile` and `scripts/build_feed.py --only apk`.

---

## 7. JSON Store Evolution & Error / Logging Conventions

### Store Evolution (`internal/db/`)
- **MUST** keep JSON struct changes strictly additive and backward-compatible (`omitempty` for optional new fields) so existing `/etc/netpilot/data/*.json` files load cleanly without migration loss.
- **MUST** keep `allowedStoreFiles` in `internal/portal/backup.go` synchronized whenever a new store JSON file is added to `loadAllLocked()` (`db.go`) or `internal/radius/outbox.go`.
- Preserve atomic temp-file write + `Sync()` + `Rename()` + `flock` (`lock_unix.go`) conventions and debounced 60s telemetry flushing.
- Guard `global_config` / `guest_config` changes in both `internal/uci/uci.go` and `main.go` startup sync so UCI and `config.json` do not drift.

### Error Handling & Logging
- **Daemon stdout/stderr:** `procd` captures both (`stdout 1`, `stderr 1`). Use stdlib `log.Printf("netpilot <subsystem>: ...", ...)` (e.g., `netpilot pbr: ...`). Reserve `log.Fatalf` strictly for unrecoverable startup errors in `main.go`.
- **Subprocess errors (`nft`, `ip`, `tc`):** Use `CombinedOutput()` on mutating commands that return errors and wrap with `%w` plus trimmed output (`fmt.Errorf("nft ...: %w (%s)", err, strings.TrimSpace(string(out)))`). Only ignore errors (`_ = ...Run()`) for idempotent cleanup/optional probes (`del`, missing binary, duplicate chain).
- **HTTP/API errors:** Always return JSON via `writeJSON(w, status, map[string]string{"error": ...})` on `/api/*`. Use `s.renderPortalError(...)` on `/portal/*`. Never leak stack traces, keys, or passwords.
- **No silent policy downgrade:** If a security-critical rule (`pbr_kill`, `blocked`) fails to apply, return/log the error loudly rather than pretending enforcement succeeded.

---

## 8. Preferred Order of Operations by Area

| Area | Step-by-Step Sequence |
| :--- | :--- |
| **Networking (`tc` / `pbr` / `local_policy`)** | 1. Verify upstream `nft`/`fw4`/Passwall priorities → 2. Check invariants in §4–§5 → 3. Edit Go enforcement + preserve comment prefixes → 4. Update/add `*_test.go` (command/rule logic & edge cases) → 5. Document what needs live router validation. |
| **FreeRADIUS / Packages (`radius`)** | 1. Check OpenWrt 22 vs 23+ vs 25+ pkg names (`apk`/`opkg`) → 2. Update `radius.go` + wizard hints in `app.js` (flat `E()` arrays!) → 3. Keep `netpilot/Makefile` deps aligned → 4. Run `go test ./internal/radius/...` + `node -c`. |
| **Portal / Auth / Theme (`portal`, `db`)** | 1. If schema changes, follow §7 additive migration first → 2. Update `db/` → 3. Update `portal/` handlers + keep `requireAdmin(...)` on all `/api/*` mutation/read routes → 4. Keep built-in templates in `theme.go` self-contained (do NOT assume `../netpilot-theme`) → 5. Update `app.js` + `portal_test.go`/`features_test.go`. |
| **Packaging / Feeds / CI (`scripts/`, `.github/`)** | 1. Keep `build_packages.py` & `build_feed.py` as SSOT (don't duplicate inline Python in YAML) → 2. Check `release.yml` YAML structure/indentation & key cleanup (`if: always()`) → 3. Run `py_compile` (remove `scripts/__pycache__`) + dry-run `build_feed.py --only opkg` → 4. Verify `build.sh` stays LF. |

---

## 9. Testing Matrix: Off-Device vs Real Hardware

### Must Run Off-Device (Before Reporting Done)
```sh
# Go vet + all unit tests (from netpilot/)
go vet ./...
go test -count=1 ./...

# LuCI JS syntax check
node -c netpilot/files/www/luci-static/resources/view/netpilot/app.js

# Shortcut when GNU make is available
make check

# When editing scripts/
python3 -m py_compile scripts/build_packages.py scripts/build_feed.py
# Delete scripts/__pycache__/ afterward to keep git status clean
```
- Validate `.github/workflows/release.yml` with `yaml.safe_load` when PyYAML is available (otherwise run a structural indentation/tab/quote check and explicitly note no YAML parser was installed).
- Keep unit tests hermetic using existing seams (`Server.AuthSessionFn`, `Server.AuthLoginFn`, `Server.RadiusClientFn`, `Server.RadiusChallengeFn`, `Server.SystemInfoFn`, `Server.DisableAuth`, temp JSON store dirs).

### Can Only Be Verified on Real OpenWrt Hardware (Call Out Explicitly)
- `nft` hook interaction with live `fw4`, **Passwall / Passwall2** TPROXY/REDIRECT, **Tor** (`127.0.0.1:9050`), and **Tailscale**
- `tc` HTB + ingress `police` throughput shaping vs `nft up_limit` fallback on real NICs/bridges/VLANs
- VPN PBR failover & zero-leak IPv4/IPv6 kill-switch (`wg0`, `tun0`, `vpn-oc0`) + `rp_filter=2`
- Real `dnsmasq` lease rollover / randomized MAC / `DUID/IAID` matching & DHCP Option 114 (`RFC 8910`)
- Live `freeradius3` auth/accounting/CoA (`RFC 3576`) & `libopenssl-legacy` loading
- Live LuCI rendering (Light/Dark theme, `ubus` ACL/session cookies, cache invalidation via `rpcd`/`uhttpd`)
- `opkg` / `apk` install/upgrade/remove lifecycle & signed SourceForge feed verification

### Required Agent Final Summary
Every code-change summary MUST concisely report:
1. **Files changed** and why (grouped logically, noting any invariant or multi-version rule touched).
2. **Upstream docs/versions verified** (when touching version-sensitive OpenWrt/kernel/Go/packaging behavior).
3. **Verification actually run** (exact commands + pass/fail; never claim skipped checks passed).
4. **Pending hardware checks** (anything from the real-hardware list above that could not be exercised off-device).

---

## 10. Contribution Workflow

- **Self-contained clone:** Contributors only need `openwrt-netpilot` (Go `1.24+`, Python 3; Node optional for `node -c`). `../netpilot-theme` is **optional** (`THEME_DIR` overrides only if someone builds custom themes).
- **Secrets not required for PRs:** `.github/workflows/release.yml` skips SourceForge deployment gracefully when `SF_USER`/`SF_SSH_KEY` are unset. Never hardcode or ask contributors to commit `OPKG_SIGN_KEY`, `APK_SIGN_KEY`, or `SF_SSH_KEY`.
- **Keep diffs tight:** One logical change per PR/task. Match existing Go formatting (`gofmt`) and 2-space YAML / tab-indented UCI & shell conventions.
- **Feed/release changes:** Update `README.md` and `docs/architecture-and-setup.md` together if feed URLs, secrets, or supported architectures change.
