#!/usr/bin/env python3
"""Cross-platform NetPilot packager for Windows, Linux, and macOS.

Builds:
  - .tar.gz  universal OpenWrt overlay archive (OpenWrt 22/23/24/25)
  - .ipk     OpenWrt opkg package (OpenWrt 22/23/24)
  - .apk     OpenWrt apk-tools v3 package (OpenWrt 25+) when `apk mkpkg` or --sdk is available
  - SHA256SUMS.txt checksums for GitHub Releases & SourceForge
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ARCH_MAP = {
    "amd64": ("amd64", "", "linux-amd64", ["x86_64"]),
    "386": ("386", "", "linux-386", ["i386_pentium4", "i386_pentium-mmx"]),
    "arm64": ("arm64", "", "linux-arm64", [
        "aarch64_generic",
        "aarch64_cortex-a53",
        "aarch64_cortex-a72",
        "aarch64_cortex-a76",
    ]),
    "armv7": ("arm", "7", "linux-armv7", [
        "arm_cortex-a7_neon-vfpv4",
        "arm_cortex-a7_vfpv4",
        "arm_cortex-a8_vfpv3",
        "arm_cortex-a9_neon",
        "arm_cortex-a9_vfpv3-d16",
        "arm_cortex-a15_neon-vfpv4",
        "arm_cortex-a5_vfpv4",
    ]),
    "armv7sf": ("arm", "7,softfloat", "linux-armv7sf", [
        "arm_cortex-a7",
        "arm_cortex-a9",
    ]),
    "armv5": ("arm", "5", "linux-armv5", [
        "arm_arm926ej-s",
        "arm_arm1176jzf-s_vfp",
        "arm_fa526",
        "arm_xscale",
    ]),
    "riscv64": ("riscv64", "", "linux-riscv64", ["riscv64_generic", "riscv64_riscv64"]),
    "loong64": ("loong64", "", "linux-loong64", ["loongarch64_generic"]),
    "mips": ("mips", "softfloat", "linux-mips", ["mips_24kc", "mips_mips32"]),
    "mipsle": ("mipsle", "softfloat", "linux-mipsle", [
        "mipsel_24kc",
        "mipsel_24kc_24kf",
        "mipsel_74kc",
        "mipsel_mips32",
    ]),
    "mips64": ("mips64", "softfloat", "linux-mips64", ["mips64_octeonplus", "mips64_mips64r2"]),
    "mips64le": ("mips64le", "softfloat", "linux-mips64le", ["mips64el_mips64r2"]),
    "ppc64": ("ppc64", "", "linux-ppc64", ["powerpc64_e5500"]),
}

POSTINST_SH = """#!/bin/sh
if [ -z "${IPKG_INSTROOT}" ]; then
\tif [ "$(uci -q get netpilot.main.enabled)" != "1" ]; then
\t\t/etc/init.d/netpilot stop >/dev/null 2>&1 || true
\t\t/etc/init.d/netpilot disable >/dev/null 2>&1 || true
\tfi
\trm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* >/dev/null 2>&1 || true
\t/etc/init.d/rpcd restart >/dev/null 2>&1 || true
fi
exit 0
"""

PRERM_SH = """#!/bin/sh
if [ -z "${IPKG_INSTROOT}" ]; then
\t/etc/init.d/netpilot stop >/dev/null 2>&1 || true
\t/etc/init.d/netpilot cleanup >/dev/null 2>&1 || true
\t/etc/init.d/netpilot disable >/dev/null 2>&1 || true
fi
exit 0
"""

CONFFILES_TXT = "/etc/config/netpilot\n"


def add_bytes_to_tar(tf: tarfile.TarFile, name: str, data: bytes, mode: int, mtime: int) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = mtime
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti, io.BytesIO(data))


def build_gzip_bytes(tar_bytes: bytes, mtime: int) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=mtime) as gz:
        gz.write(tar_bytes)
    return buf.getvalue()


def iter_payload_files(files_dir: pathlib.Path | None, bin_path: pathlib.Path, bin_name: str, now: int):
    if files_dir is not None:
        for p in sorted(files_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(files_dir).as_posix()
            mode = 0o755 if rel == "etc/init.d/netpilot" else 0o644
            mtime = int(p.stat().st_mtime) or now
            yield rel, p.read_bytes(), mode, mtime
    bdata = bin_path.read_bytes()
    bmtime = int(bin_path.stat().st_mtime) or now
    yield f"usr/bin/{bin_name}", bdata, 0o755, bmtime


def add_dir_to_tar(tf: tarfile.TarFile, name: str, mode: int, mtime: int) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE
    ti.size = 0
    ti.mode = mode
    ti.mtime = mtime
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti)


def iter_parent_dirs(rel_paths: list[str]) -> list[str]:
    dirs: set[str] = set()
    for rel in rel_paths:
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    return sorted(dirs)


def build_targz(out_path: pathlib.Path, files_dir: pathlib.Path | None, bin_path: pathlib.Path, bin_name: str, now: int) -> None:
    entries = list(iter_payload_files(files_dir, bin_path, bin_name, now))
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for d in iter_parent_dirs([e[0] for e in entries]):
            add_dir_to_tar(tf, d + "/", 0o755, now)
        for rel, data, mode, mtime in entries:
            add_bytes_to_tar(tf, rel, data, mode, mtime)
    out_path.write_bytes(build_gzip_bytes(tar_buf.getvalue(), now))


def build_ipk(
    out_path: pathlib.Path,
    pkg_name: str,
    files_dir: pathlib.Path | None,
    bin_path: pathlib.Path,
    version: str,
    release: str,
    opkg_arch: str,
    now: int,
    depends: str = "libc, luci-base, tc-tiny, kmod-sched-core",
    section: str = "luci",
    description: str = "Ultra-lightweight zero-dep pure-Go LuCI quota, captive portal, voucher, walled garden, FreeRADIUS/CoA, and VPN PBR manager for OpenWrt 22/23/24/25.",
    include_conffiles: bool = True,
) -> None:
    # 1. data.tar.gz (explicit parent DIRTYPE entries required by opkg on OpenWrt 22–24!)
    entries = list(iter_payload_files(files_dir, bin_path, pkg_name, now))
    data_buf = io.BytesIO()
    installed_size = 0
    with tarfile.open(fileobj=data_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        add_dir_to_tar(tf, "./", 0o755, now)
        for d in iter_parent_dirs([e[0] for e in entries]):
            add_dir_to_tar(tf, "./" + d + "/", 0o755, now)
        for rel, data, mode, mtime in entries:
            installed_size += len(data)
            add_bytes_to_tar(tf, "./" + rel, data, mode, mtime)
    data_tgz = build_gzip_bytes(data_buf.getvalue(), now)

    # 2. control.tar.gz
    control = (
        f"Package: {pkg_name}\n"
        f"Version: {version}-{release}\n"
        f"Depends: {depends}\n"
        f"Section: {section}\n"
        f"Architecture: {opkg_arch}\n"
        f"Installed-Size: {installed_size}\n"
        f"Maintainer: hrbozorg\n"
        f"License: MIT\n"
        f"Description: {description}\n"
    ).encode("utf-8")

    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        add_bytes_to_tar(tf, "./control", control, 0o644, now)
        if include_conffiles:
            add_bytes_to_tar(tf, "./conffiles", CONFFILES_TXT.encode("utf-8"), 0o644, now)
            add_bytes_to_tar(tf, "./postinst", POSTINST_SH.encode("utf-8"), 0o755, now)
            add_bytes_to_tar(tf, "./prerm", PRERM_SH.encode("utf-8"), 0o755, now)
    ctrl_tgz = build_gzip_bytes(ctrl_buf.getvalue(), now)

    # 3. outer .ipk (standard OpenWrt tar.gz containing debian-binary, control.tar.gz, data.tar.gz)
    ipk_buf = io.BytesIO()
    with tarfile.open(fileobj=ipk_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        add_bytes_to_tar(tf, "./debian-binary", b"2.0\n", 0o644, now)
        add_bytes_to_tar(tf, "./control.tar.gz", ctrl_tgz, 0o644, now)
        add_bytes_to_tar(tf, "./data.tar.gz", data_tgz, 0o644, now)
    out_path.write_bytes(build_gzip_bytes(ipk_buf.getvalue(), now))


def normalize_apk_version(version: str) -> str:
    """Convert semver prereleases (e.g. 2.0.0-beta.1) to apk-tools v3 syntax (2.0.0_beta1)."""
    ver = version.lstrip("v")
    return re.sub(r"-([a-zA-Z]+)\.?(\d+)", r"_\1\2", ver)


def try_build_apk_mkpkg(
    out_path: pathlib.Path,
    pkg_name: str,
    files_dir: pathlib.Path | None,
    bin_path: pathlib.Path,
    version: str,
    release: str,
    apk_arch: str,
    now: int,
    sign_key: str = "",
    apk_depends: str = "luci-base tc-tiny kmod-sched-core",
    description: str = "Ultra-lightweight zero-dep pure-Go LuCI quota, captive portal, FreeRADIUS/CoA & VPN PBR manager for OpenWrt",
    include_scripts: bool = True,
) -> bool:
    apk_bin = shutil.which("apk")
    if not apk_bin:
        return False
    probe = subprocess.run([apk_bin, "--version"], capture_output=True, text=True)
    if "apk-tools 3" not in (probe.stdout + probe.stderr):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        stage = pathlib.Path(tmp) / "root"
        scripts = pathlib.Path(tmp) / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        for rel, data, mode, _ in iter_payload_files(files_dir, bin_path, pkg_name, now):
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            os.chmod(dst, mode)
        cmd = [
            apk_bin, "mkpkg",
            "--info", f"name:{pkg_name}",
            "--info", f"version:{version}-r{release}",
            "--info", f"arch:{apk_arch}",
            "--info", f"description:{description}",
            "--info", "license:MIT",
            "--info", f"origin:{pkg_name}",
        ]
        if apk_depends:
            cmd.extend(["--info", f"depends:{apk_depends}"])
        cmd.extend(["--files", str(stage)])
        if include_scripts:
            post_p = scripts / "post-install"
            pre_p = scripts / "pre-deinstall"
            post_p.write_text(POSTINST_SH, encoding="utf-8", newline="\n")
            pre_p.write_text(PRERM_SH, encoding="utf-8", newline="\n")
            os.chmod(post_p, 0o755)
            os.chmod(pre_p, 0o755)
            cmd.extend([
                "--script", f"post-install:{post_p}",
                "--script", f"pre-deinstall:{pre_p}",
            ])
        cmd.extend(["--output", str(out_path)])
        if sign_key:
            cmd.extend(["--sign-key", sign_key])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"  [WARN] apk mkpkg failed: {res.stderr.strip() or res.stdout.strip()}")
            return False
        return out_path.exists()


def run_sdk_build(repo_root: pathlib.Path, sdk_dir: pathlib.Path, out_dir: pathlib.Path) -> None:
    pkg_dst = sdk_dir / "package" / "netpilot"
    if pkg_dst.exists():
        shutil.rmtree(pkg_dst)
    shutil.copytree(repo_root / "netpilot", pkg_dst)
    print(f"[SDK] Copied netpilot/ -> {pkg_dst}")
    subprocess.run(["make", "package/netpilot/compile", "V=s"], cwd=str(sdk_dir), check=True)
    found = 0
    for pattern in ("*netpilot*.ipk", "*netpilot*.apk"):
        for p in (sdk_dir / "bin").rglob(pattern):
            dst = out_dir / p.name
            shutil.copy2(p, dst)
            print(f"  [SDK OK] {dst}")
            found += 1
    if found == 0:
        print("  [WARN] SDK compile finished but no netpilot .ipk/.apk was found under bin/")


def compile_go(netpilot_dir: pathlib.Path, goarch: str, subarch: str, out_bin: pathlib.Path, version: str = "dev", pkg: str = "./cmd/netpilot") -> None:
    env = os.environ.copy()
    env["GOOS"] = "linux"
    env["GOARCH"] = goarch
    env["CGO_ENABLED"] = "0"
    env.pop("GOARM", None)
    env.pop("GOMIPS", None)
    env.pop("GOMIPS64", None)
    if goarch == "arm" and subarch:
        env["GOARM"] = subarch
    elif goarch in ("mips", "mipsle") and subarch:
        env["GOMIPS"] = subarch
    elif goarch in ("mips64", "mips64le") and subarch:
        env["GOMIPS64"] = subarch
    cmd = ["go", "build", f"-ldflags=-s -w -X main.version={version}", "-o", str(out_bin), pkg]
    subprocess.run(cmd, cwd=str(netpilot_dir), env=env, check=True)


def write_checksums(out_dir: pathlib.Path) -> None:
    artifacts = sorted(
        p for p in out_dir.iterdir()
        if p.is_file() and (p.name.endswith(".tar.gz") or p.name.endswith(".ipk") or p.name.endswith(".apk"))
    )
    if not artifacts:
        return
    lines = []
    for p in artifacts:
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.name}")
    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK] Wrote {sums_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build NetPilot OpenWrt packages (.tar.gz, .ipk, .apk)")
    parser.add_argument("--version", default="2.0.1", help="Package version (default: 2.0.1)")
    parser.add_argument("--release", default="1", help="Package release number (default: 1)")
    parser.add_argument("--arch", default="all", help="all or comma-separated Go targets: " + ", ".join(ARCH_MAP.keys()))
    parser.add_argument("--format", default="all", choices=["all", "tar", "ipk", "apk"], help="Output format")
    parser.add_argument("--package", default="all", choices=["all", "netpilot", "bridge"], help="Package to build: netpilot, bridge (netpilot-radius-bridge), or all")
    parser.add_argument("--out", default="dist", help="Output directory (default: dist)")
    parser.add_argument("--sdk", default="", help="Optional OpenWrt SDK path for native .ipk/.apk compilation")
    parser.add_argument("--apk-sign-key", default=os.environ.get("APK_SIGN_KEY_PATH", ""), help="Optional PEM private key for signing .apk packages")
    parser.add_argument("--skip-compile", action="store_true", help="Reuse prebuilt netpilot-<os>-<arch> binaries in --out instead of running go build")
    parser.add_argument("--skip-tests", action="store_true", help="Skip go vet / go test / node -c")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    netpilot_dir = repo_root / "netpilot"
    files_dir = netpilot_dir / "files"
    out_dir = (repo_root / args.out) if not pathlib.Path(args.out).is_absolute() else pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    now = int(time.time())

    if not args.skip_tests:
        print("[CHECK] Running go vet & go test...")
        subprocess.run(["go", "vet", "./..."], cwd=str(netpilot_dir), check=True)
        subprocess.run(["go", "test", "-count=1", "./..."], cwd=str(netpilot_dir), check=True)
        node_bin = shutil.which("node")
        if node_bin:
            print("[CHECK] Running node -c on LuCI app.js...")
            subprocess.run([node_bin, "-c", str(files_dir / "www/luci-static/resources/view/netpilot/app.js")], check=True)

    if args.sdk:
        run_sdk_build(repo_root, pathlib.Path(args.sdk), out_dir)
        write_checksums(out_dir)
        return 0

    if args.arch == "all":
        targets = list(ARCH_MAP.keys())
    else:
        targets = [t.strip() for t in args.arch.split(",") if t.strip()]
        for t in targets:
            if t not in ARCH_MAP:
                print(f"[ERROR] Unsupported arch '{t}'. Choose from: {', '.join(ARCH_MAP.keys())}")
                return 2

    want_tar = args.format in ("all", "tar")
    want_ipk = args.format in ("all", "ipk")
    want_apk = args.format in ("all", "apk")
    apk_built_any = False
    apk_missing_warned = False

    pkg_specs = []
    if args.package in ("all", "netpilot"):
        pkg_specs.append({
            "name": "netpilot",
            "go_pkg": "./cmd/netpilot",
            "files_dir": files_dir,
            "depends": "libc, luci-base, tc-tiny, kmod-sched-core",
            "apk_depends": "luci-base tc-tiny kmod-sched-core",
            "section": "luci",
            "description": "Ultra-lightweight zero-dep pure-Go LuCI quota, captive portal, voucher, walled garden, FreeRADIUS/CoA, and VPN PBR manager for OpenWrt 22/23/24/25.",
            "conffiles": True,
        })
    if args.package in ("all", "bridge"):
        pkg_specs.append({
            "name": "netpilot-radius-bridge",
            "go_pkg": "./cmd/netpilot-radius-bridge",
            "files_dir": None,
            "depends": "libc",
            "apk_depends": "",
            "section": "net",
            "description": "Optional zero-dep pure-Go companion CLI for plan-first FreeRADIUS provisioning via wizard, read-only doctor and reconcile diagnostics, stdout SQL/CSV/authorize export, and read-only SQL user import (pull) via system sqlite3/mariadb/psql.",
            "conffiles": False,
        })

    for t in targets:
        goarch, goarm, label, pkg_arches = ARCH_MAP[t]
        for spec in pkg_specs:
            pname = spec["name"]
            bin_path = out_dir / f"{pname}-{label}"
            if args.skip_compile:
                if not bin_path.exists():
                    print(f"[ERROR] Missing prebuilt binary: {bin_path}")
                    return 1
                print(f"[REUSE] {bin_path.name}")
            else:
                print(f"[BUILD] {pname} {label} (GOARCH={goarch}{f' GOARM={goarm}' if goarm else ''})...")
                compile_go(netpilot_dir, goarch, goarm, bin_path, args.version, spec["go_pkg"])

            if want_tar:
                tar_out = out_dir / f"{pname}-v{args.version}-{label}.tar.gz"
                build_targz(tar_out, spec["files_dir"], bin_path, pname, now)
                print(f"  [OK] {tar_out.name} ({tar_out.stat().st_size:,} bytes)")

            if want_ipk:
                for opkg_arch in pkg_arches:
                    ipk_out = out_dir / f"{pname}_{args.version}-{args.release}_{opkg_arch}.ipk"
                    build_ipk(
                        ipk_out, pname, spec["files_dir"], bin_path, args.version, args.release, opkg_arch, now,
                        depends=spec["depends"], section=spec["section"], description=spec["description"],
                        include_conffiles=spec["conffiles"],
                    )
                    print(f"  [OK] {ipk_out.name} ({ipk_out.stat().st_size:,} bytes)")

            if want_apk:
                apk_ver = normalize_apk_version(args.version)
                for apk_arch in pkg_arches:
                    apk_out = out_dir / f"{pname}-{apk_ver}-r{args.release}-{apk_arch}.apk"
                    if try_build_apk_mkpkg(
                        apk_out, pname, spec["files_dir"], bin_path, apk_ver, args.release, apk_arch, now, args.apk_sign_key,
                        apk_depends=spec["apk_depends"], description=spec["description"], include_scripts=spec["conffiles"],
                    ):
                        apk_built_any = True
                        print(f"  [OK] {apk_out.name} ({apk_out.stat().st_size:,} bytes)")
                    elif not apk_missing_warned:
                        apk_missing_warned = True
                        print("  [INFO] Native OpenWrt 25 `.apk` (apk-tools v3 ADB format) requires `apk mkpkg` or OpenWrt SDK.")
                        print("         Install `apk-tools` v3 (e.g. Alpine/Docker) or pass `--sdk /path/to/openwrt-sdk` to emit .apk.")
                        print("         The generated `.tar.gz` overlay archive installs cleanly on OpenWrt 25.x.")
                        break

    write_checksums(out_dir)
    if args.format == "apk" and not apk_built_any:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
