#!/usr/bin/env python3
"""Build an OpenWrt opkg & apk package feed tree for SourceForge FRS.

Output layout under --out (default: dist/sf-feed):
  sf-feed/
    netpilot.pub                                    (usign/opkg public key, when provided)
    netpilot.pem                                    (apk public key, when provided or derived)
    releases/
      faillogs-21.02/
      faillogs-22.03/
      faillogs-23.05/
      faillogs-24.10/
      faillogs-25.12/
      packages-21.02/<arch>/netpilot/               (netpilot_<ver>-<rel>_<arch>.ipk, Packages, Packages.gz, Packages.sig)
      packages-22.03/<arch>/netpilot/ ...
      packages-23.05/<arch>/netpilot/ ...
      packages-24.10/<arch>/netpilot/ ...
      packages-25.12/<arch>/netpilot/               (netpilot-<ver>-r<rel>.apk, packages.adb)
    snapshots/
      packages/<arch>/netpilot/                     (OpenWrt SNAPSHOT feed, apk-tools v3)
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
import tarfile
import time

OPKG_VERSIONS = ["21.02", "22.03", "23.05", "24.10"]
APK_VERSIONS = ["25.12"]
SUPPORTED_ARCHES = [
    "x86_64",
    "i386_pentium4",
    "i386_pentium-mmx",
    "aarch64_generic",
    "aarch64_cortex-a53",
    "aarch64_cortex-a72",
    "aarch64_cortex-a76",
    "arm_cortex-a7_neon-vfpv4",
    "arm_cortex-a7_vfpv4",
    "arm_cortex-a7",
    "arm_cortex-a8_vfpv3",
    "arm_cortex-a9",
    "arm_cortex-a9_neon",
    "arm_cortex-a9_vfpv3-d16",
    "arm_cortex-a15_neon-vfpv4",
    "arm_cortex-a5_vfpv4",
    "arm_arm926ej-s",
    "arm_arm1176jzf-s_vfp",
    "arm_fa526",
    "arm_xscale",
    "riscv64_generic",
    "riscv64_riscv64",
    "loongarch64_generic",
    "mips_24kc",
    "mips_mips32",
    "mipsel_24kc",
    "mipsel_24kc_24kf",
    "mipsel_74kc",
    "mipsel_mips32",
    "mips64_octeonplus",
    "mips64_mips64r2",
    "mips64el_mips64r2",
    "powerpc64_e5500",
]


def extract_ipk_control(ipk_path: pathlib.Path) -> str:
    """Read ./control from an OpenWrt .ipk (outer tar.gz containing ./control.tar.gz)."""
    with tarfile.open(ipk_path, "r:gz") as outer:
        ctrl_member = None
        for name in ("./control.tar.gz", "control.tar.gz"):
            try:
                ctrl_member = outer.getmember(name)
                break
            except KeyError:
                continue
        if ctrl_member is None:
            raise RuntimeError(f"control.tar.gz not found in {ipk_path}")
        ctrl_bytes = outer.extractfile(ctrl_member).read()
    with tarfile.open(fileobj=io.BytesIO(ctrl_bytes), mode="r:gz") as ctrl_tar:
        for name in ("./control", "control"):
            try:
                return ctrl_tar.extractfile(name).read().decode("utf-8")
            except KeyError:
                continue
    raise RuntimeError(f"./control not found in {ipk_path}")


def build_packages_index(pkg_dir: pathlib.Path, opkg_key: str, usign_bin: str | None) -> None:
    ipks = sorted(pkg_dir.glob("*.ipk"))
    if not ipks:
        return
    stanzas = []
    for ipk in ipks:
        raw_ctrl = extract_ipk_control(ipk).strip()
        lines = []
        desc_lines = []
        in_desc = False
        for line in raw_ctrl.splitlines():
            if line.startswith("Description:"):
                in_desc = True
                desc_lines.append(line)
            elif in_desc and (line.startswith(" ") or line.startswith("\t")):
                desc_lines.append(line)
            else:
                in_desc = False
                if line.startswith(("Filename:", "Size:", "SHA256sum:")):
                    continue
                lines.append(line)
        size = ipk.stat().st_size
        sha256 = hashlib.sha256(ipk.read_bytes()).hexdigest()
        lines.append(f"Filename: {ipk.name}")
        lines.append(f"Size: {size}")
        lines.append(f"SHA256sum: {sha256}")
        lines.extend(desc_lines)
        stanzas.append("\n".join(lines))

    packages_txt = ("\n\n".join(stanzas) + "\n\n").encode("utf-8")
    packages_path = pkg_dir / "Packages"
    packages_gz_path = pkg_dir / "Packages.gz"
    packages_sig_path = pkg_dir / "Packages.sig"

    packages_path.write_bytes(packages_txt)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="Packages", fileobj=buf, mode="wb", mtime=int(time.time())) as gz:
        gz.write(packages_txt)
    packages_gz_path.write_bytes(buf.getvalue())

    if opkg_key and usign_bin:
        subprocess.run(
            [usign_bin, "-S", "-m", str(packages_path), "-s", opkg_key, "-x", str(packages_sig_path)],
            check=True,
        )
        print(f"  [SIGNED opkg] {packages_sig_path}")
    elif opkg_key and not usign_bin:
        print("  [WARN] --opkg-key provided but `usign` binary not found; skipping Packages.sig")


def build_apk_index(pkg_dir: pathlib.Path, apk_key: str, apk_bin: str | None, pub_key_path: pathlib.Path | None = None) -> None:
    apks = sorted(pkg_dir.glob("*.apk"))
    if not apks:
        return
    if not apk_bin:
        print(f"  [WARN] `apk` (apk-tools v3) not found; skipping packages.adb for {pkg_dir}")
        return
    probe = subprocess.run([apk_bin, "--version"], capture_output=True, text=True)
    if "apk-tools 3" not in (probe.stdout + probe.stderr):
        print(f"  [WARN] {apk_bin} is not apk-tools v3; skipping packages.adb for {pkg_dir}")
        return
    out_adb = pkg_dir / "packages.adb"
    cmd = [apk_bin, "mkndx", "--output", str(out_adb)]
    if apk_key:
        cmd.extend(["--sign-key", apk_key])
        if pub_key_path and pub_key_path.is_file():
            cmd.extend(["--keys-dir", str(pub_key_path.parent)])
        else:
            cmd.append("--allow-untrusted")
    else:
        cmd.append("--allow-untrusted")
    cmd.extend(str(p) for p in apks)
    subprocess.run(cmd, check=True)
    print(f"  [{'SIGNED apk' if apk_key else 'INDEXED apk'}] {out_adb}")


def _ver_key(path: pathlib.Path, kind: str, pkg_name: str = "netpilot") -> tuple:
    name = path.name
    esc = re.escape(pkg_name)
    if kind == "ipk":
        m = re.match(rf"^{esc}_([^_]+?)-(\d+)_.*\.ipk$", name)
    else:
        m = re.match(rf"^{esc}-([^-]+?)-r(\d+)-.*\.apk$", name)
    if not m:
        return ((0,), 0, name)
    ver_parts = tuple(int(p) if p.isdigit() else 0 for p in m.group(1).split("."))
    return (ver_parts, int(m.group(2)), name)


def normalize_apk_version(version: str) -> str:
    """Convert semver prereleases (e.g. 2.0.0-beta.1) to apk-tools v3 syntax (2.0.0_beta1)."""
    ver = version.lstrip("v")
    return re.sub(r"-([a-zA-Z]+)\.?(\d+)", r"_\1\2", ver)


def apk_feed_filename(path: pathlib.Path, arch: str) -> str:
    """Return the per-arch APK filename expected by apk-tools v3 (<name>-<ver>.apk)."""
    suffix = f"-{arch}.apk"
    if path.name.endswith(suffix):
        return path.name[:-len(suffix)] + ".apk"
    return path.name


def select_single_package(candidates: list[pathlib.Path], kind: str, target_version: str, pkg_name: str = "netpilot") -> pathlib.Path | None:
    if target_version:
        ver = target_version.lstrip("v")
        if kind == "apk":
            ver = normalize_apk_version(ver)
        prefix = f"{pkg_name}_{ver}-" if kind == "ipk" else f"{pkg_name}-{ver}-r"
        matches = [p for p in candidates if p.name.startswith(prefix)]
        if not matches:
            return None
        return max(matches, key=lambda p: _ver_key(p, kind, pkg_name))
    if not candidates:
        return None
    return max(candidates, key=lambda p: _ver_key(p, kind, pkg_name))


def clean_pkg_dir(pkg_dir: pathlib.Path, kind: str) -> None:
    if not pkg_dir.exists():
        return
    if kind == "ipk":
        for p in pkg_dir.iterdir():
            if p.is_file() and (p.name.endswith(".ipk") or p.name in ("Packages", "Packages.gz", "Packages.sig")):
                p.unlink()
    else:
        for p in pkg_dir.iterdir():
            if p.is_file() and (p.name.endswith(".apk") or p.name == "packages.adb"):
                p.unlink()


def export_public_keys(out_dir: pathlib.Path, opkg_pub: str, apk_pub: str, apk_key: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    if opkg_pub and pathlib.Path(opkg_pub).is_file():
        dst = out_dir / "netpilot.pub"
        shutil.copy2(opkg_pub, dst)
        print(f"[KEY] Copied {dst}")
    if apk_pub and pathlib.Path(apk_pub).is_file():
        dst = out_dir / "netpilot.pem"
        shutil.copy2(apk_pub, dst)
        print(f"[KEY] Copied {dst}")
    elif apk_key and pathlib.Path(apk_key).is_file():
        openssl_bin = shutil.which("openssl")
        if openssl_bin:
            dst = out_dir / "netpilot.pem"
            res = subprocess.run(
                [openssl_bin, "pkey", "-in", apk_key, "-pubout", "-out", str(dst)],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0 and dst.exists():
                print(f"[KEY] Derived public key {dst} from --apk-key")
            else:
                print(f"[WARN] Could not derive netpilot.pem: {res.stderr.strip()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build OpenWrt opkg & apk feed tree for SourceForge FRS")
    parser.add_argument("--dist", default="dist", help="Input directory containing .ipk and .apk packages")
    parser.add_argument("--out", default="dist/sf-feed", help="Output SourceForge FRS root directory (contains releases/, snapshots/, keys)")
    parser.add_argument("--version", default="", help="Optional exact release version (e.g. 2.0.0) to include; defaults to single latest per arch")
    parser.add_argument("--opkg-versions", default=",".join(OPKG_VERSIONS), help="Comma-separated OpenWrt opkg versions")
    parser.add_argument("--apk-versions", default=",".join(APK_VERSIONS), help="Comma-separated OpenWrt apk versions")
    parser.add_argument("--no-snapshot", action="store_true", help="Skip generating snapshots/packages/<arch>/netpilot/ apk feed")
    parser.add_argument("--opkg-key", default=os.environ.get("OPKG_SIGN_KEY_PATH", ""), help="usign private key path")
    parser.add_argument("--opkg-pub", default=os.environ.get("OPKG_PUB_KEY_PATH", ""), help="usign public key path (copied to netpilot.pub)")
    parser.add_argument("--apk-key", default=os.environ.get("APK_SIGN_KEY_PATH", ""), help="apk PEM private key path")
    parser.add_argument("--apk-pub", default=os.environ.get("APK_PUB_KEY_PATH", ""), help="apk PEM public key path (copied to netpilot.pem)")
    parser.add_argument("--only", choices=["all", "opkg", "apk"], default="all", help="Build only opkg, apk, or all feeds")
    args = parser.parse_args()

    dist_dir = pathlib.Path(args.dist).resolve()
    out_dir = pathlib.Path(args.out).resolve()
    releases_dir = out_dir / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    opkg_vers = [v.strip() for v in args.opkg_versions.split(",") if v.strip()]
    apk_vers = [v.strip() for v in args.apk_versions.split(",") if v.strip()]
    for ver in dict.fromkeys(opkg_vers + apk_vers):
        (releases_dir / f"faillogs-{ver}").mkdir(parents=True, exist_ok=True)

    usign_bin = shutil.which("usign")
    apk_bin = shutil.which("apk")

    export_public_keys(out_dir, args.opkg_pub, args.apk_pub, args.apk_key)

    pkg_names = ["netpilot", "netpilot-radius-bridge"]

    if args.only in ("all", "opkg"):
        for arch in SUPPORTED_ARCHES:
            selected = []
            for pname in pkg_names:
                ipk = select_single_package(sorted(dist_dir.glob(f"{pname}_*_{arch}.ipk")), "ipk", args.version, pname)
                if ipk:
                    selected.append(ipk)
            if not selected:
                print(f"[SKIP opkg] No .ipk found for {arch} in {dist_dir}")
                continue
            for ver in opkg_vers:
                pkg_dir = releases_dir / f"packages-{ver}" / arch / "netpilot"
                pkg_dir.mkdir(parents=True, exist_ok=True)
                clean_pkg_dir(pkg_dir, "ipk")
                for ipk in selected:
                    shutil.copy2(ipk, pkg_dir / ipk.name)
                print(f"[FEED opkg] releases/packages-{ver}/{arch}/netpilot ({', '.join(p.name for p in selected)})")
                build_packages_index(pkg_dir, args.opkg_key, usign_bin)

    if args.only in ("all", "apk"):
        apk_pub_out = out_dir / "netpilot.pem"
        apk_pub_arg = apk_pub_out if apk_pub_out.is_file() else None
        for arch in SUPPORTED_ARCHES:
            selected = []
            for pname in pkg_names:
                apk_file = select_single_package(sorted(dist_dir.glob(f"{pname}-*-{arch}.apk")), "apk", args.version, pname)
                if apk_file:
                    selected.append(apk_file)
            if not selected:
                print(f"[SKIP apk] No .apk found for {arch} in {dist_dir}")
                continue
            for ver in apk_vers:
                pkg_dir = releases_dir / f"packages-{ver}" / arch / "netpilot"
                pkg_dir.mkdir(parents=True, exist_ok=True)
                clean_pkg_dir(pkg_dir, "apk")
                feed_names = []
                for apk_file in selected:
                    dest_name = apk_feed_filename(apk_file, arch)
                    shutil.copy2(apk_file, pkg_dir / dest_name)
                    feed_names.append(dest_name)
                print(f"[FEED apk] releases/packages-{ver}/{arch}/netpilot ({', '.join(feed_names)})")
                build_apk_index(pkg_dir, args.apk_key, apk_bin, apk_pub_arg)
            if not args.no_snapshot:
                snap_dir = out_dir / "snapshots" / "packages" / arch / "netpilot"
                snap_dir.mkdir(parents=True, exist_ok=True)
                clean_pkg_dir(snap_dir, "apk")
                feed_names = []
                for apk_file in selected:
                    dest_name = apk_feed_filename(apk_file, arch)
                    shutil.copy2(apk_file, snap_dir / dest_name)
                    feed_names.append(dest_name)
                print(f"[FEED snapshot] snapshots/packages/{arch}/netpilot ({', '.join(feed_names)})")
                build_apk_index(snap_dir, args.apk_key, apk_bin, apk_pub_arg)

    print(f"[OK] Feed tree ready at {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
