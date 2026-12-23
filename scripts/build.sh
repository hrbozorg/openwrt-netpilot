#!/usr/bin/env sh
# Cross-platform NetPilot package builder for Linux and macOS.
#
# Usage:
#   ./scripts/build.sh
#   ./scripts/build.sh --version 2.0.0 --arch amd64 --format ipk
#   ./scripts/build.sh --version 2.0.0 --arch all --format all
#   ./scripts/build.sh --sdk /path/to/openwrt-sdk

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1; then
    PY=python
else
    echo "Error: Python 3 is required to run build_packages.py" >&2
    exit 1
fi

exec "$PY" "$SCRIPT_DIR/build_packages.py" "$@"
