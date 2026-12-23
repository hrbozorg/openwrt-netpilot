# NetPilot Project Makefile
# Cross-platform build, test, and OpenWrt packaging targets (Windows/Linux/macOS)

VERSION    ?= 2.0.0
RELEASE    ?= 1
ARCH       ?= all
OUT        ?= dist
SDK_DIR    ?=
THEME_DIR  ?= ../netpilot-theme
THEME_REPO ?= https://github.com/hrbozorg/netpilot-theme
OPKG_KEY   ?=
APK_KEY    ?=
PYTHON     ?= $(shell command -v python3 2>/dev/null || command -v python 2>/dev/null || echo python3)

.PHONY: help check vet test js-check build ipk apk tar release feed sdk-build clean

help:
	@echo "NetPilot v$(VERSION) build targets:"
	@echo "  make check       Run go vet, go test, and LuCI JS syntax check"
	@echo "  make build       Build amd64 binary + .tar.gz + .ipk into $(OUT)/"
	@echo "  make ipk         Build .ipk packages for ARCH=$(ARCH) (all|amd64|386|arm64|armv7|armv7sf|armv5|riscv64|loong64)"
	@echo "  make apk         Build .apk packages (requires apk-tools v3 or SDK_DIR)"
	@echo "  make tar         Build .tar.gz overlay archives for ARCH=$(ARCH)"
	@echo "  make release     Build all architectures (.tar.gz, .ipk, .apk if supported) + SHA256SUMS.txt"
	@echo "  make feed        Build OpenWrt opkg/apk/snapshot feed tree into $(OUT)/sf-feed/"
	@echo "  make sdk-build   Compile via OpenWrt SDK (requires SDK_DIR=/path/to/openwrt-sdk)"
	@echo "  make clean       Remove $(OUT)/ build artifacts"
	@echo ""
	@echo "Standalone theme repo: $(THEME_REPO) (local default: THEME_DIR=$(THEME_DIR))"

check: vet test js-check

vet:
	cd netpilot && go vet ./...

test:
	cd netpilot && go test -count=1 ./...

js-check:
	node -c netpilot/files/www/luci-static/resources/view/netpilot/app.js

build:
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --arch amd64 --format all --out $(OUT)

ipk:
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --arch $(ARCH) --format ipk --out $(OUT)

apk:
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --arch $(ARCH) --format apk --out $(OUT) $(if $(SDK_DIR),--sdk $(SDK_DIR),)

tar:
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --arch $(ARCH) --format tar --out $(OUT)

release:
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --arch all --format all --out $(OUT)

feed:
	$(PYTHON) scripts/build_feed.py --dist $(OUT) --out $(OUT)/sf-feed $(if $(OPKG_KEY),--opkg-key $(OPKG_KEY),) $(if $(APK_KEY),--apk-key $(APK_KEY),)

sdk-build:
	@test -n "$(SDK_DIR)" || (echo "Set SDK_DIR=/path/to/openwrt-sdk" && exit 1)
	$(PYTHON) scripts/build_packages.py --version $(VERSION) --release $(RELEASE) --sdk $(SDK_DIR) --out $(OUT)

clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('$(OUT)', ignore_errors=True)"
