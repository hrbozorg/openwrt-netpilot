include $(TOPDIR)/rules.mk

PKG_NAME:=netpilot
PKG_VERSION:=2.0.1
PKG_RELEASE:=1

PKG_MAINTAINER:=hrbozorg
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_URL:=https://github.com/hrbozorg/openwrt-netpilot

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_USE_MIPS16:=0

GO_PKG:=netpilot
GO_PKG_LDFLAGS:=-s -w -X main.version=$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

NETPILOT_GO_ENV:= \
	$(GO_BIN_PATH) \
	GOOS="$(GO_OS)" \
	GOARCH="$(GO_ARCH)" \
	GO386="$(GO_386)" \
	GOAMD64="$(GO_AMD64)" \
	GOARM="$(GO_ARM)" \
	GOARM64="$(GO_ARM64)" \
	GOMIPS="$(GO_MIPS)" \
	GOMIPS64="$(GO_MIPS64)" \
	GOPPC64="$(GO_PPC64)" \
	CGO_ENABLED=0 \
	GOCACHE="$(GO_BUILD_CACHE_DIR)" \
	GOMODCACHE="$(GO_MOD_CACHE_DIR)" \
	GOENV=off \
	GOTOOLCHAIN=local

define Package/netpilot
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=NetPilot Quota, Captive Portal & FreeRADIUS Manager
  DEPENDS:=$(GO_ARCH_DEPENDS) +luci-base +tc-tiny +kmod-sched-core
endef

define Package/netpilot/description
  Ultra-lightweight zero-dep pure-Go LuCI application (netpilot) for OpenWrt
  22/23/24/25 providing global and per-device traffic/speed limits
  (dnsmasq/DUID static lease aware), LAN/Samba/NFS quota-exhaustion
  policies, Passwall/Passwall2 & Tor coexistence, outgoing VPN PBR
  with IPv4/IPv6 kill-switch, captive portal, vouchers, walled garden,
  profiles, RFC 8908/8910 support, native pure-Go FreeRADIUS/CoA client,
  and multi-calendar expiration policies.
endef

define Package/netpilot/conffiles
/etc/config/netpilot
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./go.mod ./go.sum ./cmd ./internal $(PKG_BUILD_DIR)/
endef

define Build/Configure
	true
endef

# Override GoPackage/Build/Compile explicitly: OpenWrt's golang-package.mk
# hardcodes CGO_ENABLED=1 and derives GO_PKG_BUILD_BIN_DIR from
# GO_HOST_TARGET_DIFFERENT, which breaks static builds and same-arch SDK builds.
define Build/Compile
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/bin $(GO_BUILD_CACHE_DIR) $(GO_MOD_CACHE_DIR)
	( cd $(PKG_BUILD_DIR) && \
		$(NETPILOT_GO_ENV) go build -buildvcs=false -trimpath -ldflags "$(GO_PKG_LDFLAGS)" \
			-o "$(PKG_BUILD_DIR)/bin/netpilot" ./cmd/netpilot && \
		$(NETPILOT_GO_ENV) go build -buildvcs=false -trimpath -ldflags "$(GO_PKG_LDFLAGS)" \
			-o "$(PKG_BUILD_DIR)/bin/netpilot-radius-bridge" ./cmd/netpilot-radius-bridge )
endef

# Override GoPackage/Build/InstallDev: NetPilot is a standalone application
# pair and does not publish Go source libraries into staging_dir.
define Build/InstallDev
	true
endef

define Package/netpilot/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/netpilot $(1)/usr/bin/netpilot
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/netpilot $(1)/etc/init.d/netpilot
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/netpilot $(1)/etc/config/netpilot
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./files/usr/share/luci/menu.d/luci-app-netpilot.json $(1)/usr/share/luci/menu.d/luci-app-netpilot.json
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/luci-app-netpilot.json $(1)/usr/share/rpcd/acl.d/luci-app-netpilot.json
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/netpilot
	$(INSTALL_DATA) ./files/www/luci-static/resources/view/netpilot/app.js $(1)/www/luci-static/resources/view/netpilot/app.js
endef

define Package/netpilot/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	if [ "$$(uci -q get netpilot.main.enabled)" != "1" ]; then
		/etc/init.d/netpilot stop >/dev/null 2>&1 || true
		/etc/init.d/netpilot disable >/dev/null 2>&1 || true
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* >/dev/null 2>&1 || true
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/netpilot/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	/etc/init.d/netpilot stop >/dev/null 2>&1 || true
	/etc/init.d/netpilot cleanup >/dev/null 2>&1 || true
	/etc/init.d/netpilot disable >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/netpilot-radius-bridge
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NetPilot FreeRADIUS SQL & Migration Bridge (optional)
  DEPENDS:=$(GO_ARCH_DEPENDS)
endef

define Package/netpilot-radius-bridge/description
  Optional zero-dependency pure-Go companion CLI (netpilot-radius-bridge)
  for plan-first FreeRADIUS provisioning via wizard, read-only doctor and
  reconcile diagnostics, stdout SQL/CSV/authorize export, and read-only SQL
  user import (pull) via system sqlite3/mariadb/psql. Not required by
  NetPilot Core at runtime.
endef

define Package/netpilot-radius-bridge/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/netpilot-radius-bridge $(1)/usr/bin/netpilot-radius-bridge
endef

$(eval $(call BuildPackage,netpilot))
$(eval $(call BuildPackage,netpilot-radius-bridge))
