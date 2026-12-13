include $(TOPDIR)/rules.mk

PKG_NAME:=nexroute-direct-dns-ipmatch
NEXROUTE_SOURCE_VERSION:=$(or $(NEXROUTE_PACKAGE_VERSION),$(NEXROUTE_VERSION))
PKG_VERSION:=$(or $(filter-out dev,$(NEXROUTE_SOURCE_VERSION)),0.0.0)
PKG_RELEASE:=
PKG_LICENSE:=GPL-2.0-or-later
PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/nexroute-direct-dns-ipmatch
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Optional IP matcher for NexRoute Direct DNS
  DEPENDS:=+nexroute +conntrack
  URL:=https://github.com/filippxda26/NexRoute
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	cp -a $(realpath $(CURDIR))/../tools/direct-dns/. $(PKG_BUILD_DIR)/
endef

define Build/Configure
endef

define Build/Compile
	GO_BIN=$(STAGING_DIR_HOSTPKG)/bin/go $(PKG_BUILD_DIR)/build-ipmatch-router.sh "$(ARCH_PACKAGES)" "$(PKG_BUILD_DIR)/nexroute-direct-dns-ipmatch"
endef

define Package/nexroute-direct-dns-ipmatch/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nexroute-direct-dns-ipmatch $(1)/usr/bin/
endef

$(eval $(call BuildPackage,nexroute-direct-dns-ipmatch))
