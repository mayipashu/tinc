#
# Copyright (C) 2026 tinc-one contributors
# This is free software, licensed under the GNU General Public License v2.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-tinc
PKG_VERSION:=1.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0
PKG_MAINTAINER:=tinc-one contributors

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-tinc
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for tinc VPN
  DEPENDS:=+tinc +luci-base
  PKGARCH:=all
endef

define Package/luci-app-tinc/description
  LuCI web interface to control the tinc mesh VPN daemon:
  node/subnet status, start/stop and single-file config editing.
endef

define Build/Compile
endef

define Package/luci-app-tinc/install
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/tinc $(1)/etc/init.d/tinc

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DATA) ./root/etc/config/luci_tinc $(1)/etc/config/luci_tinc

	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DATA) ./luasrc/controller/tinc.lua $(1)/usr/lib/lua/luci/controller/tinc.lua

	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/cbi
	$(INSTALL_DATA) ./luasrc/model/cbi/tinc.lua $(1)/usr/lib/lua/luci/model/cbi/tinc.lua

	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/tinc
	$(INSTALL_DATA) ./luasrc/view/tinc/*.htm $(1)/usr/lib/lua/luci/view/tinc/
endef

$(eval $(call BuildPackage,luci-app-tinc))
