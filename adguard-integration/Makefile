include $(TOPDIR)/rules.mk

PKG_NAME:=adguard-integration
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/adguard-integration
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AdGuard Home DNS health guard and OpenWrt root credential setup
  DEPENDS:=+adguardhome +nftables +openssl-util +yq
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/adguard-root-auth $(PKG_BUILD_DIR)/adguard-root-auth.c
endef

define Package/adguard-integration/install
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/usr/libexec $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/adguard-root-auth $(1)/usr/libexec/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/adguard-root-sync $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/adguard-dns-guard $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/adguard-dns-guard.init $(1)/etc/init.d/adguard-dns-guard
endef

$(eval $(call BuildPackage,adguard-integration))
