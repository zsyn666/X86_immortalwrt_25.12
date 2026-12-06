include $(TOPDIR)/rules.mk

PKG_NAME:=console-zh
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=MIT AND OFL-1.1

include $(INCLUDE_DIR)/package.mk

define Package/console-zh
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=Simplified Chinese font for the local setup console
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/console-zh $(PKG_BUILD_DIR)/console-zh.c
endef

define Package/console-zh/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/share/console-zh $(1)/etc/profile.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/console-zh $(1)/usr/sbin/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/OFL.txt $(1)/usr/share/console-zh/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/20-console-zh.sh $(1)/etc/profile.d/
endef

$(eval $(call BuildPackage,console-zh))
