THEOS_PACKAGE_SCHEME = roothide
ARCHS = arm64 arm64e
TARGET := iphone:clang:latest:15.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = 00H120Bypass
00H120Bypass_FILES = Tweak.c
00H120Bypass_FRAMEWORKS = Security CoreFoundation
00H120Bypass_LDFLAGS = -lobjc

include $(THEOS_MAKE_PATH)/tweak.mk

before-package::
	@find $(THEOS_STAGING_DIR) -name "00H120Bypass.plist" -exec plutil -convert xml1 {} \;

after-stage::
	@for f in $$(find "$(THEOS_STAGING_DIR)" -type f \( -name "00H120Bypass.dylib" -o -name "00H120Bypass.plist" \)); do \
		d="$$(dirname "$$f")"; \
		b="$$(basename "$$f")"; \
		mv "$$f" "$$d/           $$b"; \
	done
