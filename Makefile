ARCHS = arm64
TARGET = iphone:clang:16.5:15.0
DEBUG = 0
FINALPACKAGE = 1

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = Himayati
Himayati_FILES = Tweak.xm
Himayati_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
Himayati_FRAMEWORKS = Foundation UIKit QuartzCore Network CFNetwork
Himayati_LOGOS_DEFAULT_GENERATOR = MobileSubstrate

include $(THEOS_MAKE_PATH)/tweak.mk
