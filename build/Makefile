# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-build rhkd (HomeKitADK + raptor-ipc) and the ADK AccessorySetupGenerator for
# Thingino T41 cameras.
# Dev build: inside the thingino-hap-build image (static musl):  make -C /work/build
# Firmware build: Buildroot package thingino-rhkd passes CROSS, ARCHFLAGS, EXTRA_CFLAGS, EXTRA_LDFLAGS and STATIC.
CROSS ?= mipsel-linux-musl-
CC := $(CROSS)gcc
STRIP := $(CROSS)strip

SRC := ../src
ADK := $(SRC)/HomeKitADK
MBED := $(SRC)/mbedtls
PALT := $(SRC)/pal-thingino
OUT := out
LOG_LEVEL ?= 3
# rhkd's own mbedTLS configuration (src/config): only what HomeKit, HKSV3 and the upload use. Every object that
# includes an mbedTLS header (mbedTLS, the ADK crypto PAL, rhkd) is built with it.
MBED_CONFIG ?= -I$(SRC)/config -DMBEDTLS_CONFIG_FILE='"rhkd_mbedtls_config.h"'

ARCHFLAGS ?= -march=mips32r2 -mhard-float -EL
STATIC ?= -static
EXTRA_CFLAGS ?=
CFLAGS := $(ARCHFLAGS) $(EXTRA_CFLAGS) -Os -g0 -ffunction-sections -fdata-sections -std=gnu11 \
  -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-sign-compare \
  -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -DIP=1 -DHAP_LOG_LEVEL=$(LOG_LEVEL) -DHAP_ENABLE_DEVELOPMENT_ONLY_CODE=1 \
  -I$(PALT) -I$(ADK)/PAL/POSIX -I$(ADK)/PAL -I$(ADK)/HAP \
  -I$(ADK)/External/HTTP -I$(ADK)/External/JSON -I$(ADK)/External/Base64 \
  -I$(MBED)/include $(MBED_CONFIG) -MMD -MP
LDSTRIP ?= -s
EXTRA_LDFLAGS ?=
LDFLAGS := $(ARCHFLAGS) $(EXTRA_LDFLAGS) $(STATIC) -Wl,--gc-sections $(LDSTRIP) -pthread -lm

ADK_SRCS := $(wildcard $(ADK)/HAP/*.c) $(wildcard $(ADK)/PAL/*.c) \
  $(wildcard $(ADK)/External/HTTP/*.c) $(wildcard $(ADK)/External/JSON/*.c) $(wildcard $(ADK)/External/Base64/*.c) \
  $(filter-out %/HAPPlatformServiceDiscovery.c %/HAPPlatformLog.c,$(wildcard $(ADK)/PAL/POSIX/*.c)) \
  $(PALT)/HAPPlatformServiceDiscovery.c $(PALT)/HAPPlatformLog.c \
  $(ADK)/PAL/Crypto/MbedTLS/HAPMbedTLS.c
MBED_SRCS := $(wildcard $(MBED)/library/*.c)
GEN_SRCS := $(ADK)/Tools/AccessorySetupGenerator/Main.c
RHKD_SRCS := $(wildcard $(SRC)/rhkd/*.c)
RIPC_SRCS := $(SRC)/raptor-ipc/src/rss_ring.c $(SRC)/raptor-ipc/src/rss_ipc_log.c $(SRC)/raptor-ipc/src/rss_ctrl.c
# Audio libraries. libopus is always linked: two-way audio decodes the controller's Opus (talkback.c).
# HKSV audio fallback (TRANSCODE=1): decode an Opus rad ring and encode AAC-LC (faac), for a rad without an AAC-LC
# 16 kHz output. TRANSCODE=0 drops aacpipe.c and faac: recordings then need one of rad's AAC rings
# ("audio3"/"audio"/"audio2"), which stock Thingino audio provides. Camera dev builds use 0 (docker-build.sh); the
# default stays 1 until rhkd-setup configures rad's outputs itself (todo.md).
# SYSTEM_AUDIO=1 links the system libopus (and libfaac, faac >= 3.0, as Thingino's packages ship them) instead of
# building the bundled copies; AUDIO_CFLAGS points at their headers (opus.h is in include/opus).
TRANSCODE ?= 1
SYSTEM_AUDIO ?= 0
AUDIO_CFLAGS ?=
AUDIO_LIBS :=
AUDIO_LDLIBS :=
ifeq ($(SYSTEM_AUDIO),1)
AUDIO_LDLIBS := -lopus
ifeq ($(TRANSCODE),1)
AUDIO_LDLIBS += -lfaac
endif
else
AUDIO_LIBS := $(OUT)/libopus.a
AUDIO_CFLAGS += -I$(SRC)/opus/include
OPUS := $(SRC)/opus
include $(OPUS)/celt_sources.mk
include $(OPUS)/silk_sources.mk
include $(OPUS)/opus_sources.mk
OPUS_SRCS := $(addprefix $(OPUS)/,$(CELT_SOURCES) $(SILK_SOURCES) $(SILK_SOURCES_FIXED) $(OPUS_SOURCES))
ifeq ($(TRANSCODE),1)
AUDIO_LIBS += $(OUT)/libfaac.a
AUDIO_CFLAGS += -I$(SRC)/faac/include
FAAC := $(SRC)/faac
FAAC_SRCS := $(addprefix $(FAAC)/libfaac/,bitstream.c fft.c frame.c blockswitch.c util.c channels.c filtbank.c \
  tns.c quantize.c huff2.c huffdata.c stereo.c)
endif
endif
ifneq ($(TRANSCODE),1)
RHKD_SRCS := $(filter-out %/aacpipe.c,$(RHKD_SRCS))
endif
# rhkd's objects depend on the audio settings (a file rewritten only when they change), so switching recompiles them.
$(shell mkdir -p $(OUT); [ "$$(cat $(OUT)/.transcode 2>/dev/null)" = "$(TRANSCODE)$(SYSTEM_AUDIO)" ] || echo $(TRANSCODE)$(SYSTEM_AUDIO) > $(OUT)/.transcode)
# ADKVersion (HomeKit's accessory info) reads "<HAP_VERSION>;<HAP_BUILD>": rhkd's version and the source commit
# (docker-build.sh passes the git commit; package builds may pass HAP_BUILD, else "release"). ADK default: "Internal;<date>".
RHKD_VER := $(shell sed -n 's/^\#define RHKD_VERSION "\(.*\)"/\1/p' $(SRC)/rhkd/version.h)
HAP_BUILD ?= release
$(shell [ "$$(cat $(OUT)/.hapver 2>/dev/null)" = "rhkd-$(RHKD_VER);$(HAP_BUILD)" ] || echo "rhkd-$(RHKD_VER);$(HAP_BUILD)" > $(OUT)/.hapver)

obj = $(patsubst $(SRC)/%.c,$(OUT)/obj/%.o,$(1))
# Objects depend on the mbedTLS configuration (a file rewritten only when MBED_CONFIG or the header changes), so an
# incremental tree built with another configuration recompiles instead of mixing structure layouts.
MBED_CFG_ID := $(subst ',,$(subst ",,$(MBED_CONFIG))) $(shell cat $(SRC)/config/*.h 2>/dev/null | cksum)
$(shell [ "$$(cat $(OUT)/.mbedcfg 2>/dev/null)" = "$(MBED_CFG_ID)" ] || echo "$(MBED_CFG_ID)" > $(OUT)/.mbedcfg)

all: $(OUT)/hap-setupgen $(OUT)/rhkd

$(OUT)/obj/%.o: $(SRC)/%.c $(OUT)/.mbedcfg
	@mkdir -p $(dir $@)
	@echo CC $<
	@$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/libmbedcrypto.a: $(call obj,$(MBED_SRCS))
	$(CROSS)ar crs $@ $^

$(OUT)/libopus.a: $(call obj,$(OPUS_SRCS))
	$(CROSS)ar crs $@ $^
$(OUT)/libfaac.a: $(call obj,$(FAAC_SRCS))
	$(CROSS)ar crs $@ $^
$(OUT)/libhap.a: $(call obj,$(filter-out %/HAPPlatformSystemInit.c,$(ADK_SRCS)))
	$(CROSS)ar crs $@ $^

$(OUT)/hap-setupgen: $(call obj,$(GEN_SRCS) $(ADK)/PAL/HAPPlatformSystemInit.c) $(OUT)/libhap.a $(OUT)/libmbedcrypto.a
	$(CC) -o $@ -Wl,--start-group $^ -Wl,--end-group $(LDFLAGS)

$(call obj,$(ADK)/HAP/HAPVersion.c): CFLAGS += -DHAP_VERSION='"rhkd-$(RHKD_VER)"' -DHAP_BUILD='"$(HAP_BUILD)"'
$(call obj,$(ADK)/HAP/HAPVersion.c): $(OUT)/.hapver

# raptor-ipc wants GNU extensions; rhkd needs its headers.
$(call obj,$(RIPC_SRCS)): CFLAGS += -D_GNU_SOURCE -I$(SRC)/raptor-ipc/include
$(call obj,$(RHKD_SRCS)): CFLAGS += -I$(SRC)/rhkd -I$(SRC)/raptor-ipc/include -DRHKD_TRANSCODE=$(TRANSCODE)
$(call obj,$(RHKD_SRCS)): $(OUT)/.transcode
$(call obj,$(RHKD_SRCS)): CFLAGS += $(AUDIO_CFLAGS)
ifneq ($(OPUS_SRCS),)
$(call obj,$(OPUS_SRCS)): CFLAGS += -DOPUS_BUILD -DFIXED_POINT -DVAR_ARRAYS -DHAVE_LRINT -DHAVE_LRINTF \
  -I$(OPUS)/include -I$(OPUS)/celt -I$(OPUS)/silk -I$(OPUS)/silk/fixed -I$(OPUS) -w
endif
ifneq ($(FAAC_SRCS),)
$(call obj,$(FAAC_SRCS)): CFLAGS += -I$(FAAC)/include -I$(FAAC)/libfaac -DPACKAGE_VERSION=\"1.30\" -w
endif

$(OUT)/rhkd: $(call obj,$(RHKD_SRCS) $(RIPC_SRCS) $(ADK)/PAL/HAPPlatformSystemInit.c) $(OUT)/libhap.a $(OUT)/libmbedcrypto.a \
  $(AUDIO_LIBS)
	$(CC) -o $@ -Wl,--start-group $^ -Wl,--end-group $(LDFLAGS) $(AUDIO_LDLIBS) -latomic

clean:
	rm -rf $(OUT)
.PHONY: all clean

# Header dependencies (-MMD), so incremental builds recompile what a changed header affects.
-include $(shell find $(OUT)/obj -name '*.d' 2>/dev/null)
