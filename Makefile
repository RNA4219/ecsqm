# SPDX-License-Identifier: LicenseRef-RNA-TPSAL-1.0 AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 R_N_A (Original developer: RNA4219)
CC ?= cc
CFLAGS ?= -O3 -Wall -Wextra -Werror
override CPPFLAGS += -Iinclude -D__USE_MINGW_ANSI_STDIO=1
override CFLAGS := -std=c11 $(CFLAGS)

TARGET_TRIPLE := $(shell $(CC) -dumpmachine 2>/dev/null)
ifneq (,$(findstring mingw,$(TARGET_TRIPLE))$(findstring windows,$(TARGET_TRIPLE)))
    EXE_EXT := .exe
    LDLIBS := -lws2_32
else ifeq ($(OS),Windows_NT)
    EXE_EXT := .exe
    LDLIBS := -lws2_32
else
    EXE_EXT :=
    LDLIBS := -lm
endif

CORE_SRCS := \
    src/ecsqm_crypto.c \
    src/ecsqm_json.c \
    src/ecsqm_sanitize.c \
    src/ecsqm_control_and_ledger.c \
    src/ecsqm_oracles.c \
    src/ecsqm_calibration.c \
    src/ecsqm_assurance.c \
    src/ecsqm_econ_and_drift.c \
    src/ecsqm_kb_and_closedloop.c \
    src/ecsqm_cli.c

.PHONY: all test sanitize clean

all: ecsqm$(EXE_EXT) test_ecsqm$(EXE_EXT)

ecsqm$(EXE_EXT): $(CORE_SRCS) include/ecsqm.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CORE_SRCS) -o $@ $(LDLIBS)

test_ecsqm$(EXE_EXT): $(CORE_SRCS) tests/test_ecsqm_c.c include/ecsqm.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DECSQM_NO_CLI_MAIN=1 $(CORE_SRCS) tests/test_ecsqm_c.c -o $@ $(LDLIBS)

test: test_ecsqm$(EXE_EXT)
	./test_ecsqm$(EXE_EXT)

sanitize: ecsqm$(EXE_EXT)
	./ecsqm$(EXE_EXT) sanitize-check --root . --json

clean:
	rm -f ecsqm ecsqm.exe test_ecsqm test_ecsqm.exe *.o
