# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Memory scan tool for the emulator evidence of R-SEC-5. Never installed.
TEMPLATE = app
TARGET = memscan
CONFIG -= qt testcase
include(../../common.pri)
SOURCES += memscan.cpp
