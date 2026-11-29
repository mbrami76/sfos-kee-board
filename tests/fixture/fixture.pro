# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Command-line tool that writes the fake database for the emulator tests. Never installed.
TEMPLATE = app
TARGET = mkfixture
include(../tests.pri)
CONFIG -= testcase
INCLUDEPATH += $$PWD/../../core/third_party/argon2/include
SOURCES += mkfixture.cpp ../support/fixture.cpp
