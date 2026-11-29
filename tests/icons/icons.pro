# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_icons
include(../tests.pri)
INCLUDEPATH += $$PWD/../../core/third_party/argon2/include
SOURCES += tst_icons.cpp ../support/memvault.cpp
