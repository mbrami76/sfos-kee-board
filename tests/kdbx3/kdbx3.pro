# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_kdbx3
include(../tests.pri)
INCLUDEPATH += $$PWD/../../core/third_party/argon2/include
HEADERS += reference.h
SOURCES += tst_kdbx3.cpp ../support/fixture.cpp
