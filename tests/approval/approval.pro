# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_approval
include(../tests.pri)
DEFINES += SRCROOT=\\\"$$PWD/../..\\\"
SOURCES += tst_approval.cpp
