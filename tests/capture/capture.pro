# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_capture
include(../tests.pri)
SOURCES += tst_capture.cpp ../support/memvault.cpp
