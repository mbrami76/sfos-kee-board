# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_search
include(../tests.pri)
SOURCES += tst_search.cpp
SOURCES += ../support/memvault.cpp
