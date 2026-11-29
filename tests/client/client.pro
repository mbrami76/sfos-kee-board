# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_client
include(../tests.pri)
include(../../client/client.pri)
SOURCES += tst_client.cpp
