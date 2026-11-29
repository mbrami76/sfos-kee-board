# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Shared settings of the test programs: no Qt, linked against the core library.
CONFIG += testcase
CONFIG -= qt
include($$PWD/../common.pri)

INCLUDEPATH += $$PWD/support
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a
include($$PWD/../core/core.pri)
