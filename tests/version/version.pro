# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_version
CONFIG += testcase
CONFIG -= qt
include(../../common.pri)

INCLUDEPATH += ../../core
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a

SOURCES += tst_version.cpp
