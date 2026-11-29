# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_daemon
QT = core dbus gui
CONFIG += testcase
include(../../common.pri)
INCLUDEPATH += ../support ../../core/third_party/argon2/include
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a
include(../../core/core.pri)
include(../../client/client.pri)
include(../../daemon/daemon.pri)
SOURCES += tst_daemon.cpp ../support/fixture.cpp

# The contract files are read by a test.
DEFINES += SRCDIR=\\\"$$PWD/../..\\\"
