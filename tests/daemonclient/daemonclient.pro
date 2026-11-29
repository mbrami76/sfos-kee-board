# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Host test of the layout's client (layout/plugin) against the real daemon code in the same event loop:
# the service, the socket server and the fixture vault, with a checker that trusts the server.
TEMPLATE = app
TARGET = tst_daemonclient
QT = core dbus gui testlib
CONFIG += testcase
include(../../common.pri)
INCLUDEPATH += ../support ../../core/third_party/argon2/include
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a
include(../../core/core.pri)
include(../../layout/plugin/plugin.pri)
include(../../daemon/daemon.pri)
SOURCES += tst_daemonclient.cpp ../support/fixture.cpp
