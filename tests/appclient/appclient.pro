# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Host test of the app's C++ part (app/src): the wrapper of the daemon socket against the real daemon code in
# one event loop, the wiping password input and the settings with the validation file of the layout.
TEMPLATE = app
TARGET = tst_appclient
QT = core dbus gui qml quick testlib
CONFIG += testcase
include(../../common.pri)
INCLUDEPATH += ../support ../../core/third_party/argon2/include
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a
include(../../core/core.pri)
include(../../app/app.pri)
include(../../daemon/daemon.pri)
DEFINES += SRC_DIR=\\\"$$PWD\\\"
SOURCES += tst_appclient.cpp ../support/fixture.cpp
