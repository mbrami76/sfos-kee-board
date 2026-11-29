# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Command-line client of the daemon, for tests and diagnosis. It is shipped in the separate
# package sfos-keeboard-tools, never in the main package. It uses the client library only; Qt (D-Bus)
# is linked in debug-tools builds for `who`, which asks the session bus who owns the keyboard host's name.
TEMPLATE = app
TARGET = kbctl
include(../../common.pri)
SOURCES += kbctl.cpp
QMAKE_LFLAGS += -pie

debug_tools {
    QT = core dbus
    INCLUDEPATH += ..
    HEADERS += ../callerpolicy.h ../busowner.h
    SOURCES += ../callerpolicy.cpp ../busowner.cpp
} else {
    CONFIG -= qt
}

include(../../client/client.pri)
LIBS += -L$$OUT_PWD/../../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../../core/libkeeboardcore.a
include(../../core/core.pri)
target.path = /usr/bin
INSTALLS += target
