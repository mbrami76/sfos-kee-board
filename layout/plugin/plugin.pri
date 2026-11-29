# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Sources of the client; the plugin and its host test both compile them. The core files and the client
# library are compiled in (not linked as the static libraries), because a shared object needs
# position-independent code. No D-Bus: the layout reaches the daemon over its socket only.
CORE = $$PWD/../../core
include($$PWD/../../client/client.pri)
INCLUDEPATH += $$PWD $$CORE
HEADERS += $$PWD/daemonclient.h $$PWD/secretbuffer.h
SOURCES += $$PWD/daemonclient.cpp $$PWD/secretbuffer.cpp $$CORE/secretproto.cpp $$CORE/argcheck.cpp $$CORE/procident.cpp $$CORE/appident.cpp
LIBS += -lcrypto
