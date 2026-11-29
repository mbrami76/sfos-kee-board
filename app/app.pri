# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The C++ part of the app that the host tests compile too (no Sailfish libraries).
CORE = $$PWD/../core
include($$PWD/../client/client.pri)
INCLUDEPATH += $$PWD/src $$CORE $$PWD/../daemon
HEADERS += $$PWD/src/secretinput.h $$PWD/src/vaultlink.h $$PWD/src/entrieslink.h $$PWD/src/appsettings.h $$PWD/../daemon/settings.h
SOURCES += $$PWD/src/secretinput.cpp $$PWD/src/vaultlink.cpp $$PWD/src/entrieslink.cpp $$PWD/src/appsettings.cpp \
    $$CORE/secretproto.cpp $$CORE/clipguard.cpp $$CORE/lockstate.cpp $$CORE/argcheck.cpp $$CORE/procident.cpp $$CORE/appident.cpp
LIBS += -lcrypto
