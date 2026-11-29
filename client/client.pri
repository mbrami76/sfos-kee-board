# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Sources of the client library. Needs the core headers; the core code (secretproto, argcheck, procident)
# is linked from the core library or compiled in by the includer.
INCLUDEPATH += $$PWD $$PWD/../core
HEADERS += $$PWD/kbclient.h
SOURCES += $$PWD/kbclient.cpp
