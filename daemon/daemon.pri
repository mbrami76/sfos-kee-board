# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The service without main() and without dconf, shared by the daemon and its test. Include after
# the line that links libkeeboardcore.
INCLUDEPATH += $$PWD
HEADERS += $$PWD/settings.h $$PWD/vaultservice.h $$PWD/mcewatcher.h $$PWD/servicepaths.h $$PWD/thumbnailer.h $$PWD/callerpolicy.h $$PWD/busowner.h $$PWD/socketserver.h
SOURCES += $$PWD/vaultservice.cpp $$PWD/mcewatcher.cpp $$PWD/servicepaths.cpp $$PWD/thumbnailer.cpp $$PWD/callerpolicy.cpp $$PWD/busowner.cpp $$PWD/socketserver.cpp
