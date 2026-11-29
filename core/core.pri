# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Include after the line that links libkeeboardcore: header path and the system libraries the
# static library needs.
INCLUDEPATH += $$PWD
LIBS += -lcrypto -lz -lpthread
