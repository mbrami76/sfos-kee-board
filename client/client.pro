# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The client library of the daemon socket: C++11, no Qt. Static; the layout plugin compiles the same
# sources (client.pri) as position-independent code.
TEMPLATE = lib
CONFIG += staticlib
CONFIG -= qt
TARGET = keeboardclient
include(../common.pri)
include(client.pri)
