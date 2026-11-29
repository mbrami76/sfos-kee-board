# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

TEMPLATE = app
TARGET = tst_iconlist
CONFIG += testcase
CONFIG -= qt
include(../../common.pri)

DEFINES += SRC_DIR=\\\"$$PWD/../..\\\"

SOURCES += tst_iconlist.cpp
