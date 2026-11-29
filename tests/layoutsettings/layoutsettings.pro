# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The layout settings test on the Qt JavaScript engine of the build target (needs QtQml; no node).
TEMPLATE = app
TARGET = tst_layoutsettings
QT = core qml
CONFIG += testcase console no_testcase_installs
CONFIG -= app_bundle
SOURCES += jsrun.cpp
# `make check` runs the program without arguments: it finds the files by the path of this folder.
DEFINES += SRC_DIR=\\\"$$PWD\\\"
