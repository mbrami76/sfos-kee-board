# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The QML module it.michelebrami.keeboard, loaded by the layout inside the keyboard process.
TEMPLATE = lib
CONFIG += plugin
QT = core qml gui quick
TARGET = keeboardplugin
include(../../common.pri)
include(plugin.pri)
HEADERS += secretlabel.h
SOURCES += plugin.cpp secretlabel.cpp

# The module directory is fixed by installed layouts (it is the import path of the keyboard host).
module.path = $$[QT_INSTALL_QML]/it/michelebrami/keeboard
module.files = qmldir
target.path = $$module.path
INSTALLS += target module
