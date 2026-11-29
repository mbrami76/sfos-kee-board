# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The vault daemon, started by a connection to its socket unit (dist/).
TEMPLATE = app
TARGET = sfos-keeboard-daemon
QT = core dbus gui
include(../common.pri)

LIBS += -L$$OUT_PWD/../core -lkeeboardcore
PRE_TARGETDEPS += $$OUT_PWD/../core/libkeeboardcore.a
include(../core/core.pri)
include(daemon.pri)

# dconf through mlite5; it is part of every Sailfish target.
CONFIG += link_pkgconfig
PKGCONFIG += mlite5

HEADERS += settings_mlite.h
SOURCES += main.cpp settings_mlite.cpp

# A position-independent executable: the vault daemon holds the secrets, so its code gets a random address.
QMAKE_LFLAGS += -pie

target.path = /usr/bin

units.path = /usr/lib/systemd/user
units.files = dist/sfos-keeboard-daemon.service dist/sfos-keeboard-daemon.socket
helper.path = /usr/libexec/sfos-keeboard
helper.files = dist/daemon-units.sh
helper.CONFIG += executable
# The link that enables the socket for the user session.
wants.path = /usr/lib/systemd/user/sockets.target.wants
wants.extra = mkdir -p $(INSTALL_ROOT)/usr/lib/systemd/user/sockets.target.wants && ln -sf ../sfos-keeboard-daemon.socket $(INSTALL_ROOT)/usr/lib/systemd/user/sockets.target.wants/sfos-keeboard-daemon.socket

INSTALLS += target units helper wants
