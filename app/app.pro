# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The Silica app. Unsandboxed: the package is not meant for the Harbour store.
TEMPLATE = app
TARGET = sfos-keeboard
CONFIG += link_pkgconfig
QT = core gui quick qml
include(../common.pri)
include(app.pri)

PKGCONFIG += sailfishapp mlite5

HEADERS += ../daemon/settings_mlite.h
SOURCES += main.cpp ../daemon/settings_mlite.cpp
OTHER_FILES += $$files(qml/*.qml, true)

target.path = /usr/bin
qml.files = qml
qml.path = /usr/share/sfos-keeboard
# The layout's own validation file: one source for the keyboard and the settings page.
validation.files = ../layout/layouts/KeeSettings.js
validation.path = /usr/share/sfos-keeboard
INSTALLS += target qml validation

# en, it, fr, de, es, pt; all but English are unvalidated drafts, listed in docs/translations-review.md.
TRANSLATIONS += translations/sfos-keeboard-en.ts translations/sfos-keeboard-it.ts \
    translations/sfos-keeboard-fr.ts translations/sfos-keeboard-de.ts translations/sfos-keeboard-es.ts translations/sfos-keeboard-pt.ts
include(../i18n.pri)
