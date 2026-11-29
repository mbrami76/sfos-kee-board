# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Conf block and QML of the layout, in the directory the Sailfish keyboard reads its layouts from, and the
# script the package scripts use to take the layout out of the keyboard settings.
TEMPLATE = aux
layouts.path = /usr/share/maliit/plugins/com/jolla/layouts
layouts.files = $$PWD/../layouts/keeboard.qml $$PWD/../layouts/KeeCompactKeyboard.qml $$PWD/../layouts/KeeEntryPanel.qml $$PWD/../layouts/KeeDraftPanel.qml $$PWD/../layouts/KeeGenPanel.qml $$PWD/../layouts/KeeApprovalPanel.qml $$PWD/../layouts/KeeChip.qml $$PWD/../layouts/KeeKey.qml $$PWD/../layouts/KeeRepeat.qml $$PWD/../layouts/KeeHoldArea.qml $$PWD/../layouts/KeeAskBar.qml $$PWD/../layouts/KeeFieldsPanel.qml $$PWD/../layouts/KeeSettings.js $$PWD/../layouts/KeeInput.js $$files($$PWD/../layouts/Kee*.svg) $$PWD/../layouts/layouts_keeboard.conf
reset.path = /usr/libexec/sfos-keeboard
reset.files = $$PWD/../dist/layout-reset.sh
reset.CONFIG += executable
# The layout's strings are translated by the QML module (plugin.cpp installs the translator in the keyboard host).
TRANSLATIONS += ../translations/sfos-keeboard-layout-en.ts ../translations/sfos-keeboard-layout-it.ts \
    ../translations/sfos-keeboard-layout-fr.ts ../translations/sfos-keeboard-layout-de.ts \
    ../translations/sfos-keeboard-layout-es.ts ../translations/sfos-keeboard-layout-pt.ts
include(../../i18n.pri)
INSTALLS += layouts reset
OTHER_FILES += $$PWD/../layouts/keeboard.qml $$PWD/../layouts/KeeCompactKeyboard.qml $$PWD/../layouts/KeeEntryPanel.qml $$PWD/../layouts/KeeDraftPanel.qml $$PWD/../layouts/KeeGenPanel.qml $$PWD/../layouts/KeeApprovalPanel.qml $$PWD/../layouts/KeeChip.qml $$PWD/../layouts/KeeKey.qml $$PWD/../layouts/KeeRepeat.qml $$PWD/../layouts/KeeHoldArea.qml $$PWD/../layouts/KeeAskBar.qml $$PWD/../layouts/KeeFieldsPanel.qml $$PWD/../layouts/KeeSettings.js $$PWD/../layouts/KeeInput.js $$files($$PWD/../layouts/Kee*.svg) $$PWD/../dist/layout-reset.sh
