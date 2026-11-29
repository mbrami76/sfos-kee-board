// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"
import ".."

// The unlock page. The master password is typed here at every unlock (until the platform unlock of a later
// task); nothing about it is stored. Written so that a second method can be added as another section.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string message: ""

    function wipe() { entry.clearAll() }
    function submit() {
        if (entry.input.length === 0) { message = Messages.result(107); return }
        message = ""
        // The bytes leave the input at once; the mask and the visible text go with them.
        vault.unlockWith(entry.input)
        entry.hide()
        Qt.inputMethod.hide()
    }

    Connections {
        target: vault
        onUnlockFinished: {
            if (code === 0) {
                page.wipe()
                pageStack.pop()
            } else {
                page.message = Messages.result(code)
            }
        }
    }

    // The password never survives leaving the page, a lock, or the app going to the background.
    onStatusChanged: if (status === PageStatus.Deactivating || status === PageStatus.Inactive) wipe()
    Component.onDestruction: wipe()
    Connections {
        target: Qt.application
        onStateChanged: if (Qt.application.state !== Qt.ApplicationActive) page.wipe()
    }
    Connections {
        target: vault
        onStateChanged: if (vault.state === "unlocked" || vault.state === "unreachable") page.wipe()
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height
        Column {
            id: column
            width: page.width
            spacing: Theme.paddingLarge
            PageHeader { title: qsTr("Unlock") }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                text: vault.fileName
            }
            // Method 1: the master password.
            PasswordEntry {
                id: entry
                label: qsTr("Master password")
                enabled: vault.state !== "unlocking"
                onAccepted: page.submit()
            }
            // The master password was changed elsewhere while the vault was unlocked (lock reason 5).
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                visible: vault.state === "locked" && vault.lockReason === 5
                color: Theme.errorColor
                text: qsTr("The database password changed, unlock again")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                visible: text.length > 0
                color: Theme.errorColor
                text: page.message
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.secondaryColor
                text: qsTr("Hide the keyboard after typing. The password is sent to the vault daemon and is not stored.")
            }
            BusyIndicator {
                anchors.horizontalCenter: parent.horizontalCenter
                size: BusyIndicatorSize.Medium
                running: vault.state === "unlocking"
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Unlock")
                enabled: vault.state !== "unlocking" && vault.state !== "unreachable"
                onClicked: page.submit()
            }
        }
    }
}
