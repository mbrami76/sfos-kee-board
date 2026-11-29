// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."

// A secret of an entry: masked until the user asks. Reveal puts the value into a read-only input in C++ (never a
// QML string), which wipes itself after ten seconds; Copy puts it on the clipboard through the guard that clears it
// after about twenty seconds. The row hides at once when the page is left, the app goes to the background or the
// vault locks.
Item {
    id: row
    property string entryId: ""
    property int kind: EntriesLink.RevealPassword
    property string field: ""
    property string label: ""
    property bool present: true
    property string message: ""
    property bool shown: view.length > 0
    property int secondsLeft: 0

    width: parent ? parent.width : Theme.itemSizeHuge
    height: col.height
    visible: present

    function hide() { view.clear(); message = "" }

    Connections {
        target: entries
        onRevealDone: {
            if (row.pendingReveal) {
                row.pendingReveal = false
                if (code === 0 && shown) { row.secondsLeft = secondsLeft; row.message = "" }
                else if (code === 0) row.message = qsTr("Too long to show here. Copy still works.")
                else row.message = Messages.result(code)
            }
        }
        onCopyDone: {
            if (row.pendingCopy) {
                row.pendingCopy = false
                row.message = code === 0 ? qsTr("Copied. The clipboard is cleared in about 20 seconds.") : Messages.result(code)
            }
        }
        onVaultLocked: row.hide()
    }
    property bool pendingReveal: false
    property bool pendingCopy: false

    Connections {
        target: Qt.application
        onStateChanged: if (Qt.application.state !== Qt.ApplicationActive) row.hide()
    }
    Component.onDestruction: view.clear()

    Column {
        id: col
        width: parent.width
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            text: row.label
            color: Theme.secondaryHighlightColor
            font.pixelSize: Theme.fontSizeSmall
        }
        Item {
            width: parent.width
            height: Math.max(Metrics.touch, Theme.itemSizeSmall)
            SecretInput {
                id: view
                anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: buttons.left; verticalCenter: parent.verticalCenter }
                height: parent.height
                readOnly: true
                revealed: true
                font.pixelSize: Theme.fontSizeMedium
                font.family: Theme.fontFamily
                textColor: Theme.primaryColor
                Accessible.role: Accessible.StaticText
                Accessible.name: row.label
            }
            Label {
                anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                visible: view.length === 0
                text: row.kind === EntriesLink.RevealTotp ? qsTr("Code hidden") : qsTr("Hidden")
                color: Theme.secondaryColor
            }
            Row {
                id: buttons
                anchors { right: parent.right; rightMargin: Theme.horizontalPageMargin - Theme.paddingMedium; verticalCenter: parent.verticalCenter }
                IconButton {
                    width: Metrics.touch; height: width
                    icon.source: view.length > 0 ? "image://theme/icon-splus-hide-password" : "image://theme/icon-splus-show-password"
                    Accessible.role: Accessible.Button
                    Accessible.name: view.length > 0 ? qsTr("Hide") : qsTr("Reveal")
                    onClicked: {
                        if (view.length > 0) row.hide()
                        else { row.pendingReveal = true; entries.reveal(view, row.entryId, row.kind, row.field) }
                    }
                }
                IconButton {
                    width: Metrics.touch; height: width
                    icon.source: "image://theme/icon-m-clipboard"
                    Accessible.role: Accessible.Button
                    Accessible.name: qsTr("Copy")
                    onClicked: { row.pendingCopy = true; entries.copySecret(row.entryId, row.kind, row.field) }
                }
            }
        }
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            visible: row.kind === EntriesLink.RevealTotp && view.length > 0
            text: qsTr("%n second(s) left in this period", "", row.secondsLeft)
            color: Theme.secondaryColor
            font.pixelSize: Theme.fontSizeExtraSmall
        }
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            visible: row.message.length > 0
            wrapMode: Text.WordWrap
            text: row.message
            color: Theme.secondaryHighlightColor
            font.pixelSize: Theme.fontSizeExtraSmall
        }
    }
}
