// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."
import "../components"

// The password generator (R-PWD-1 to R-PWD-5): length and character classes, remembered between runs in the
// same keys the keyboard's panel uses. The result is a secret like any other: it exists in a C++ buffer, shown
// only while it is held, wiped after ten seconds, at the background and at lock; Copy puts it on the clipboard
// through the guard.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string message: ""
    readonly property int flags: (lower.checked ? 1 : 0) | (upper.checked ? 2 : 0) | (digits.checked ? 4 : 0)
                                 | (symbols.checked ? 8 : 0) | (lookalike.checked ? 16 : 0)

    property bool loading: true
    function remember() { if (loading) return; appSettings.setKeegen(length.value, lower.checked, upper.checked, digits.checked, symbols.checked, lookalike.checked) }
    Component.onCompleted: {
        length.value = appSettings.keegenLength
        var f = appSettings.keegenFlags
        lower.checked = (f & 1) !== 0; upper.checked = (f & 2) !== 0; digits.checked = (f & 4) !== 0
        symbols.checked = (f & 8) !== 0; lookalike.checked = (f & 16) !== 0
        loading = false      // the options are read: from now on a change is remembered
    }
    Component.onDestruction: result.clear()
    Connections {
        target: entries
        onVaultLocked: pageStack.pop(null)
        onGenerated: page.message = code === 0 ? "" : Messages.result(code)
    }
    Connections {
        target: Qt.application
        onStateChanged: if (Qt.application.state !== Qt.ApplicationActive) result.clear()
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: col.height + Theme.paddingLarge
        Column {
            id: col
            width: page.width
            PageHeader { title: qsTr("Password generator") }
            Slider {
                id: length
                width: parent.width
                minimumValue: 8; maximumValue: 64; stepSize: 1
                label: qsTr("Length")
                valueText: Math.round(value)
                onReleased: page.remember()
            }
            TextSwitch { id: lower; width: parent.width; text: qsTr("Lower case"); onCheckedChanged: page.remember() }
            TextSwitch { id: upper; width: parent.width; text: qsTr("Upper case"); onCheckedChanged: page.remember() }
            TextSwitch { id: digits; width: parent.width; text: qsTr("Digits"); onCheckedChanged: page.remember() }
            TextSwitch { id: symbols; width: parent.width; text: qsTr("Symbols"); onCheckedChanged: page.remember() }
            TextSwitch { id: lookalike; width: parent.width; text: qsTr("No look-alike characters"); onCheckedChanged: page.remember() }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.message.length > 0
                wrapMode: Text.WordWrap; color: Theme.errorColor
                text: page.message
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                enabled: page.flags !== 0 && page.flags !== 16
                text: qsTr("Generate")
                onClicked: entries.generate(result, Math.round(length.value), page.flags)
            }
            Item {
                width: parent.width
                height: Math.max(Metrics.touch, Theme.itemSizeSmall)
                SecretInput {
                    id: result
                    anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: parent.right
                              rightMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                    height: parent.height
                    readOnly: true
                    revealed: true
                    wipeAfterMs: entries.revealMs
                    font.pixelSize: Theme.fontSizeMedium
                    font.family: Theme.fontFamily
                    textColor: Theme.primaryColor
                    Accessible.role: Accessible.StaticText
                    Accessible.name: qsTr("The generated password")
                }
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                enabled: result.length > 0
                text: qsTr("Copy")
                onClicked: { entries.copyInput(result); page.message = "" }
            }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                wrapMode: Text.WordWrap; color: Theme.secondaryColor; font.pixelSize: Theme.fontSizeExtraSmall
                text: qsTr("The password is not stored. Copy it, or open Edit on an entry and use Generate there.")
            }
        }
        VerticalScrollDecorator { }
    }
}
