// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import Sailfish.Pickers 1.0
import ".."

Page {
    id: page
    allowedOrientations: Orientation.All
    property string pathMessage: ""
    // Set when a file was accepted; the unlock page is shown as soon as this page is on top again (the picker
    // closes itself first).
    property bool wantUnlock: false

    onStatusChanged: {
        if (status === PageStatus.Active && wantUnlock) {
            wantUnlock = false
            if (vault.state === "locked") pageStack.push("UnlockPage.qml")
        }
    }

    readonly property real touch: Metrics.touch

    function chooseFile() {
        pageStack.push(filePicker)
    }
    // Choosing another file while the vault is open asks first, and locks.
    function askThenChoose() {
        if (vault.state === "unlocked") {
            var d = pageStack.push("ConfirmDialog.qml", {})
            d.accepted.connect(function () { vault.lockVault(); page.chooseFile() })
        } else {
            chooseFile()
        }
    }

    Component {
        id: filePicker
        FilePickerPage {
            nameFilters: ["*.kdbx"]
            title: qsTr("Choose the database")
            onSelectedContentPropertiesChanged: {
                var p = selectedContentProperties.filePath
                if (p) { page.pathMessage = ""; vault.setDatabasePath(p) }
            }
        }
    }

    Connections {
        target: vault
        onPathSet: {
            if (code === 0) {
                page.pathMessage = ""
                if (page.status === PageStatus.Active) { if (vault.state === "locked") pageStack.push("UnlockPage.qml") }
                else page.wantUnlock = true
            } else {
                page.pathMessage = Messages.result(code)
            }
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge
        PullDownMenu {
            MenuItem { text: qsTr("About"); onClicked: pageStack.push("AboutPage.qml") }
            MenuItem { text: qsTr("Settings"); onClicked: pageStack.push("SettingsPage.qml") }
        }
        Column {
            id: column
            width: page.width
            spacing: Theme.paddingLarge
            PageHeader { title: "Kee-Board" }

            // The daemon cannot be used.
            Column {
                width: parent.width
                spacing: Theme.paddingLarge
                visible: vault.state === "unreachable"
                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    wrapMode: Text.WordWrap
                    color: Theme.errorColor
                    text: Messages.daemon(vault.errorCode)
                }
                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    height: Math.max(implicitHeight, page.touch)
                    text: qsTr("Retry")
                    onClicked: vault.retry()
                }
            }

            // The state of the vault.
            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: vault.state !== "unreachable" && vault.state !== "unknown"
                DetailItem {
                    label: qsTr("State")
                    value: vault.state === "unlocked" ? qsTr("Unlocked")
                           : vault.state === "unlocking" ? qsTr("Opening") : qsTr("Locked")
                }
                DetailItem {
                    label: qsTr("Database")
                    visible: vault.fileName.length > 0
                    value: vault.fileName
                }
                DetailItem {
                    label: qsTr("Entries")
                    visible: vault.state === "unlocked"
                    value: vault.entryCount
                }
                DetailItem {
                    label: qsTr("Format")
                    visible: vault.state === "unlocked" && vault.databaseFormat.length > 0
                    value: vault.databaseFormat
                }
                DetailItem {
                    label: qsTr("Key derivation rounds")
                    visible: vault.state === "unlocked" && vault.kdfRounds.length > 0
                    value: vault.kdfRounds
                }
                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    visible: vault.state === "unlocked" && vault.olderFormat
                    wrapMode: Text.WordWrap
                    color: Theme.secondaryHighlightColor
                    text: qsTr("Older format, saved in the same format")
                }
                DetailItem {
                    label: qsTr("Locks after")
                    visible: vault.state === "unlocked"
                    value: Messages.timeoutText(vault.timeoutSeconds)
                }
                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    visible: vault.fileName.length === 0
                    wrapMode: Text.WordWrap
                    color: Theme.secondaryHighlightColor
                    text: qsTr("No database is chosen yet.")
                }
                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * x
                    visible: page.pathMessage.length > 0
                    wrapMode: Text.WordWrap
                    color: Theme.errorColor
                    text: page.pathMessage
                }
                BusyIndicator {
                    anchors.horizontalCenter: parent.horizontalCenter
                    size: BusyIndicatorSize.Medium
                    running: vault.state === "unlocking"
                }
                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    height: Math.max(implicitHeight, page.touch)
                    visible: vault.state === "locked" && vault.fileName.length > 0
                    text: qsTr("Unlock")
                    onClicked: pageStack.push("UnlockPage.qml")
                }
                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    height: Math.max(implicitHeight, page.touch)
                    visible: vault.state === "unlocked"
                    text: qsTr("Entries")
                    onClicked: pageStack.push("EntriesPage.qml")
                }
                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    height: Math.max(implicitHeight, page.touch)
                    visible: vault.state === "unlocked"
                    text: qsTr("Lock")
                    onClicked: vault.lockVault()
                }
                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    height: Math.max(implicitHeight, page.touch)
                    visible: vault.state !== "unlocking"
                    text: vault.fileName.length > 0 ? qsTr("Choose another file") : qsTr("Choose a file")
                    onClicked: page.askThenChoose()
                }
            }
        }
    }
}
