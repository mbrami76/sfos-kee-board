// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

// Reads on open, writes on change (R-SET-1). The values come from and go to dconf through appSettings, which
// validates with the same file as the keyboard layout, so a value shown here is a value the keyboard uses.
Page {
    id: page
    allowedOrientations: Orientation.All
    readonly property real touch: Metrics.touch
    readonly property var timeouts: [30, 60, 120, 300, 600, 1800, 3600, 0]
    property string actionMessage: ""
    // A command name as the user knows it: the last part ("/usr/bin/harbour-x" gives "harbour-x").
    function appName(command) {
        var colon = command.indexOf(":")
        var tail = colon >= 0 ? command.substring(colon + 1) : command
        return tail.substring(tail.lastIndexOf("/") + 1)
    }

    function languageName(code) {
        switch (code) {
        case "de": return qsTr("German")
        case "fr": return qsTr("French")
        case "es": return qsTr("Spanish")
        case "it": return qsTr("Italian")
        case "pt": return qsTr("Portuguese")
        }
        return code
    }
    function arrangementName(a) {
        switch (a) {
        case "qwerty": return "QWERTY"
        case "qwertz": return "QWERTZ"
        case "azerty": return "AZERTY"
        }
        return a
    }
    function timeoutIndex() {
        var t = appSettings.timeoutSeconds
        for (var i = 0; i < timeouts.length; ++i) if (timeouts[i] === t) return i
        return -1
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge
        Column {
            id: column
            width: page.width
            PageHeader { title: qsTr("Settings") }

            SectionHeader { text: qsTr("Keyboard") }
            ComboBox {
                id: arrangement
                label: qsTr("Arrangement")
                menu: ContextMenu {
                    Repeater {
                        model: appSettings.arrangements()
                        MenuItem {
                            text: page.arrangementName(modelData)
                            onClicked: appSettings.setArrangement(modelData)
                        }
                    }
                }
                function sync() { currentIndex = appSettings.arrangements().indexOf(appSettings.arrangement) }
                Component.onCompleted: sync()
                Connections { target: appSettings; onChanged: arrangement.sync() }
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                font.pixelSize: Theme.fontSizeExtraSmall
                color: Theme.secondaryColor
                text: qsTr("Languages whose accents the compact keyboard offers")
            }
            Repeater {
                model: appSettings.languages()
                TextSwitch {
                    text: page.languageName(modelData)
                    height: Math.max(implicitHeight, page.touch)
                    checked: appSettings.accentLanguages.indexOf(modelData) >= 0
                    automaticCheck: false
                    onClicked: appSettings.setAccentLanguage(modelData, !checked)
                }
            }
            ComboBox {
                id: side
                label: qsTr("List side in landscape")
                menu: ContextMenu {
                    MenuItem { text: qsTr("Left"); onClicked: appSettings.setListSide("left") }
                    MenuItem { text: qsTr("Right"); onClicked: appSettings.setListSide("right") }
                }
                function sync() { currentIndex = appSettings.listSide === "left" ? 0 : 1 }
                Component.onCompleted: sync()
                Connections { target: appSettings; onChanged: side.sync() }
            }
            TextSwitch {
                height: Math.max(implicitHeight, page.touch)
                text: qsTr("Clear the keyboard after typing a secret")
                checked: appSettings.clearKeyboardAfterSecret
                automaticCheck: false
                onClicked: appSettings.setClearKeyboardAfterSecret(!checked)
            }

            SectionHeader { text: qsTr("Vault") }
            ComboBox {
                id: timeout
                label: qsTr("Lock after")
                menu: ContextMenu {
                    Repeater {
                        model: page.timeouts
                        MenuItem {
                            text: Messages.timeoutText(modelData)
                            onClicked: appSettings.setTimeoutSeconds(modelData)
                        }
                    }
                }
                // A value outside the list (set by hand) is shown as it is and changes only when a choice is made.
                description: page.timeoutIndex() < 0 ? qsTr("Current value: %1").arg(Messages.timeoutText(appSettings.timeoutSeconds)) : ""
                function sync() { currentIndex = page.timeoutIndex() }
                Component.onCompleted: sync()
                Connections { target: appSettings; onChanged: timeout.sync() }
            }
            TextField {
                id: username
                width: parent.width
                label: qsTr("Default user name")
                placeholderText: label
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                text: appSettings.defaultUsername
                errorHighlight: !appSettings.validUsername(text)
                EnterKey.iconSource: "image://theme/icon-m-enter-close"
                EnterKey.onClicked: focus = false
                onActiveFocusChanged: if (!activeFocus && !errorHighlight) appSettings.setDefaultUsername(text)
            }

            // The apps lists come from the daemon and need the unlocked vault (R-SEL-9, R-SEL-10); a locked vault shows
            // no list, never an old one.
            Connections {
                target: vault
                onStateChanged: if (vault.state === "unlocked") vault.loadAppLists()
                onAppActionDone: page.actionMessage = code === 0 ? "" : Messages.result(code)
            }
            Component.onCompleted: if (vault.state === "unlocked") vault.loadAppLists()

            SectionHeader { text: qsTr("Apps never remembered") }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                visible: vault.state !== "unlocked"
                text: qsTr("Unlock the vault to see and change the app lists.")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                visible: vault.state === "unlocked" && vault.appListsState === "ready" && vault.neverNames.length === 0
                text: qsTr("No app is on the list.")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.highlightColor
                visible: vault.state === "unlocked" && vault.appListsState === "error"
                text: qsTr("The lists could not be read.")
            }
            Repeater {
                model: vault.state === "unlocked" ? vault.neverNames : []
                ListItem {
                    id: neverItem
                    contentHeight: Math.max(Theme.itemSizeSmall, page.touch)
                    Label {
                        anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: removeNever.left; verticalCenter: parent.verticalCenter }
                        truncationMode: TruncationMode.Fade
                        text: page.appName(modelData)
                    }
                    IconButton {
                        id: removeNever
                        anchors { right: parent.right; rightMargin: Theme.horizontalPageMargin - Theme.paddingMedium; verticalCenter: parent.verticalCenter }
                        width: page.touch; height: page.touch
                        icon.source: "image://theme/icon-m-clear"
                        Accessible.name: qsTr("Ask again for this app")
                        onClicked: vault.removeNever(modelData)
                    }
                }
            }

            SectionHeader { text: qsTr("Remembered apps") }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                visible: vault.state === "unlocked" && vault.appListsState === "ready" && vault.appLinks.length === 0
                text: qsTr("No entry is remembered for an app.")
            }
            Repeater {
                model: vault.state === "unlocked" ? vault.appLinks : []
                ListItem {
                    contentHeight: Math.max(Theme.itemSizeMedium, page.touch)
                    Column {
                        anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: forgetButton.left; verticalCenter: parent.verticalCenter }
                        Label { width: parent.width; truncationMode: TruncationMode.Fade; text: modelData.title }
                        Label {
                            width: parent.width
                            truncationMode: TruncationMode.Fade
                            font.pixelSize: Theme.fontSizeExtraSmall
                            color: Theme.secondaryColor
                            text: modelData.display
                        }
                    }
                    IconButton {
                        id: forgetButton
                        anchors { right: parent.right; rightMargin: Theme.horizontalPageMargin - Theme.paddingMedium; verticalCenter: parent.verticalCenter }
                        width: page.touch; height: page.touch
                        icon.source: "image://theme/icon-m-clear"
                        Accessible.name: qsTr("Forget this app for this entry")
                        onClicked: {
                            var id = modelData.id, command = modelData.command
                            Trust.run(vault, pageStack, function () { vault.forgetApp(id, command) })
                        }
                    }
                }
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                visible: vault.state === "unlocked" && vault.appLinksTotal > vault.appLinks.length
                text: qsTr("%1 more are not shown.").arg(vault.appLinksTotal - vault.appLinks.length)
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                color: Theme.highlightColor
                visible: page.actionMessage !== ""
                text: page.actionMessage
            }
        }
    }
}
