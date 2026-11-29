// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."
import "../components"

// One entry: the non-secret fields as text, the secrets masked with Reveal and Copy, the remembered apps with
// remove, and what the app does not edit (tags, custom fields) marked as read-only.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string entryId: ""
    property bool dirty: false          // this page never holds edits; the edit page does
    property var e: entries.entry
    property string notice: ""

    function reload() { entries.loadEntry(entryId) }
    Component.onCompleted: { entries.shownId = entryId; reload() }
    Component.onDestruction: if (entries.shownId === entryId) entries.shownId = ""
    // Set when the daemon refused the entry for want of trust: the proof page follows; coming back from it
    // without the trust leaves this page too.
    property bool needsProof: false
    onStatusChanged: if (status === PageStatus.Active) {
        if (needsProof && !vault.trusted) { leave.restart(); return }
        needsProof = false
        entries.shownId = entryId
        reload()
    }
    Timer {
        id: leave
        interval: 100
        onTriggered: {
            if (pageStack.busy) restart()
            else if (pageStack.currentPage === page) pageStack.pop()
        }
    }

    Connections {
        target: entries
        onVaultLocked: pageStack.pop(null)
        onEntriesReloaded: if (page.status === PageStatus.Active) page.reload()
        onEntryLoaded: {
            if (id !== page.entryId) return
            if (code === 13) page.needsProof = true
            if (code !== 0) page.notice = Messages.result(code)
            else if (page.notice === Messages.result(13)) page.notice = ""
        }
        onActDone: {
            if (id !== page.entryId) return
            if (code !== 0) { page.notice = Messages.result(code); return }
            if (op === EntriesLink.OpDelete && outcome === EntriesLink.Stored) pageStack.pop()
            else { page.notice = Messages.outcome(outcome); page.reload() }
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: col.height + Theme.paddingLarge
        PullDownMenu {
            MenuItem {
                text: qsTr("Delete")
                visible: page.e.canBin === true && page.e.inBin !== true
                onClicked: remorse.execute(qsTr("Moving to the Recycle Bin"), function () { entries.act(EntriesLink.OpDelete, page.entryId) })
            }
            MenuItem {
                text: qsTr("Edit")
                visible: page.e.inBin !== true
                onClicked: pageStack.push("EditPage.qml", { entryId: page.entryId })
            }
        }
        RemorsePopup { id: remorse }
        Column {
            id: col
            width: page.width
            PageHeader { title: page.e.title !== undefined && page.e.title !== "" ? page.e.title : qsTr("Entry") }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.notice.length > 0
                wrapMode: Text.WordWrap; color: Theme.highlightColor
                text: page.notice
            }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.e.pending === true
                wrapMode: Text.WordWrap; color: Theme.errorColor
                text: page.e.pendingConflict === true
                      ? qsTr("A change you made conflicts with the file. Open Edit to choose.")
                      : qsTr("A change could not be saved. Open Edit to try again.")
            }
            DetailItem { label: qsTr("User name"); value: page.e.username !== undefined ? page.e.username : ""; visible: value.length > 0 }
            DetailItem { label: qsTr("URL"); value: page.e.url !== undefined ? page.e.url : ""; visible: value.length > 0 }
            DetailItem { label: qsTr("Group"); value: page.e.group !== undefined ? page.e.group : "" }
            SecretRow { entryId: page.entryId; kind: EntriesLink.RevealPassword; label: qsTr("Password"); present: page.e.hasPassword === true }
            SecretRow { entryId: page.entryId; kind: EntriesLink.RevealTotp; label: qsTr("One-time code"); present: page.e.hasTotp === true }
            Column {
                width: parent.width
                visible: page.e.notes !== undefined && page.e.notes !== ""
                SectionHeader { text: qsTr("Notes") }
                Label {
                    x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                    wrapMode: Text.WordWrap
                    text: page.e.notes !== undefined ? page.e.notes : ""
                }
                Label {
                    x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                    visible: page.e.notesCut === true
                    wrapMode: Text.WordWrap; color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeExtraSmall
                    text: qsTr("The notes are longer than this page shows. They are not editable here.")
                }
            }
            Column {
                width: parent.width
                visible: page.e.apps !== undefined && page.e.apps.length > 0
                SectionHeader { text: qsTr("Remembered for these apps") }
                Repeater {
                    model: page.e.apps !== undefined ? page.e.apps : []
                    ListItem {
                        contentHeight: Math.max(Metrics.touch, Theme.itemSizeSmall)
                        Label {
                            anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: parent.right
                                      rightMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                            text: modelData
                            truncationMode: TruncationMode.Fade
                        }
                        menu: ContextMenu {
                            MenuItem { text: qsTr("Remove"); onClicked: entries.act(EntriesLink.OpRemoveApp, page.entryId, modelData) }
                        }
                    }
                }
            }
            // What the app does not edit: shown, marked, never changed.
            Column {
                width: parent.width
                visible: (page.e.tags !== undefined && page.e.tags.length > 0) || (page.e.fields !== undefined && page.e.fields.length > 0)
                SectionHeader { text: qsTr("Not editable here") }
                Label {
                    x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                    wrapMode: Text.WordWrap; color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeExtraSmall
                    text: qsTr("Tags and custom fields are kept as they are. Edit them in another KeePass program.")
                }
                DetailItem {
                    label: qsTr("Tags")
                    visible: page.e.tags !== undefined && page.e.tags.length > 0
                    value: page.e.tags !== undefined ? page.e.tags.join(", ") : ""
                }
                Repeater {
                    model: page.e.fields !== undefined ? page.e.fields : []
                    Item {
                        width: col.width
                        height: modelData.isProtected ? protectedRow.height : plain.height
                        DetailItem { id: plain; visible: !modelData.isProtected; label: modelData.name; value: modelData.value }
                        SecretRow {
                            id: protectedRow
                            visible: modelData.isProtected
                            entryId: page.entryId; kind: EntriesLink.RevealField; field: modelData.name; label: modelData.name
                        }
                    }
                }
            }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.e.hasHistory === true && page.e.historyCount > 0
                color: Theme.secondaryColor; font.pixelSize: Theme.fontSizeExtraSmall
                text: qsTr("%n earlier version(s) kept in the file", "", Number(page.e.historyCount) || 0)
            }
        }
        VerticalScrollDecorator { }
    }
}
