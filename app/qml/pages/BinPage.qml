// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."

// The Recycle Bin: restore, delete for good, empty. The confirmation names the number of entries and nothing else.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string message: ""

    Component.onCompleted: entries.loadBin()
    Connections {
        target: entries
        onVaultLocked: pageStack.pop(null)
        onEntriesReloaded: if (page.status === PageStatus.Active) entries.loadBin()
        onActDone: {
            page.message = code === 0 ? "" : Messages.result(code)
            if (code === 0 && op === EntriesLink.OpEmptyBin) page.message = qsTr("%n entries removed", "", number)
            entries.loadBin()
        }
    }

    SilicaListView {
        id: list
        anchors.fill: parent
        model: entries.binModel
        header: Column {
            width: list.width
            PageHeader { title: qsTr("Recycle Bin") }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.message.length > 0
                wrapMode: Text.WordWrap; color: Theme.highlightColor
                text: page.message
            }
        }
        PullDownMenu {
            MenuItem {
                text: qsTr("Empty the Recycle Bin")
                visible: list.count > 0
                onClicked: {
                    var n = list.count
                    Trust.run(vault, pageStack, function () {
                        var d = pageStack.push(Qt.resolvedUrl("CountDialog.qml"), { count: n })
                        d.accepted.connect(function () { entries.act(EntriesLink.OpEmptyBin, "") })
                    })
                }
            }
        }
        delegate: ListItem {
            id: item
            contentHeight: Math.max(Metrics.touch, Theme.itemSizeMedium)
            Label {
                anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: parent.right
                          rightMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                text: model.title.length > 0 ? model.title : qsTr("(no title)")
                truncationMode: TruncationMode.Fade
            }
            menu: ContextMenu {
                MenuItem {
                    text: qsTr("Restore")
                    onClicked: {
                        var id = model.entryId
                        Trust.run(vault, pageStack, function () { entries.act(EntriesLink.OpRestore, id) })
                    }
                }
                MenuItem {
                    text: qsTr("Delete for good")
                    onClicked: {
                        var id = model.entryId
                        Trust.run(vault, pageStack, function () {
                            var d = pageStack.push(Qt.resolvedUrl("CountDialog.qml"), { count: 1 })
                            d.accepted.connect(function () { entries.act(EntriesLink.OpPurge, id) })
                        })
                    }
                }
            }
        }
        VerticalScrollDecorator { }
        ViewPlaceholder { enabled: list.count === 0; text: qsTr("The Recycle Bin is empty") }
    }
}
