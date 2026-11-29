// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

// The entries: a search field and a flat list, each row with its icon and, under the title, the group path. The
// list is paged by the daemon (50 rows a request) and asks for more when the end is near.
Page {
    id: page
    allowedOrientations: Orientation.All

    property string query: ""
    Component.onCompleted: entries.search("")
    // Back from an entry (a change, a delete): the list is read again, with the same query.
    onStatusChanged: if (status === PageStatus.Active) entries.search(page.query)

    Connections {
        target: entries
        onVaultLocked: pageStack.pop(null)
        onEntriesReloaded: if (page.status === PageStatus.Active) entries.search(page.query)
    }

    SilicaListView {
        id: list
        anchors.fill: parent
        model: entries.model
        currentIndex: -1
        header: Column {
            width: list.width
            PageHeader { title: qsTr("Entries"); description: entries.total > 0 ? qsTr("%n entries", "", entries.total) : "" }
            SearchField {
                id: search
                width: parent.width
                placeholderText: qsTr("Search")
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                EnterKey.iconSource: "image://theme/icon-m-enter-close"
                EnterKey.onClicked: focus = false
                onTextChanged: { page.query = text; searchTimer.restart() }
            }
        }
        PullDownMenu {
            MenuItem { text: qsTr("Recycle Bin"); onClicked: pageStack.push("BinPage.qml") }
            MenuItem {
                text: qsTr("Password generator")
                onClicked: Trust.run(vault, pageStack, function () { pageStack.push(Qt.resolvedUrl("KeeGenPage.qml")) })
            }
            MenuItem { text: qsTr("Lock"); onClicked: vault.lockVault() }
        }
        delegate: ListItem {
            id: item
            contentHeight: Math.max(Metrics.touch, Theme.itemSizeMedium)
            onClicked: {
                var id = model.entryId
                Trust.run(vault, pageStack, function () { pageStack.push(Qt.resolvedUrl("EntryPage.qml"), { entryId: id }) })
            }
            Image {
                id: icon
                anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                width: Theme.iconSizeMedium; height: width
                fillMode: Image.PreserveAspectFit
                source: model.iconPath !== "" ? "file://" + model.iconPath : ""
                smooth: true
            }
            Label {
                id: title
                anchors { left: icon.right; leftMargin: Theme.paddingMedium; right: parent.right; rightMargin: Theme.horizontalPageMargin
                          top: parent.top; topMargin: Theme.paddingSmall }
                text: model.title.length > 0 ? model.title : qsTr("(no title)")
                truncationMode: TruncationMode.Fade
                color: item.highlighted ? Theme.highlightColor : Theme.primaryColor
            }
            Label {
                anchors { left: title.left; right: title.right; top: title.bottom }
                text: model.username.length > 0 ? model.username + "  \u00b7  " + model.group : model.group
                truncationMode: TruncationMode.Fade
                color: item.highlighted ? Theme.secondaryHighlightColor : Theme.secondaryColor
                font.pixelSize: Theme.fontSizeExtraSmall
            }
        }
        onAtYEndChanged: if (atYEnd) entries.loadMore()
        onContentYChanged: if (contentHeight - contentY - height < 3 * Theme.itemSizeMedium) entries.loadMore()
        VerticalScrollDecorator { }
        ViewPlaceholder {
            enabled: list.count === 0 && entries.listState !== "loading"
            text: entries.listState === "error" ? qsTr("The entries could not be read") : qsTr("No entries")
        }
    }
    Timer { id: searchTimer; interval: 250; onTriggered: entries.search(page.query) }
}
