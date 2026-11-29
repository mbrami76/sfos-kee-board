// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

// The groups of the file as a flat list with the path as text. The recycle bin is not a place to move to. Picking
// one moves the entry at once.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string current: ""
    signal picked(string path)

    SilicaListView {
        anchors.fill: parent
        header: PageHeader { title: qsTr("Group") }
        model: entries.groups
        delegate: ListItem {
            visible: !modelData.isBin
            height: visible ? Math.max(Metrics.touch, Theme.itemSizeSmall) : 0
            contentHeight: height
            enabled: modelData.path !== page.current
            Label {
                anchors { left: parent.left; leftMargin: Theme.horizontalPageMargin; right: parent.right
                          rightMargin: Theme.horizontalPageMargin; verticalCenter: parent.verticalCenter }
                text: modelData.path
                truncationMode: TruncationMode.Fade
                color: modelData.path === page.current ? Theme.highlightColor : Theme.primaryColor
            }
            onClicked: { page.picked(modelData.path); pageStack.pop() }
        }
        VerticalScrollDecorator { }
    }
    Component.onCompleted: entries.loadGroups()
}
