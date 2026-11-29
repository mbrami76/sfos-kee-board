// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

// The built-in icons of KeePass (0 to 68) and the default. Custom icons of the file are shown and kept, not made.
Page {
    id: page
    allowedOrientations: Orientation.All
    signal picked(string reference)
    readonly property int cell: Math.max(Metrics.touch * 1.3, Theme.itemSizeMedium)

    SilicaGridView {
        id: grid
        anchors.fill: parent
        cellWidth: Math.floor(width / Math.max(3, Math.floor(width / page.cell)))
        cellHeight: cellWidth
        header: PageHeader { title: qsTr("Icon") }
        model: 69
        delegate: BackgroundItem {
            width: grid.cellWidth; height: grid.cellHeight
            Image {
                id: pic
                anchors.centerIn: parent
                width: Theme.iconSizeMedium; height: width
                fillMode: Image.PreserveAspectFit
                function look() { var p = entries.iconPath("builtin:" + index); source = p !== "" ? "file://" + p : "" }
                Component.onCompleted: look()
                Connections { target: entries; onIconPathReady: if (reference === "builtin:" + index) pic.look() }
            }
            Accessible.role: Accessible.Button
            Accessible.name: qsTr("Icon %1").arg(index)
            onClicked: { page.picked("builtin:" + index); pageStack.pop() }
        }
        footer: Item {
            width: grid.width
            height: Math.max(defaultButton.implicitHeight, Metrics.touch) + Theme.paddingLarge
            Button {
                id: defaultButton
                anchors.centerIn: parent
                text: qsTr("Default icon")
                onClicked: { page.picked(""); pageStack.pop() }
            }
        }
        VerticalScrollDecorator { }
    }
}
