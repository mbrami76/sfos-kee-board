// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// An area that acts after the same hold as the Type keys (R-LAY-5): the layout times it, a bar fills the area, a
// release before the end is a tap. Used outside the main view, where a value is typed or shown.
import QtQuick 2.0
import Sailfish.Silica 1.0

Item {
    id: area

    property var holder: null            // the layout: startHold(), cancelHold(), holdKey, holdFraction
    property real mm: 10
    property bool keeps: false           // a list under the area may not take the finger away (a flick)
    readonly property bool holding: holder !== null && holder.holdKey === area
    signal held()
    signal tapped()
    function activate() { held() }

    Rectangle {
        visible: area.holding
        anchors { left: parent.left; bottom: parent.bottom }
        height: 1.8 * area.mm
        width: area.holding ? parent.width * area.holder.holdFraction : 0
        color: Theme.highlightColor
        border.width: 1; border.color: Theme.rgba(Theme.highlightDimmerColor, 0.9)
    }
    MouseArea {
        anchors.fill: parent
        preventStealing: area.keeps
        onPressed: if (area.holder) area.holder.startHold(area)
        onReleased: {
            var was = area.holding
            if (area.holder) area.holder.cancelHold()
            if (was) area.tapped()
        }
        onCanceled: if (area.holder) area.holder.cancelHold()
    }
}
