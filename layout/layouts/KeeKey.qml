// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// One key of the compact keyboard. A tap adds the key's character (or runs the special action); a long
// press on a letter that has accents opens the popup of the keyboard, and the finger picks one by sliding.
import QtQuick 2.0
import Sailfish.Silica 1.0

Item {
    id: key
    property var board: null
    property string base: ""            // the unshifted character, "" for a special key
    property string label: ""
    property string icon: ""            // a theme icon of the platform
    property string iconFile: ""        // a drawing of the layout, painted in the theme colour
    property string name: ""            // accessible name of a key that has no text
    property bool special: false
    property bool accentable: false
    property bool emphasised: false
    property bool repeating: false      // backspace repeats while held (R-LAY-14)
    signal activated()

    Accessible.role: Accessible.Button
    Accessible.name: name !== "" ? name : label

    // The drawn key is the touch area: no gap between keys. Keys are told apart by a one-pixel line on the right
    // and bottom edge and by the tone (special keys are darker).
    Rectangle {
        anchors.fill: parent
        color: Theme.rgba(Theme.highlightBackgroundColor, down.pressed ? 0.6 : (key.emphasised ? 0.45 : (key.special ? 0.35 : 0.15)))
        Rectangle {
            anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
            width: 1; color: Theme.rgba(Theme.primaryColor, 0.3)
        }
        Rectangle {
            anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
            height: 1; color: Theme.rgba(Theme.primaryColor, 0.3)
        }
        Label {
            anchors.centerIn: parent
            visible: key.icon === "" && key.iconFile === ""
            text: key.label
            font.pixelSize: key.special ? board.rowH * 0.32 : board.rowH * 0.5
            color: Theme.primaryColor
        }
        Image {
            anchors.centerIn: parent
            visible: key.icon !== ""
            width: Math.min(parent.height * 0.55, 6 * board.mm); height: width
            sourceSize.width: width; sourceSize.height: width
            source: key.icon !== "" ? "image://theme/" + key.icon : ""
        }
        HighlightImage {
            anchors.centerIn: parent
            visible: key.iconFile !== ""
            width: Math.min(parent.height * 0.55, 6 * board.mm); height: width
            sourceSize.width: width; sourceSize.height: width
            source: key.iconFile !== "" ? Qt.resolvedUrl(key.iconFile) : ""
            color: Theme.primaryColor
        }
    }

    Timer { id: longTimer; interval: 450; onTriggered: key.openPopup() }
    KeeRepeat { id: repeater; onFire: key.activated() }
    property bool popupOpen: false

    function openPopup() {
        if (!accentable || base === "") return
        var c = board.accentsFor(base)
        if (c === "") return
        var p = key.mapToItem(board, 0, 0)
        board.popupFor(c, p.x, p.y)
        popupOpen = true
    }

    MouseArea {
        id: down
        anchors.fill: parent
        preventStealing: true
        onPressed: {
            popupOpen = false
            if (key.accentable && key.base !== "") longTimer.restart()
            if (key.repeating) repeater.press()
        }
        onPositionChanged: if (popupOpen) board.popupHover(mapToItem(board, mouse.x, mouse.y).x)
        onReleased: {
            longTimer.stop(); repeater.release()
            if (popupOpen) { board.popupPick(); popupOpen = false; return }
            if (key.repeating) return
            if (key.special) key.activated()
            else board.addChar(board.shape(key.base))
        }
        onCanceled: { longTimer.stop(); repeater.release(); board.popupHide(); popupOpen = false }
    }
}
