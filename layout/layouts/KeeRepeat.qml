// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The repeat of Del and Backspace (R-LAY-14): one delete at the press, then repeats counted in real time
// (KeeInput.js). A child of the key it serves: it stops by itself when the key is hidden, so a repeat never runs
// on behind a view that covers the key.
import QtQuick 2.0
import "KeeInput.js" as KeeInput

Item {
    id: rep
    signal fire()
    property var timing: null

    function press() {
        timing = KeeInput.repeatStart(Date.now())
        tick.start()
        fire()
    }
    function release() {
        tick.stop()
        timing = null
    }
    onVisibleChanged: if (!visible) release()
    Timer {
        id: tick
        interval: 20; repeat: true
        onTriggered: {
            if (!rep.timing) return
            for (var n = KeeInput.repeatDue(rep.timing, Date.now()); n > 0 && rep.timing; --n) rep.fire()
        }
    }
}
