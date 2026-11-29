// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami
// Rules of the keys that edit text (R-LAY-14, R-LAY-15, R-LAY-6): where a key goes, how Del repeats, how tall a
// compact key may be. Plain functions, so that the host test runs them on the same engine as the layout.
.pragma library

// ---- Del and Backspace (R-LAY-14) ---------------------------------------------------------------------------------
// A field of the keyboard that has focus takes the key, and then it never reaches the app.
function deleteTarget(ownField, appField) {
    return ownField ? "own" : appField ? "app" : "none"
}

// The first delete is the press itself; the repeat starts after repeatDelayMs and runs at repeatPerSecond. Times are
// real time: a timer that fires late changes when a delete happens, not how many the held time is worth.
var repeatDelayMs = 400
var repeatPerSecond = 12
// After a stall of the interface at most this many deletes are made at once and the rest is dropped: text must not
// vanish in a burst that nobody can stop.
var repeatBurst = 2

function repeatStart(now) {
    return { "start": now, "done": 1 }
}
// How many deletes a hold of `held` milliseconds is worth, the press included.
function repeatCount(held) {
    if (held < repeatDelayMs) return 1
    return 2 + Math.floor((held - repeatDelayMs) * repeatPerSecond / 1000)
}
// The number of deletes to make now; the state remembers what was made or dropped.
function repeatDue(state, now) {
    var total = repeatCount(now - state.start)
    var due = total - state.done
    if (due <= 0) return 0
    state.done = total
    return Math.min(due, repeatBurst)
}

// ---- compact keys (R-LAY-6) -------------------------------------------------------------------------------------------
var rowMaxMm = 8
var rowMinMm = 7
var rowCount = 4

// The height of one row when the keys may use `available` pixels: never above 8 mm, whatever room there is.
function rowHeight(available, mm) {
    return Math.max(0, Math.min(rowMaxMm * mm, available / rowCount))
}
// The height the four rows take out of `available`.
function keysHeight(available, mm) {
    return rowCount * rowHeight(available, mm)
}

// ---- the compact keys for the app's field (R-LAY-15) ------------------------------------------------------------------
// "open", or why the key does nothing: "locked" or "nofield".
function appKeysRequest(unlocked, appField) {
    return !unlocked ? "locked" : !appField ? "nofield" : "open"
}
// Whether the compact keys stay after an event: a rotation, a change of the entry list and a request for access that
// covers them for a while leave them open, everything that takes the field, the vault or the layout away closes them.
function appKeysSurvive(event) {
    return event === "rotation" || event === "reload" || event === "approval"
}
