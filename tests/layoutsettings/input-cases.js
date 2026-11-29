// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami
// The cases of KeeInput.js (R-LAY-6, R-LAY-14, R-LAY-15), plain ES5 like cases.js. The clock of the repeat is the
// argument of the functions, so the cases give the times themselves.
function runCases(S, print) {
    var fail = 0
    function eq(name, got, want) {
        var ok = JSON.stringify(got) === JSON.stringify(want)
        if (!ok) { fail++; print("FAIL " + name + ": got " + JSON.stringify(got) + " want " + JSON.stringify(want)) }
    }

    eq("target: own field wins", S.deleteTarget(true, true), "own")
    eq("target: own field without an app field", S.deleteTarget(true, false), "own")
    eq("target: app field", S.deleteTarget(false, true), "app")
    eq("target: nothing", S.deleteTarget(false, false), "none")

    eq("count at the press", S.repeatCount(0), 1)
    eq("count just before the delay", S.repeatCount(399), 1)
    eq("first repeat at 0.4 s", S.repeatCount(400), 2)
    eq("second repeat one twelfth later", [S.repeatCount(483), S.repeatCount(484)], [2, 3])
    eq("twelve per second", S.repeatCount(1400) - S.repeatCount(400), 12)
    eq("ten seconds", S.repeatCount(10400) - S.repeatCount(400), 120)

    // an injected clock: a tick every 20 ms for 2.4 s after the press at 1000
    function run(tick, until) {
        var s = S.repeatStart(1000), made = 1, first = -1
        for (var t = 1000 + tick; t <= 1000 + until; t += tick) {
            var n = S.repeatDue(s, t)
            if (n > 0 && first < 0) first = t - 1000
            made += n
        }
        return [made, first]
    }
    eq("ticks of 20 ms", run(20, 2400), [26, 400])
    eq("ticks of 8 ms make the same number", run(8, 2400)[0], 26)
    eq("ticks of 80 ms make the same number", run(80, 2400)[0], 26)
    // a timer slower than the repeat rate: the rate follows the clock, at most two a tick
    eq("ticks of 150 ms keep the rate", run(150, 2400)[0], 26)
    var s = S.repeatStart(0)
    eq("nothing before the delay", S.repeatDue(s, 399), 0)
    eq("one at the delay", S.repeatDue(s, 400), 1)
    eq("the same time again", S.repeatDue(s, 400), 0)
    eq("after a stall of 3 s: a burst of two only", S.repeatDue(s, 3400), 2)
    eq("and the rest is dropped", S.repeatDue(s, 3401), 0)
    eq("a clock that goes back makes nothing", S.repeatDue(s, 10), 0)

    var mm = 15.6
    eq("a row is never taller than 8 mm", S.rowHeight(100 * mm, mm), 8 * mm)
    eq("rows shrink with the room", S.rowHeight(28 * mm, mm), 7 * mm)
    eq("exactly 8 mm", S.keysHeight(32 * mm, mm), 32 * mm)
    eq("surplus is not used", S.keysHeight(66 * mm, mm), 32 * mm)
    eq("below the room of 8 mm all of it is used", S.keysHeight(30 * mm, mm), 30 * mm)
    eq("no room", S.rowHeight(-5, mm), 0)

    eq("open", S.appKeysRequest(true, true), "open")
    eq("locked", [S.appKeysRequest(false, true), S.appKeysRequest(false, false)], ["locked", "locked"])
    eq("no field", S.appKeysRequest(true, false), "nofield")
    var closing = ["lock", "unreachable", "focus", "hidden", "layout", "closeKey", "panelKey", "picked", ""]
    for (var i = 0; i < closing.length; ++i) eq("closes at " + closing[i], S.appKeysSurvive(closing[i]), false)
    var staying = ["rotation", "reload", "approval"]
    for (var j = 0; j < staying.length; ++j) eq("stays at " + staying[j], S.appKeysSurvive(staying[j]), true)

    print(fail === 0 ? "layout input: all passed" : "layout input: " + fail + " failed")
    return fail
}
