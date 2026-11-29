// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami
// The cases of the layout settings test. Plain ES5 on purpose: the same file runs under node (test-settings.js)
// and under the Qt JavaScript engine of the build target (jsrun.cpp), which is the engine the layout runs on.
// runCases(S, print): S is the evaluated KeeSettings.js (an object with its functions), print takes one line.
// Returns the number of failed cases.
function runCases(S, print) {
    var fail = 0
    function eq(name, got, want) {
        var ok = JSON.stringify(got) === JSON.stringify(want)
        if (!ok) { fail++; print("FAIL " + name + ": got " + JSON.stringify(got) + " want " + JSON.stringify(want)) }
    }
    function each(list, fn) { for (var i = 0; i < list.length; ++i) fn(list[i]) }
    function show(v) { return v === undefined ? "undefined" : typeof v === "number" && v !== v ? "NaN" : JSON.stringify(v) }
    function sg(l, loc) { return S.suggest(l, loc) }

    eq("arr ok", S.arrangement("azerty", "qwerty"), "azerty")
    eq("arr case", S.arrangement(" QWERTZ ", "qwerty"), "qwertz")
    each([undefined, null, 3, true, "", "dvorak", {}, []], function (bad) { eq("arr bad " + show(bad), S.arrangement(bad, "qwertz"), "qwertz") })
    eq("acc ok", S.accents("de,fr", "x"), "de,fr")
    eq("acc spaces dup", S.accents(" it , it,PT ", "x"), "it,pt")
    eq("acc unknown ignored", S.accents("xx,fr", "x"), "fr")
    each([undefined, null, 7, "", "xx,yy", ",,", false], function (bad) { eq("acc bad " + show(bad), S.accents(bad, "de,fr,es,it"), "de,fr,es,it") })
    eq("side", [S.side("left"), S.side("right"), S.side(" Left ")], ["left", "right", "left"])
    each([undefined, null, 1, "middle", ""], function (bad) { eq("side bad " + show(bad), S.side(bad), "right") })
    eq("split ok", [S.split(0.3), S.split(0.1), S.split(0.9)], [0.3, 0.1, 0.9])
    each([undefined, null, "0.3", NaN, Infinity, 0, 1, -0.2, 5, 0.05, 0.95], function (bad) { eq("split bad " + String(bad), S.split(bad), 0.5) })
    eq("flag", [S.flag(true, false), S.flag(false, true), S.flag("true", true), S.flag(undefined, false), S.flag(1, true)], [true, false, true, false, true])
    eq("keegen length ok", [S.keegenLength(8), S.keegenLength(20), S.keegenLength(64)], [8, 20, 64])
    each([undefined, null, "20", NaN, Infinity, 7, 65, 0, -3, 20.5, true], function (bad) { eq("keegen length bad " + String(bad), S.keegenLength(bad), 20) })
    eq("keegen flags", [S.keegenFlags(true, true, true, true, false), S.keegenFlags(true, false, false, false, false), S.keegenFlags(false, false, true, false, true)], [15, 1, 20])
    eq("keegen flags none", [S.keegenFlags(false, false, false, false, false), S.keegenFlags(false, false, false, false, true)], [15, 31])
    eq("lang", [S.languageOf("de.qml"), S.languageOf("en_gb.qml"), S.languageOf("fr-ch.qml"), S.languageOf("keeboard.qml"), S.languageOf(5), S.languageOf("emoji.qml")], ["de", "en", "fr", "", "", ""])
    eq("de", sg(["de.qml"], "en_US"), { arrangement: "qwertz", accents: "de" })
    eq("fr", sg(["fr.qml", "en.qml"], "en_US"), { arrangement: "azerty", accents: "fr" })
    eq("en only, system it", sg(["en.qml"], "it_IT"), { arrangement: "qwerty", accents: "it" })
    eq("en only, system en", sg(["en.qml"], "en_GB"), { arrangement: "qwerty", accents: "de,fr,es,it" })
    eq("en + de + fr", sg(["en.qml", "de.qml", "fr.qml"], "en_US"), { arrangement: "qwertz", accents: "de,fr" })
    eq("cs", sg(["cs.qml"], "cs_CZ"), { arrangement: "qwertz", accents: "de,fr,es,it" })
    eq("unset", sg(undefined, undefined), { arrangement: "qwerty", accents: "de,fr,es,it" })
    eq("garbage list", sg("de.qml", "xx"), { arrangement: "qwerty", accents: "de,fr,es,it" })
    eq("junk items", sg([null, 4, "", "de.qml"], "en"), { arrangement: "qwertz", accents: "de" })
    print(fail === 0 ? "layout settings: all passed" : "layout settings: " + fail + " failed")
    return fail
}
