// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Validation of the settings the layout reads from dconf (R-SET-2) and the first-run suggestion (R-LAY-9).
// Every function takes the raw value (undefined when the key is unset, any type when somebody wrote the wrong
// one) and returns a valid value; a bad or missing value gives the default and never throws. Nothing here
// writes anything: the suggestion is only a default.
.pragma library

var ARRANGEMENTS = ["qwerty", "qwertz", "azerty"]
var ACCENT_LANGUAGES = ["de", "fr", "es", "it", "pt"]
var DEFAULT_ACCENTS = "de,fr,es,it"
var DEFAULT_SIDE = "right"
var DEFAULT_SPLIT = 0.5
var SPLIT_MIN = 0.1
var SPLIT_MAX = 0.9

// Languages of the system's enabled layouts that decide the arrangement. Others are QWERTY.
var QWERTZ_LANGUAGES = ["de", "cs", "sk", "hu", "sl", "hr"]
var AZERTY_LANGUAGES = ["fr"]

function contains(list, v) { return list.indexOf(v) >= 0 }

function arrangement(raw, fallback) {
    var v = typeof raw === "string" ? raw.trim().toLowerCase() : ""
    return contains(ARRANGEMENTS, v) ? v : fallback
}

// A comma separated list of language codes. Unknown codes are ignored; nothing left means the default.
function accents(raw, fallback) {
    if (typeof raw !== "string") return fallback
    var parts = raw.split(","), out = []
    for (var i = 0; i < parts.length; ++i) {
        var c = parts[i].trim().toLowerCase()
        if (contains(ACCENT_LANGUAGES, c) && !contains(out, c)) out.push(c)
    }
    return out.length > 0 ? out.join(",") : fallback
}

function side(raw) {
    var v = typeof raw === "string" ? raw.trim().toLowerCase() : ""
    return v === "left" || v === "right" ? v : DEFAULT_SIDE
}

function split(raw) {
    var n = typeof raw === "number" ? raw : NaN
    if (!isFinite(n) || n < SPLIT_MIN || n > SPLIT_MAX) return DEFAULT_SPLIT
    return n
}

function flag(raw, fallback) { return raw === true || raw === false ? raw : fallback }

// KeeGen options (R-PWD-2, R-PWD-4): a length of 8 to 64 characters, default 20; the character classes are flags.
var KEEGEN_LENGTH_DEFAULT = 20
var KEEGEN_LENGTH_MIN = 8
var KEEGEN_LENGTH_MAX = 64
function keegenLength(raw) {
    var n = typeof raw === "number" ? raw : NaN
    if (!isFinite(n) || Math.floor(n) !== n || n < KEEGEN_LENGTH_MIN || n > KEEGEN_LENGTH_MAX) return KEEGEN_LENGTH_DEFAULT
    return n
}
// The flags of a keegen request (docs/daemon-api.md): 1 lower case, 2 upper case, 4 digits, 8 symbols, 16 no
// look-alike characters. No class at all would be refused by the daemon, so it means all four.
function keegenFlags(lower, upper, digits, symbols, noLookAlike) {
    var f = (lower ? 1 : 0) | (upper ? 2 : 0) | (digits ? 4 : 0) | (symbols ? 8 : 0)
    if (f === 0) f = 15
    return f | (noLookAlike ? 16 : 0)
}

// The language of a layout file name of the keyboard ("de.qml", "en_gb.qml"): the part before "_" or "-".
function languageOf(layoutFile) {
    if (typeof layoutFile !== "string") return ""
    var base = layoutFile.replace(/\.qml$/, "").toLowerCase()
    var m = /^([a-z]{2,3})(?:[_-].*)?$/.exec(base)
    return m ? m[1] : ""
}

// The default for the arrangement and the accent languages when the app has not stored them: the first enabled
// layout that is not QWERTY decides the arrangement; the accents are those of the enabled layouts that the compact
// keyboard knows, else those of the system language, else the usual four. `layouts` is the list of layout file
// names that the keyboard has enabled, `locale` the system locale name ("de_DE").
function suggest(layouts, locale) {
    var langs = []
    if (layouts && typeof layouts.length === "number") {
        for (var i = 0; i < layouts.length; ++i) {
            var l = languageOf(String(layouts[i]))
            if (l !== "" && !contains(langs, l)) langs.push(l)
        }
    }
    var arr = "qwerty"
    for (var j = 0; j < langs.length; ++j) {
        if (contains(QWERTZ_LANGUAGES, langs[j])) { arr = "qwertz"; break }
        if (contains(AZERTY_LANGUAGES, langs[j])) { arr = "azerty"; break }
    }
    var acc = []
    for (var k = 0; k < langs.length; ++k) if (contains(ACCENT_LANGUAGES, langs[k])) acc.push(langs[k])
    if (acc.length === 0) {
        var sys = languageOf(String(locale || ""))
        acc = contains(ACCENT_LANGUAGES, sys) ? [sys] : DEFAULT_ACCENTS.split(",")
    }
    return { arrangement: arr, accents: acc.join(",") }
}
