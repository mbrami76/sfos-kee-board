// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami
// Host test of the plain scripts of the layout (KeeSettings.js, KeeInput.js) under node: node tests/layoutsettings/test-settings.js
// The cases are in cases.js and input-cases.js, shared with the Qt JavaScript engine runner (jsrun.cpp).
"use strict"
const fs = require("fs"), path = require("path"), vm = require("vm")
function run(script, cases) {
    const src = fs.readFileSync(path.join(__dirname, "../../layout/layouts/", script), "utf8").replace(/^\.pragma library$/m, "")
    const ctx = {}; vm.createContext(ctx); vm.runInContext(src, ctx)
    vm.runInContext(fs.readFileSync(path.join(__dirname, cases), "utf8"), ctx)
    return vm.runInContext("runCases(this, function (t) { __print(t) })", Object.assign(ctx, { __print: console.log }))
}
const fail = run("KeeSettings.js", "cases.js") + run("KeeInput.js", "input-cases.js")
process.exit(fail === 0 ? 0 : 1)
