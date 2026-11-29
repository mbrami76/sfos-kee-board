# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Top-level project.
TEMPLATE = subdirs
SUBDIRS = core client daemon kbctl layout app data rpm tests
kbctl.subdir = daemon/kbctl

# The helper of the caller-identity test exists in the private tree only and is built in debug-tools builds.
debug_tools:exists($$PWD/tests/integration/spoof/spoof.pro) {
    SUBDIRS += spoof claim squat fakesrv imitate
    imitate.file = tests/integration/spoof/imitate.pro
    imitate.depends = core client
    spoof.file = tests/integration/spoof/spoof.pro
    claim.file = tests/integration/spoof/claim.pro
    squat.file = tests/integration/spoof/squat.pro
    fakesrv.file = tests/integration/typing/fakesrv/fakesrv.pro
    fakesrv.depends = core
    claim.depends = core client
}
client.depends = core
daemon.depends = core client
app.depends = core client
kbctl.depends = core client
tests.depends = core client
