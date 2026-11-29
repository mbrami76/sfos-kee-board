# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

CONFIG += c++11 warn_on
QMAKE_CXXFLAGS += -Wextra

# Position-independent code everywhere, so that the daemon and the command-line client can be linked as
# position-independent executables (random load address); see daemon.pro and kbctl.pro.
QMAKE_CFLAGS += -fPIE
QMAKE_CXXFLAGS += -fPIE

# Test programs are never installed into the package.
CONFIG += no_testcase_installs

# The version is written once, in the spec. Builds that run outside rpmbuild read it from there.
isEmpty(KEEBOARD_VERSION) {
    KEEBOARD_VERSION = $$system(sed -n -e \"s/^Version: *//p\" $$PWD/rpm/sfos-keeboard.spec)
}
DEFINES += KEEBOARD_VERSION=\\\"$$KEEBOARD_VERSION\\\"

# CONFIG+=hostbuild: build for the PC test run; device-only libraries are left out.

# CONFIG+=debug_tools: a build for tests on the emulator. It lets the daemon accept kbctl as a caller,
# adds `kbctl type-test` and the test helpers. The packages for users are built without it.
debug_tools: DEFINES += KEEBOARD_DEBUG_TOOLS
