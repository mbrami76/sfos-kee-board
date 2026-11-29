# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# One test program per module, so module branches do not collide. The core tests use no Qt, so
# they build and run on every target.
TEMPLATE = subdirs
SUBDIRS += appident neverlist procident version totp keegen search features kdbx3 kdbx4 contract lockstate argcheck icons approval secretproto client daemon fixture memscan wipe capture clipguard iconlist

# The client test uses QtTest, which the device targets do not ship; it runs in the host test run.
qtHaveModule(testlib): SUBDIRS += daemonclient appclient

# The layout settings test runs on the Qt JavaScript engine, so it needs no node.
qtHaveModule(qml): SUBDIRS += layoutsettings
