#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami
#
# Starts and stops the daemon's socket unit for the device's normal user. Run by the package scripts as
# root. The package ships the link that enables the socket (sockets.target.wants); this only makes the
# running session notice it, because nothing restarts the user's service manager on install.
#
# Usage: daemon-units.sh start | stop
USERNAME=defaultuser
UID_N=$(id -u "$USERNAME" 2>/dev/null) || exit 0
[ -S "/run/user/$UID_N/dbus/user_bus_socket" ] || exit 0    # nobody is logged in: the socket starts at login
run() { su "$USERNAME" -c "export XDG_RUNTIME_DIR=/run/user/$UID_N DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$UID_N/dbus/user_bus_socket; $1"; }

case "$1" in
start)
    # An older daemon, or one from before an upgrade, is stopped so that the next connection starts the new one.
    run "systemctl --user daemon-reload; systemctl --user stop sfos-keeboard-daemon.service; systemctl --user start sfos-keeboard-daemon.socket" >/dev/null 2>&1 ;;
stop)
    run "systemctl --user stop sfos-keeboard-daemon.socket sfos-keeboard-daemon.service" >/dev/null 2>&1 ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
exit 0
