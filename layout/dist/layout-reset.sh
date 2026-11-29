#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami
#
# Takes the Kee-Board layout out of the keyboard's settings (the list of enabled layouts and the active
# layout) and, with "restart", restarts the keyboard host. Run by the package scripts as root; it acts
# for the device's normal user. The keyboard host rewrites the active layout by itself when a layout
# disappears and when it restarts, so the settings are written last: package removal calls
# "leave", then removes the files, then calls "restart" (which writes them again after the restart).
#
# Usage: layout-reset.sh leave | restart | restart-only
LAYOUT=keeboard.qml
USERNAME=defaultuser
UID_N=$(id -u "$USERNAME" 2>/dev/null) || exit 0
run() { su "$USERNAME" -c "export XDG_RUNTIME_DIR=/run/user/$UID_N DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$UID_N/dbus/user_bus_socket; $1"; }
[ -S "/run/user/$UID_N/dbus/user_bus_socket" ] || exit 0    # nobody is logged in: nothing is running, nothing to restore

leave() {
    ENABLED=$(run "dconf read /sailfish/text_input/enabled_layouts" 2>/dev/null)
    ACTIVE=$(run "dconf read /sailfish/text_input/active_layout" 2>/dev/null)
    case "$ENABLED" in *"'$LAYOUT'"*)
        # The list is written as ['a.qml', 'b.qml']: drop our entry, keep the others in order.
        NEW=$(printf '%s' "$ENABLED" | sed -e "s/'$LAYOUT', //" -e "s/, '$LAYOUT'//" -e "s/'$LAYOUT'//")
        [ "$NEW" = "[]" ] && NEW="['en.qml']"
        run "dconf write /sailfish/text_input/enabled_layouts \"$NEW\"" ;;
    esac
    case "$ACTIVE" in *"'$LAYOUT'"*)
        run "dconf write /sailfish/text_input/active_layout \"'en.qml'\"" ;;
    esac
}

case "$1" in
leave) leave ;;
restart)
    run "systemctl --user restart maliit-server" >/dev/null 2>&1
    sleep 3
    leave ;;
restart-only)
    run "systemctl --user restart maliit-server" >/dev/null 2>&1 ;;
*) echo "usage: $0 leave|restart|restart-only" >&2; exit 2 ;;
esac
exit 0
