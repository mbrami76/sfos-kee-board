// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "busowner.h"

#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QString>

namespace keeboard {

bool DBusOwnerSource::ownerPid(const std::string &name, pid_t *pid) const
{
    QDBusConnectionInterface *iface = bus_.interface();
    if (!iface)
        return false;
    const QString n = QString::fromStdString(name);
    // A name nobody owns gives an error reply, not a pid.
    const QDBusReply<bool> has = iface->isServiceRegistered(n);
    if (!has.isValid() || !has.value())
        return false;
    const QDBusReply<uint> p = iface->servicePid(n);
    if (!p.isValid())
        return false;
    *pid = pid_t(p.value());
    return true;
}

}  // namespace keeboard
