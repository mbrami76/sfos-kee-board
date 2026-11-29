// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Asks the session bus which process owns a name (R-SEC-6). The bus enforces that a name has one
// holder, so a process that does not own it cannot pass as the one that does.
#ifndef KEEBOARD_BUSOWNER_H
#define KEEBOARD_BUSOWNER_H

#include "callerpolicy.h"

#include <QDBusConnection>

namespace keeboard {

class DBusOwnerSource : public BusOwnerSource {
public:
    explicit DBusOwnerSource(const QDBusConnection &bus) : bus_(bus) {}
    bool ownerPid(const std::string &name, pid_t *pid) const override;

private:
    QDBusConnection bus_;
};

}  // namespace keeboard

#endif
