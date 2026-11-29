// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "servicepaths.h"

#include <QByteArray>
#include <QDir>

#include <unistd.h>

namespace keeboard {

ServicePaths ServicePaths::system()
{
    ServicePaths p;
    const QByteArray data = qgetenv("XDG_DATA_HOME");
    const QString dataHome = data.isEmpty() ? QDir::homePath() + QStringLiteral("/.local/share") : QString::fromUtf8(data);
    p.recentFile = dataHome + QStringLiteral("/it.michelebrami/sfos-keeboard/recent");
    // tmpfs of the user; the fallback is where it is on Sailfish OS.
    const QByteArray run = qgetenv("XDG_RUNTIME_DIR");
    const QString runDir = run.isEmpty() ? QStringLiteral("/run/user/%1").arg(geteuid()) : QString::fromUtf8(run);
    p.cacheDir = runDir + QStringLiteral("/it.michelebrami/sfos-keeboard/icons");
    p.socketDir = runDir + QStringLiteral("/it.michelebrami/sfos-keeboard");
    const QByteArray conf = qgetenv("XDG_CONFIG_HOME");
    const QString confHome = conf.isEmpty() ? QDir::homePath() + QStringLiteral("/.config") : QString::fromUtf8(conf);
    p.neverListFile = confHome + QStringLiteral("/it.michelebrami/sfos-keeboard/never-list");
    p.procRoot = QStringLiteral("/proc");
    p.desktopDirs << QStringLiteral("/usr/share/applications");
    p.builtinIconDir = QStringLiteral("/usr/share/sfos-keeboard/icons/builtin");
    p.defaultIcon = QStringLiteral("/usr/share/sfos-keeboard/icons/default.png");
    return p;
}

}  // namespace keeboard
