// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Where the service keeps and finds files. Tests give it temporary directories.
#ifndef KEEBOARD_SERVICEPATHS_H
#define KEEBOARD_SERVICEPATHS_H

#include <QString>
#include <QStringList>

namespace keeboard {

struct ServicePaths {
    QString recentFile;       // list of recently used entry ids and times (R-SRC-4)
    QString cacheDir;         // thumbnails of custom icons, on tmpfs, emptied on lock (R-ICN-3)
    QString builtinIconDir;   // <index>.png of the built-in icon set (R-ICN-2)
    QString defaultIcon;      // the icon for "no icon"
    QString socketDir;        // private secret channel: directory 0700 on tmpfs (R-SEC-6)
    QString neverListFile;    // apps marked "never remember": command names only (R-SEL-10)
    QString procRoot;         // where the processes are read (the focused app, R-SEL-7)
    QStringList desktopDirs;  // where the display names of apps are read
    QString locale;           // for the localised names, "it_IT.UTF-8"; empty: the environment

    // The real locations of the installed daemon.
    static ServicePaths system();
};

}  // namespace keeboard

#endif
