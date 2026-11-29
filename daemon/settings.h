// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The non-secret settings of the daemon (R-SET-2). They live in dconf under
// /apps/it.michelebrami/sfos-keeboard/ so the app and the layout can change and read them without
// the daemon. The store is an interface so the service can be tested without dconf.
#ifndef KEEBOARD_SETTINGS_H
#define KEEBOARD_SETTINGS_H

#include <QHash>
#include <QObject>
#include <QString>
#include <QVariant>

namespace keeboard {

// Key names under /apps/it.michelebrami/sfos-keeboard/.
namespace SettingKey {
const char *const timeoutSeconds = "timeout-seconds";
const char *const databasePath = "database-path";
const char *const debugLog = "debug-log";
// The user name offered first for a new entry (R-NEW-10). Written by the app, read here.
const char *const defaultUsername = "default-username";
}

class SettingsStore : public QObject {
    Q_OBJECT
public:
    explicit SettingsStore(QObject *parent = 0) : QObject(parent) {}
    virtual QVariant value(const QString &key, const QVariant &defaultValue) const = 0;
    virtual void setValue(const QString &key, const QVariant &value) = 0;
signals:
    // Emitted for changes made by anybody, this process included.
    void changed(const QString &key);
};

// In memory: used by the tests and when dconf is unavailable.
class MemorySettings : public SettingsStore {
    Q_OBJECT
public:
    explicit MemorySettings(QObject *parent = 0) : SettingsStore(parent) {}
    QVariant value(const QString &key, const QVariant &d) const { return values_.value(key, d); }
    void setValue(const QString &key, const QVariant &v)
    {
        values_.insert(key, v);
        emit changed(key);
    }

private:
    QHash<QString, QVariant> values_;
};

}  // namespace keeboard

#endif
